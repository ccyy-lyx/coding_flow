"""读取按轮追加的双轴报告，核对定向复审、模块范围与当前版本。"""

from __future__ import annotations

import json
import re
from pathlib import Path

from issue_dispositions import AXES, check_round, evidence, mapping
from review_scope import (AUTO_REVIEW_V2, contract_digest, delivery_scope_text, digest, git_output, only_review_updates, recorded_value,
                          review_fingerprint, run_git, scope_bases, unique_fields, validate_base, worktree_digest)


ROUND = re.compile(r"^## 第 (\d+) 轮 (完整审查|定向复审|未审提测)\s*$", re.M)
AXIS = re.compile(r"^##\s+(业务契约|工程规范)审查")
VERDICT = re.compile(r"^[-*\s]*(轴结论|复审结论|总结论)\**\s*[：:](.*)$")
RESULT = re.compile(r"(不通过|通过)\s*(?:[（(]([^）)]*)[）)])?[。.]?")


def parse_axes(text: str, targeted: bool, axis_results: dict | None = None) -> str:
    axes = {}
    section = None
    followup = []
    failed = False
    for line in text.splitlines():
        if line.startswith("## "):
            heading = AXIS.match(line)
            section = heading[1] if heading else None
        verdict = VERDICT.match(line)
        if not verdict:
            continue
        label, value = verdict.groups()
        value = value.replace("`", "").replace("*", "").strip()
        parsed = RESULT.fullmatch(value)
        if not parsed or value.count("通过") != 1 or (axis_results is not None and value not in ("通过", "不通过")):
            raise ValueError("审查结论请填写唯一结果，说明另起一行")
        result = parsed[1]
        failed |= result == "不通过"
        if label == "轴结论":
            if not section or section in axes:
                raise ValueError("存在无归属或重复的轴结论")
            axes[section] = result
        elif label == "复审结论":
            followup.append(result)
    if targeted and axis_results is None:
        if len(followup) != 1 or axes:
            raise ValueError("定向复审需要唯一的复审结论")
    elif set(axes) != AXES.keys() or len(followup) != int(targeted):
        raise ValueError("需要业务契约与工程规范两个独立轴结论")
    if axis_results is not None:
        axis_results.update(axes)
        rejected = "不通过" in axes.values()
        if failed != rejected or (followup and (followup[0] == "不通过") != rejected):
            raise ValueError("汇总结论与独立轴结果不一致")
    return "failed" if failed else "passed"


def field_value(block: str, label: str) -> str:
    values = re.findall(rf"^{label}[：:][ \t]*(.+)$", block, re.M)
    if len(values) != 1:
        raise ValueError(f"需要唯一的{label}")
    return values[0].strip().strip("`")


def issue_ids(block: str, label: str) -> set[str]:
    text = field_value(block, label)
    if text == "无":
        return set()
    codes = {item.strip() for item in re.split(r"[,，、]", text)}
    if not all(re.fullmatch(r"[A-Za-z0-9_-]+", code) for code in codes):
        raise ValueError(f"{label}应填写问题编号或无")
    return codes


def snapshot_from(block: str) -> dict:
    snap = json.loads(field_value(block, "审查快照"), object_pairs_hook=unique_fields)
    if not isinstance(snap, dict) or not isinstance(snap.get("scope"), str):
        raise ValueError("审查快照缺少范围")
    for key in ("bases", "heads", "dirty"):
        if not isinstance(snap.get(key), dict) or not all(isinstance(v, str) for v in snap[key].values()):
            raise ValueError(f"审查快照缺少或无法解析 {key}")
    bases, heads, dirty = snap["bases"], snap["heads"], snap["dirty"]
    if not bases or bases.keys() != heads.keys() or not dirty.keys() <= heads.keys():
        raise ValueError("审查快照的仓库范围不完整")
    policy = snap.get("auto_code_review")
    if "auto_code_review" in snap and not isinstance(policy, dict):
        raise ValueError("审查快照批次字段无效")
    if policy is not None and snap.get("delivery_matched") is True:
        if not re.fullmatch(r"[0-9a-f]{64}", str(snap.get("delivery_digest", ""))):
            raise ValueError("清单已对账的快照缺少有效 delivery_digest")
    implementation = snap.get("implementation")
    if (policy or {}).get("protocol") == AUTO_REVIEW_V2:
        if (not isinstance(implementation, dict) or implementation.keys() != bases.keys()
                or not all(re.fullmatch(r"[0-9a-f]{64}", str(value)) for value in implementation.values())):
            raise ValueError("新版快照缺少逐仓实现版本")
    fingerprint = review_fingerprint(snap["scope"], bases, heads, dirty, snap.get("contract", ""),
                                     policy, snap.get("delivery_matched"), snap.get("delivery_digest"), implementation)
    if snap.get("fingerprint") != fingerprint:
        raise ValueError("审查快照与指纹不符")
    return snap


def unreviewed_evidence(body: str, snapshot: dict) -> dict:
    if snapshot.get("auto_code_review", {}).get("choice") != "skip":
        raise ValueError("未审提测缺少本批显式跳过授权")
    if any(AXIS.match(line) or VERDICT.match(line) for line in body.splitlines()):
        raise ValueError("未审提测记录不能填写独立审查结论")
    evidence = json.loads(field_value(body, "提测证据"), object_pairs_hook=unique_fields)
    required = {"自检", "逐片验证", "风险专项"}
    if snapshot["scope"] == "整体":
        required.add("全量回归")
    if not isinstance(evidence, dict) or not all(recorded_value(evidence.get(key)) for key in required):
        raise ValueError("未审提测缺少自检、逐片验证、风险专项或整批回归的实测记录位置")
    return {key: evidence[key] for key in sorted(required)}


def parse_review_verdict(path: Path, root: Path | None = None, events: dict | None = None) -> dict:
    if not path.is_file():
        return {"exists": False, "status": "missing", "detail": f"缺少 {path.name}"}
    report = {"exists": True, "status": "unknown"}
    try:
        text = path.read_text(encoding="utf-8-sig")
        text = re.sub(r"^```.*?^```[^\n]*", "", text, flags=re.S | re.M)
        parts = ROUND.split(text)
        if len(parts) == 1:
            # 旧报告仍能读取两轴结论，版本证据由交付门禁另行判定。
            status = parse_axes(text, False)
            return {"exists": True, "status": status, "legacy": True,
                    "detail": f"旧报告判定 {status}，须补核范围与版本"}
        if any(VERDICT.match(line) for line in parts[0].splitlines()):
            status = parse_axes(parts[0], False)
            return {"exists": True, "status": status, "legacy": True,
                    "detail": f"旧结论 {status} 与新轮次混写，须先核实原记录"}
        pending = set()
        previous = None
        previous_kind = None
        disposition = {}
        events = events or {}
        used_events = set()
        history = []
        for i in range(1, len(parts), 3):
            number, kind, body = parts[i:i + 3]
            if int(number) != i // 3 + 1:
                raise ValueError("审查轮次须从 1 开始连续追加")
            targeted = kind == "定向复审"
            if pending and kind == "未审提测":
                report.update(status="failed", pending=sorted(pending), detail="未审提测不能核销上一轮未解决的问题")
                return report
            snapshot = snapshot_from(body)
            policy = snapshot.get("auto_code_review", {})
            modern = policy.get("protocol") == AUTO_REVIEW_V2
            if modern and root is None:
                root = path.parent.parent if path.parent.name == "审查" else path.parent.parent.parent
            has_record = bool(re.search(r"^处置记录[：:]", body, re.M))
            if has_record and (not modern or kind == "未审提测"):
                raise ValueError("本批协议或未审记录不能使用双轴处置记录")
            old_deferred = set(disposition.get("延期", {}))
            if kind == "未审提测":
                if previous_kind not in (None, "未审提测"):
                    raise ValueError("未审提测不能替换独立审查历史")
                report["evidence"] = unreviewed_evidence(body, snapshot)
                if modern:
                    for reference in report["evidence"].values():
                        evidence(root, reference)
                status = "skipped"
            else:
                if modern and policy["choice"] == "skip":
                    raise ValueError("本批跳过，须如实记录未审提测")
                verdicts = {} if modern else None
                status = parse_axes(body, targeted, verdicts)
                if targeted and previous_kind == "未审提测":
                    raise ValueError("未审提测没有可供定向复审的独立双轴结论")
                dispatch_labels = AXES.values() if not targeted else ()
                if modern:
                    record = json.loads(field_value(body, "处置记录"), object_pairs_hook=unique_fields)
                    disposition = check_round(mapping(record, "处置记录"), root, snapshot, verdicts, int(number),
                                              targeted, disposition, issue_ids(body, "待核销"), events)
                    linked = set(disposition["关联事件"].values())
                    if used_events & linked:
                        raise ValueError("同一范围不得把旧回修或补证事件重复用于新轮次")
                    used_events.update(linked)
                    closures = report.setdefault("closures", {})
                    for issue, event_id in disposition["关联事件"].items():
                        if issue in disposition["待核销"] or issue in disposition["延期"]:
                            closures.pop(issue, None)
                        else:
                            closures[issue] = event_id
                    dispatch_labels = [label for axis, label in AXES.items() if axis in disposition["新派轴"]]
                    report["minor_rereviews"] = report.get("minor_rereviews", 0) + int(disposition["纯小缺陷复审"])
                    report["deferred"] = disposition["延期"]
                    report["repair_ids"] = sorted(issue for issue, items in disposition["发现"].items()
                                                  if any(finding["处置"] == "必须修复" for finding in items))
                    for issue, items in disposition["发现"].items():
                        for finding in items:
                            if finding["处置"] == "必须修复" and (finding["红线"] or finding["严重度"] == "阻塞"):
                                hard = report.setdefault("hard_issues", [])
                                if issue not in hard:
                                    hard.append(issue)
                            key = finding.get("根因")
                            if key and report.setdefault("root_ids", {}).setdefault(key, issue) != issue:
                                raise ValueError(f"同根因 {key} 应沿用原编号并只派一次")
                    for issue, decision in report["deferred"].items():
                        if issue in report.get("hard_issues", []):
                            raise ValueError(f"{issue} 原确认红线或阻塞不能转延期")
                        event_id = decision["登记"]
                        event = events[event_id]
                        if event["范围"] == snapshot["scope"] and event["结果或原因"] == snapshot["fingerprint"]:
                            saved = report.setdefault("registrations", {}).setdefault(event_id, decision)
                            if saved != decision:
                                raise ValueError(f"{issue} 与原延期登记内容不符")
                if dispatch_labels and "auto_code_review" in snapshot:
                    dispatches = [field_value(body, label) for label in dispatch_labels]
                    earlier = report.setdefault("dispatches", [])
                    if (not all(map(recorded_value, dispatches)) or len(set(dispatches)) != len(dispatches)
                            or any(ref in earlier for ref in dispatches)):
                        raise ValueError("两轴需要不同的独立派发记录")
                    earlier.extend(dispatches)
            if status != "failed" and "auto_code_review" in snapshot and snapshot.get("delivery_matched") is not True:
                raise ValueError("本批缺少当前范围预检与提测清单对账一致的证据")
            outstanding = issue_ids(body, "待核销")
            if (status == "failed") != bool(outstanding):
                raise ValueError("结论与待核销编号不一致")
            if previous and (snapshot["scope"], snapshot["bases"]) != (previous["scope"], previous["bases"]):
                raise ValueError("审查范围或起点已变化，请重新建立完整审查记录")
            if previous and snapshot.get("auto_code_review") != previous.get("auto_code_review"):
                raise ValueError("轮次间的批次、版本、范围或选择依据发生变化")
            if targeted and previous and snapshot.get("contract") != previous.get("contract"):
                raise ValueError("计划契约改变，须重新完整审查")
            if targeted or pending or old_deferred:
                if not previous or field_value(body, "关联轮次") != str(int(number) - 1):
                    raise ValueError("定向复审缺少上一轮完整关联")
                resolved = issue_ids(body, "已核销")
                deferred = set(disposition.get("延期", {}))
                prior_items = pending | old_deferred
                if (not resolved <= prior_items or resolved & (outstanding | deferred)
                        or not prior_items <= resolved | outstanding | deferred):
                    raise ValueError("上一轮问题未逐项核销或结转")
            if kind != "未审提测" and "first_pass" not in report:
                report["first_pass"] = status == "passed"
            history.append(snapshot["heads"])
            pending, previous, previous_kind = outstanding, snapshot, kind
        summary = {"skipped": "用户授权跳过，未独立审查", "passed": "通过", "failed": "不通过"}
        report.update(status=status, snapshot=previous, history=history, rounds=int(number), pending=sorted(pending),
                      detail=f"第 {number} 轮{kind}，{summary[status]}")
    except (OSError, ValueError, TypeError, KeyError) as error:
        report["detail"] = str(error)
    return report


def verify_scope(report: dict, scope: str, modules: dict, repos: dict, plan: Path | None, policy: dict | None = None) -> None:
    """早期模块允许后续模块延续其提交，整体终审须与当前磁盘完全相符。"""
    if report["status"] not in ("passed", "skipped") or report.get("legacy"):
        return
    snap = report["snapshot"]
    if report["status"] == "skipped" and (not plan or not policy or policy["choice"] != "skip"):
        report.update(status="unknown", detail="当前计划没有本批有效的跳过授权")
        return
    try:
        if snap.get("auto_code_review") != policy:
            raise ValueError("审查快照与当前选档、用户依据、批次范围或版本不符")
        bases = scope_bases(modules, scope)
        if snap["scope"] != scope or bases.keys() != snap["heads"].keys():
            raise ValueError("报告与计划的模块或仓库不匹配")
        if not plan or snap.get("contract") != contract_digest(plan, plan.read_text(encoding="utf-8-sig")):
            raise ValueError("需求、方案、独立检查材料或计划契约已变化，请复核影响范围")
        if policy and scope == "整体":
            delivery = plan.parent / "审查" / "最新提测.md"
            if not delivery.is_file():
                raise ValueError("整批提测清单缺失，请用当前清单重新预检对账")
            current_manifest = delivery_scope_text(delivery.read_text(encoding="utf-8-sig"))
            if digest(current_manifest) != snap.get("delivery_digest"):
                raise ValueError("整批提测清单缺失或已变化，请用当前清单重新预检对账")
        for name, base in bases.items():
            if name not in repos:
                raise ValueError(f"盘点缺少仓库 {name}")
            repo = repos[name]
            path = Path(repo.repo_path)
            head = snap["heads"][name]
            if validate_base(path, base, report["history"][0][name]) != snap["bases"][name]:
                raise ValueError(f"{name} 起始提交不符")
            for prev, current in zip(report["history"], report["history"][1:]):
                if prev[name] != current[name]:
                    validate_base(path, prev[name], current[name])
            sequence = [group for group in modules if name in modules[group]]
            if scope not in ("整体", sequence[-1]) and not snap["dirty"].get(name):
                # 同仓下一个模块开始前的提交也属于当前模块，不能只检查版本可追溯。
                validate_base(path, head, repo.head_sha)
                following = sequence[sequence.index(scope) + 1]
                boundary = validate_base(path, modules[following][name], repo.head_sha)
                validate_base(path, base, boundary)
                if run_git(path, ["merge-base", "--is-ancestor", boundary, head])[0]:
                    if not only_review_updates(path, plan, head, boundary):
                        raise ValueError(f"{name} 审查后至 {following} 开工前仍有未核对的提交")
            else:
                same_version = head == repo.head_sha or only_review_updates(path, plan, head, repo.head_sha)
                if not same_version or snap["dirty"].get(name, "") != worktree_digest(path, plan):
                    raise ValueError(f"{name} 提交或工作区已变化，需复核增量")
            if git_output(path, "rev-parse", "HEAD").strip() != repo.head_sha:
                raise ValueError(f"{name} 盘点期间版本变化")
    except (ValueError, OSError) as error:
        report.update(status="stale", detail=str(error))
        return
    if report["status"] == "skipped":
        for key, reference in report["evidence"].items():
            name = Path(reference.partition("#")[0])
            try:
                location = (plan.parent / name).resolve()
                available = (not name.anchor and location.is_relative_to(plan.parent)
                             and location.is_file() and location.stat().st_size > 0)
            except (OSError, ValueError, RuntimeError):
                available = False
            if not available:
                report.update(status="unknown", detail=f"缺少可读取的{key}证据 {reference}")
                return
