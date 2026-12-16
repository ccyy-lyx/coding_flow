"""读取按轮追加的双轴报告，核对定向复审、模块范围与当前版本。"""

from __future__ import annotations

import json
import re
from pathlib import Path

from review_scope import (contract_digest, git_output, only_review_updates, review_fingerprint,
                          run_git, scope_bases, validate_base, worktree_digest)


ROUND = re.compile(r"^## 第 (\d+) 轮 (完整审查|定向复审)\s*$", re.M)
AXIS = re.compile(r"^##\s+(业务契约|工程规范)审查")
VERDICT = re.compile(r"^[-*\s]*(轴结论|复审结论|总结论)\**\s*[：:](.*)$")
RESULT = re.compile(r"(不通过|通过)\s*(?:[（(]([^）)]*)[）)])?[。.]?")


def parse_axes(text: str, targeted: bool) -> str:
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
        if not parsed or value.count("通过") != 1:
            raise ValueError("审查结论请填写唯一结果，说明另起一行")
        result = parsed[1]
        failed |= result == "不通过"
        if label == "轴结论":
            if not section or section in axes:
                raise ValueError("存在无归属或重复的轴结论")
            axes[section] = result
        elif label == "复审结论":
            followup.append(result)
    if targeted:
        if len(followup) != 1 or axes:
            raise ValueError("定向复审需要唯一的复审结论")
    elif set(axes) != {"业务契约", "工程规范"} or followup:
        raise ValueError("需要业务契约与工程规范两个独立轴结论")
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
    snap = json.loads(field_value(block, "审查快照"))
    if not isinstance(snap, dict) or not isinstance(snap.get("scope"), str):
        raise ValueError("审查快照缺少范围")
    for key in ("bases", "heads", "dirty"):
        if not isinstance(snap.get(key), dict) or not all(isinstance(v, str) for v in snap[key].values()):
            raise ValueError(f"审查快照缺少或无法解析 {key}")
    bases, heads, dirty = snap["bases"], snap["heads"], snap["dirty"]
    if not bases or bases.keys() != heads.keys() or not dirty.keys() <= heads.keys():
        raise ValueError("审查快照的仓库范围不完整")
    if snap.get("fingerprint") != review_fingerprint(snap["scope"], bases, heads, dirty, snap.get("contract", "")):
        raise ValueError("审查快照与指纹不符")
    return snap


def parse_review_verdict(path: Path) -> dict:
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
        pending = set()
        previous = None
        history = []
        for i in range(1, len(parts), 3):
            number, kind, body = parts[i:i + 3]
            if int(number) != i // 3 + 1:
                raise ValueError("审查轮次须从 1 开始连续追加")
            targeted = kind == "定向复审"
            status = parse_axes(body, targeted)
            snapshot = snapshot_from(body)
            outstanding = issue_ids(body, "待核销")
            if (status == "passed") != (not outstanding):
                raise ValueError("结论与待核销编号不一致")
            if previous and (snapshot["scope"], snapshot["bases"]) != (previous["scope"], previous["bases"]):
                raise ValueError("审查范围或起点已变化，请重新建立完整审查记录")
            if targeted and previous and snapshot.get("contract") != previous.get("contract"):
                raise ValueError("计划契约改变，须重新完整审查")
            if targeted or pending:
                if not previous or field_value(body, "关联轮次") != str(int(number) - 1):
                    raise ValueError("定向复审缺少上一轮完整关联")
                resolved = issue_ids(body, "已核销")
                if not resolved <= pending or resolved & outstanding or not pending <= resolved | outstanding:
                    raise ValueError("上一轮问题未逐项核销或结转")
            if i == 1:
                report["first_pass"] = status == "passed"
            history.append(snapshot["heads"])
            pending, previous = outstanding, snapshot
        report.update(status=status, snapshot=previous, history=history, rounds=int(number), pending=sorted(pending),
                      detail=f"第 {number} 轮{kind}，{'通过' if status == 'passed' else '不通过'}")
    except (OSError, ValueError) as error:
        report["detail"] = str(error)
    return report


def verify_scope(report: dict, scope: str, modules: dict, repos: dict, plan: Path | None) -> None:
    """早期模块允许后续模块延续其提交，整体终审须与当前磁盘完全相符。"""
    if report["status"] != "passed" or report.get("legacy"):
        return
    snap = report["snapshot"]
    try:
        bases = scope_bases(modules, scope)
        if snap["scope"] != scope or bases.keys() != snap["heads"].keys():
            raise ValueError("报告与计划的模块或仓库不匹配")
        if not plan or snap.get("contract") != contract_digest(plan, plan.read_text(encoding="utf-8-sig")):
            raise ValueError("需求、方案、独立检查材料或计划契约已变化，请复核影响范围")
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
