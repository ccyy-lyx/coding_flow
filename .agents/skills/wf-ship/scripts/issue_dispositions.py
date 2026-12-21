"""按新版 auto 批次核验逐问题处置、累计回修和跨范围延期。"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from review_scope import recorded_value, table_rows


AXES = {"业务契约": "业务派发", "工程规范": "工程派发"}
RED_LINES = {"权限隔离", "敏感信息", "数据完整性", "不可逆操作", "项目强制门禁"}
SHARED_CHANGES = {"共享契约", "权限", "数据", "跨模块依赖"}
OPEN = {"必须修复", "待核实"}
ID = re.compile(r"[A-Za-z0-9_-]+")


def evidence(root: Path, reference: object) -> None:
    if not recorded_value(reference):
        raise ValueError("缺少可定位的实测证据")
    filename, separator, anchor = reference.partition("#")
    relative = Path(filename)
    location = (root / relative).resolve()
    if relative.anchor or not location.is_relative_to(root) or not location.is_file() or not location.stat().st_size:
        raise ValueError(f"缺少可读取的证据 {reference}")
    if separator:
        lines = location.read_text(encoding="utf-8-sig").splitlines()
        if re.fullmatch(r"L[1-9]\d*", anchor):
            line = int(anchor[1:])
            if line <= len(lines) and lines[line - 1].strip():
                return
        else:
            for index, line in enumerate(lines):
                if re.fullmatch(r"#{1,6}\s+" + re.escape(anchor), line.strip()) and anchor:
                    for content in lines[index + 1:]:
                        if re.match(r"^#{1,6}\s", content):
                            break
                        if content.strip():
                            return
        raise ValueError(f"证据定位为空或不存在 {reference}")
    if location.suffix.lower() in {".md", ".txt", ".log", ".json", ".csv"}:
        if not location.read_text(encoding="utf-8-sig").strip():
            raise ValueError(f"证据文件为空 {reference}")


def mapping(value: object, label: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{label}须为对象")
    return value


def names(value: object, allowed: set, label: str) -> set:
    if not isinstance(value, list) or not all(isinstance(item, str) and item in allowed for item in value):
        raise ValueError(f"{label}超出允许范围")
    if len(set(value)) != len(value):
        raise ValueError(f"{label}重复")
    return set(value)


def repair_limit(plan: Path, workspace: Path) -> int:
    limits = [3]
    baseline = workspace / ".agents/rules/项目基线.md"
    if baseline.is_file():
        limits.extend(int(row["当前设定"]) for row in table_rows(baseline.read_text(encoding="utf-8-sig"), "配置项")
                      if row["配置项"] == "auto_max_fix_rounds" and row.get("当前设定", "").isdecimal())
    if not all(limits):
        raise ValueError(f"{plan.name} 的项目回修上限须为正整数")
    return min(limits)


def read_events(text: str, root: Path, modules: list, limit: int) -> tuple[dict, dict]:
    events, issues = {}, {}
    scopes = {*modules, "整体"}
    headers = [line for line in text.splitlines() if re.match(r"^\|\s*事件号\s*\|", line)]
    if len(headers) != 1 or [cell.strip() for cell in headers[0].strip("| ").split("|")] != [
            "事件号", "原编号", "范围", "动作", "结果或原因", "证据"]:
        raise ValueError("新版 03 §2.2 需要唯一的逐问题事件表，空表表示本批尚无事件")
    for row in table_rows(text, "事件号"):
        event_id = row["事件号"]
        if event_id == "—" and all(value == "—" for value in row.values()):
            continue
        issue, scope, action, result = (row.get(key, "") for key in ("原编号", "范围", "动作", "结果或原因"))
        if not ID.fullmatch(event_id) or event_id in events or not ID.fullmatch(issue) or scope not in scopes:
            raise ValueError(f"事件号、原编号或范围无效 {event_id}")
        evidence(root, row.get("证据"))
        state = issues.setdefault(issue, {"实质回修": 0, "未过": 0, "攻坚": False, "熔断": False,
                                         "待解决": False, "延期": None, "范围": []})
        if scope not in state["范围"]:
            state["范围"].append(scope)
        if action == "实质回修":
            if state["熔断"] or (state["未过"] >= 2 and not state["攻坚"]):
                raise ValueError(f"{issue} 须先攻坚或由用户裁决熔断")
            if result not in ("通过", "未过"):
                raise ValueError(f"{event_id} 缺少实测结果")
            state["实质回修"] += 1
            state["待解决"] = result == "未过"
            state["延期"] = None
            if result == "未过":
                state["未过"] += 1
                state["熔断"] = state["未过"] >= limit
            else:
                state.pop("已回退", None)
        elif action == "补证":
            if result not in ("通过", "未过"):
                raise ValueError(f"{event_id} 缺少补证结果")
            if state["未过"] == 0:
                state["待解决"] = result == "未过"
                if result == "通过":
                    state.pop("已回退", None)
        elif action == "攻坚":
            if state["未过"] != 2 or state["熔断"] or not recorded_value(result):
                raise ValueError(f"{issue} 攻坚须关联第二次未过和新方案")
            state["攻坚"] = True
        elif action == "人工解锁":
            if not state["熔断"] or not recorded_value(result):
                raise ValueError(f"{issue} 需要熔断后的用户决定及出处")
            state["熔断"] = False
        elif action == "登记延期":
            if state["未过"] >= min(2, limit) or state.get("已回退") or not re.fullmatch(r"[0-9a-f]{64}", result):
                raise ValueError(f"{issue} 不能以延期替代攻坚、回归修复或熔断，登记须绑定原轮指纹")
            state["延期"] = event_id
            state["待解决"] = False
        elif action in ("延期后回退", "延期后回归"):
            if not state.get("曾延期") or not recorded_value(result):
                raise ValueError(f"{issue} 缺少原延期或实际回退、回归情况")
            state.update(已回退=True, 待解决=True, 延期=None)
        elif action != "人工停机" or not recorded_value(result):
            raise ValueError(f"{event_id} 未知动作或缺少人工停机原因")
        if action == "登记延期":
            state["曾延期"] = True
        events[event_id] = row
    return events, issues


def axis_findings(record: dict, root: Path) -> dict:
    evidence(root, record.get("依据"))
    findings = mapping(record.get("发现"), "分轴发现")
    for issue, raw in findings.items():
        finding = mapping(raw, issue)
        severity, action = finding.get("严重度"), finding.get("处置")
        if not ID.fullmatch(issue) or severity not in ("阻塞", "重要", "建议") or action not in (*OPEN, "可延期", "建议"):
            raise ValueError(f"{issue} 缺少原严重度或有效处置")
        red_lines = names(finding.get("红线"), RED_LINES, f"{issue} 红线")
        if ((severity == "阻塞" or red_lines) and action not in OPEN) or (action == "建议" and severity != "建议"):
            raise ValueError(f"{issue} 的红线或严重度不能按{action}放行")
        evidence(root, finding.get("依据"))
    return findings


def check_deferral(issue: str, record: dict, root: Path, snapshot: dict, events: dict) -> None:
    if not all(recorded_value(record.get(key)) for key in
               ("触发", "后果", "负责人", "修复时机", "验证办法", "延期依据及范围")):
        raise ValueError(f"{issue} 缺少事实、责任人或延期跟踪依据")
    affected = names(record.get("影响模块"), set(snapshot["auto_code_review"]["modules"]), f"{issue} 影响模块")
    if not affected or (snapshot["scope"] != "整体" and snapshot["scope"] not in affected):
        raise ValueError(f"{issue} 延期不适用于本范围")
    if record.get("涉及红线") != [] or not all(record.get(key) is True for key in
                                             ("承诺验收全过", "目标可达", "必需检查全过", "累积可通行")):
        raise ValueError(f"{issue} 不满足五项延期门槛")
    for key in ("事实证据", "验收证据", "替代路径证据", "红线排查证据", "必查及累积证据"):
        evidence(root, record.get(key))
    event = events.get(record.get("登记"))
    if not event or event["原编号"] != issue or event["动作"] != "登记延期":
        raise ValueError(f"{issue} 缺少主管按原编号登记的延期")


def check_round(record: dict, root: Path, snapshot: dict, verdicts: dict, number: int,
                targeted: bool, prior: dict, outstanding: set, events: dict) -> dict:
    if targeted and not prior:
        raise ValueError("定向复审须先有本范围的完整独立双轴记录")
    scope = snapshot["scope"]
    actual = mapping(record.get("实测"), "本轮实测")
    for key in ("自检", "逐片验证", "风险专项", *(("全量回归",) if scope == "整体" else ())):
        evidence(root, actual.get(key))
    axes = mapping(record.get("双轴"), "双轴核验")
    if axes.keys() != AXES.keys():
        raise ValueError("处置记录须保留两轴独立依据")
    previous_issues = prior.get("待核销", set())
    old_deferred = prior.get("延期", {})
    increment = record.get("增量")
    references, changes = {}, set()
    if targeted or previous_issues or (old_deferred and number > 1):
        change = mapping(increment, "复核增量")
        changes = names(change.get("涉及"), SHARED_CHANGES | {"局部实现", "仅补证", "等价存档"}, "变更类别")
        if not changes:
            raise ValueError("复核增量缺少变更类别")
        if changes <= {"仅补证", "等价存档"} and snapshot["implementation"] != prior["实现版本"]:
            raise ValueError("实现版本已改变，不能将本轮全部记为仅补证或等价存档")
        for key in ("差异证据", "调用方证据"):
            evidence(root, change.get(key))
        references = mapping(change.get("原编号"), "原编号与事件关联")
    elif increment is not None:
        raise ValueError("无前轮问题的完整审查不应代记回修")
    origins, findings, fresh, blockers, deferred_ids = {}, {}, set(), set(), set()
    for axis, raw in axes.items():
        detail = mapping(raw, axis)
        if "沿用" in detail:
            evidence(root, detail.get("依据"))
            previous_axis = prior.get("轴", {}).get(axis, {})
            if (not targeted or changes & SHARED_CHANGES or set(detail) != {"沿用", "依据"}
                    or detail["沿用"] != previous_axis.get("版本") or not previous_axis
                    or verdicts[axis] != previous_axis["结论"]):
                raise ValueError(f"{axis} 沿用的独立轮次、指纹、结论或影响范围不符")
            origins[axis] = previous_axis
        else:
            current = axis_findings(detail, root)
            origins[axis] = {"版本": {"轮次": number, "指纹": snapshot["fingerprint"]},
                             "结论": verdicts[axis], "发现": current}
            fresh.add(axis)
        current = origins[axis]["发现"]
        blocked = {issue for issue, finding in current.items() if finding["处置"] in OPEN}
        if bool(blocked) != (verdicts[axis] == "不通过"):
            raise ValueError(f"{axis} 的独立结论与该轴必须修复、待核实项不符")
        blockers.update(blocked)
        deferred_ids.update(issue for issue, finding in current.items() if finding["处置"] == "可延期")
        for issue, finding in current.items():
            findings.setdefault(issue, []).append(finding)
    if not fresh or blockers != outstanding:
        raise ValueError("须有独立复核，待核销须等于两轴必须修复及待核实编号的并集")
    deferred = mapping(record.get("延期"), "延期清单")
    if deferred.keys() != deferred_ids - blockers:
        raise ValueError("延期清单与两轴逐项处置不符")
    for issue, decision in deferred.items():
        check_deferral(issue, mapping(decision, issue), root, snapshot, events)
    cumulative = mapping(record.get("累积复核"), "累积影响")
    if names(cumulative.get("编号"), set(deferred), "累积编号") != deferred.keys():
        raise ValueError("累积复核漏项")
    if type(cumulative.get("可继续")) is not bool or (not cumulative["可继续"] and not blockers):
        raise ValueError("累积影响妨碍流程时须登记待核销问题并判不通过")
    evidence(root, cumulative.get("证据"))
    carried = set(old_deferred) - set(deferred)
    required_refs = (previous_issues - outstanding) | carried
    if snapshot["implementation"] != prior.get("实现版本") and changes & (SHARED_CHANGES | {"局部实现"}):
        has_repair = any(events.get(event_id, {}).get("动作") == "实质回修" for event_id in references.values())
        if prior and (previous_issues or carried) and not has_repair:
            raise ValueError("实现已变化，需要登记实质回修并区分受影响的问题")
    if not required_refs <= references.keys() or not references.keys() <= previous_issues | set(old_deferred):
        raise ValueError("定向核销须关联原编号及相应事件")
    for issue, event_id in references.items():
        event = events.get(event_id)
        if not event or event["原编号"] != issue:
            raise ValueError(f"{issue} 的增量缺少对应事件")
        action = event["动作"]
        if issue in deferred and action == "登记延期" and deferred[issue]["登记"] == event_id:
            continue
        if issue in outstanding and action in ("延期后回退", "延期后回归"):
            continue
        if action not in ("实质回修", "补证") or (event["结果或原因"] == "未过") != (issue in outstanding):
            raise ValueError(f"{issue} 未按实测结果核销或结转")
        if action == "实质回修" and changes <= {"仅补证", "等价存档"}:
            raise ValueError(f"{issue} 补证或等价存档不能计实质回修")
        if action == "补证" and changes == {"局部实现"}:
            raise ValueError(f"{issue} 须明确补证差异并核实该编号的实现未动")
    prior_minor = set(old_deferred)
    minor_candidates = prior_minor | set(deferred)
    return {"轴": origins, "待核销": blockers, "延期": deferred, "发现": findings, "新派轴": fresh,
            "实现版本": snapshot["implementation"],
            "关联事件": references, "纯小缺陷复审": bool(targeted and references and not blockers
                                                 and references.keys() <= minor_candidates
                                                 and not (set(findings) - prior.get("发现", {}).keys()))}


def disposition_gates(plan: dict, reports: dict) -> dict:
    issues = plan.get("issue_states", {})
    notes = {scope: [] for scope in reports}
    roots, registrations, dispatches = {}, {}, {}
    events = plan.get("issue_events", {})
    last_repair = {row["原编号"]: event_id for event_id, row in events.items()
                   if row["动作"] in ("实质回修", "补证", "登记延期")}
    hard_issues = {issue for report in reports.values() for issue in report.get("hard_issues", [])}
    skip = plan["auto_code_review"]["choice"] == "skip"
    for scope, report in reports.items():
        for dispatch in report.get("dispatches", []):
            if dispatch in dispatches:
                for affected in (dispatches[dispatch], scope):
                    notes[affected].append(f"跨范围重复使用独立派发 {dispatch}")
            dispatches[dispatch] = scope
        for key, issue in report.get("root_ids", {}).items():
            if roots.setdefault(key, issue) != issue:
                for affected in notes.values():
                    affected.append(f"同一已知根因 {key} 出现多个原编号")
        if report.get("status") == "passed" and not report.get("legacy"):
            registrations.update(report.get("registrations", {}))
        expected = "skipped" if skip else "passed"
        if report.get("status") != expected or report.get("legacy"):
            notes[scope].append(report.get("detail", "缺少有效独立审查"))
    for scope, report in reports.items():
        decisions = report.get("deferred", {})
        for issue, decision in decisions.items():
            if issue in hard_issues:
                notes[scope].append(f"{issue} 已确认命中红线或阻塞，不能延期")
            event_id = decision["登记"]
            if issues.get(issue, {}).get("延期") != event_id or registrations.get(event_id) != decision:
                notes[scope].append(f"{issue} 延期登记与原范围、指纹、条件或最新处置不符")
        for issue, state in issues.items():
            event_id = state["延期"]
            origin = registrations.get(event_id) if event_id else None
            involved = set(state["范围"]) | set((origin or {}).get("影响模块", []))
            if scope != "整体" and scope not in involved:
                continue
            if state["熔断"] or state["待解决"]:
                reason = ("两次未过待攻坚" if state["未过"] >= 2 and not state["攻坚"] else "待解决")
                if state["熔断"]:
                    reason = "三次未过熔断" if state["未过"] >= 3 else "达到项目回修上限熔断"
                notes[scope].append(f"{issue} {reason}")
            if event_id and (not origin or decisions.get(issue) != origin):
                notes[scope].append(f"{issue} 缺少原登记或本范围累积复核")
        for event_id, row in events.items():
            if (row["范围"] == scope and row["动作"] == "登记延期" and event_id not in registrations):
                notes[scope].append(f"{row['原编号']} 主管登记的指纹缺少原轮独立结论")
        for issue, closed_event in report.get("closures", {}).items():
            if last_repair.get(issue) != closed_event:
                notes[scope].append(f"{issue} 最近回修或补证尚未关联独立复审")
        if plan.get("issue_event_error"):
            notes[scope].append(plan["issue_event_error"])
    return notes


def disposition_metrics(plan: dict, reports: dict) -> dict:
    events = list(plan.get("issue_events", {}).values())
    valid = bool(reports) and all(report.get("status") in ("passed", "failed") and "rounds" in report
                                  and "minor_rereviews" in report for report in reports.values())
    return {
        "模块独立审查次数": {scope: 0 if report.get("status") == "skipped" else report.get("rounds")
                       for scope, report in reports.items() if scope != "整体"},
        "按原编号实质回修次数": {issue: state["实质回修"] for issue, state in plan.get("issue_states", {}).items()},
        "实质回修": sum(row["动作"] == "实质回修" for row in events),
        "人工停机原因": dict(Counter(row["结果或原因"] for row in events if row["动作"] == "人工停机")),
        "纯小缺陷复审": sum(report["minor_rereviews"] for report in reports.values()) if valid else None,
        "延期后回退": sum(row["动作"] == "延期后回退" for row in events),
        "延期后回归": sum(row["动作"] == "延期后回归" for row in events),
    }
