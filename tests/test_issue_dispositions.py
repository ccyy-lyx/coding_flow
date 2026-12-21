from __future__ import annotations

import copy
import json
import unittest

import test_scripts as workflow


class IssueDispositionTests(unittest.TestCase):
    def setUp(self):
        self.flow = workflow.ReviewScopeTests()
        self.flow.setUp()
        self.addCleanup(self.flow.doCleanups)
        self.reviews = self.flow.reviews
        self.plan = self.flow.plan
        self.delivery = self.reviews / "最新提测.md"
        self.delivery.write_text("### 4. 仓库与改动清单\n\n### 5. 实测\n见实测记录。\n", encoding="utf-8")
        self.reference = "审查/证据.md"
        (self.reviews / "证据.md").write_text(
            "# 业务\n成功和失败样例都到达预期终态。\n# 工程\n请求和落库断言通过，权限拒绝后零写入。\n"
            "# 触发\n窄屏首次展示时辅助标点换行，仅影响结果页展示。\n# 替代\n键盘进入详情页确认同一结果。\n"
            "# 累积\n逐模块和组合回归观察主流程、替代路径和禁止结果。\n", encoding="utf-8")
        self.snapshots = {}

    def setup_plan(self, modules=("M1",), choice="standard", **policy):
        self.flow.auto_plan(choice, modules=list(modules), protocol="auto-review-v2", **policy)
        text = self.plan.read_text(encoding="utf-8")
        for number, module in enumerate(modules[1:], start=2):
            text = text.replace("### 2.2", f"| S{number} | {module} 详情 | 已验收 |\n### 2.2")
            text += f"| {module} | server | {self.flow.base} | 干净 | 2026-01-01T12:00:00Z |\n"
        text = text.replace("### 2.3", "| 事件号 | 原编号 | 范围 | 动作 | 结果或原因 | 证据 |\n"
                            "| --- | --- | --- | --- | --- | --- |\n\n### 2.3")
        self.plan.write_text(text, encoding="utf-8")
        self.snapshots.clear()

    def snapshot(self, scope):
        if scope not in self.snapshots:
            self.snapshots[scope] = self.flow.collect("--mode", "module", "--plan", str(self.plan),
                                                      "--module", scope, "--delivery", str(self.delivery))["snapshot"]
        return self.snapshots[scope]

    def event(self, event_id, action, result, issue="M1-1", scope="M1"):
        text = self.plan.read_text(encoding="utf-8")
        row = f"| {event_id} | {issue} | {scope} | {action} | {result} | {self.reference}#累积 |\n"
        self.plan.write_text(text.replace("\n\n### 2.3", "\n" + row + "\n### 2.3"), encoding="utf-8")

    def status(self, scope, record, *, number=1, pending=(), resolved=(), targeted=False):
        path = self.reviews / ("最新审查.md" if scope == "整体" else f"模块审查/{scope}.md")
        kind = "定向复审" if targeted else "完整审查"
        lines = [f"## 第 {number} 轮 {kind}", "审查快照：" + json.dumps(self.snapshot(scope), ensure_ascii=False),
                 "处置记录：" + json.dumps(record, ensure_ascii=False), "待核销：" + (",".join(pending) or "无")]
        if number > 1:
            lines += [f"关联轮次：{number - 1}", "已核销：" + (",".join(resolved) or "无")]
        for axis, label in (("业务契约", "业务派发"), ("工程规范", "工程派发")):
            detail = record["双轴"][axis]
            if "沿用" not in detail:
                lines.append(f"{label}：{scope}-{axis}-{number}")
            blocked = any(item["处置"] in ("必须修复", "待核实") for item in detail.get("发现", {}).values())
            lines += [f"## {axis}审查", "轴结论：" + ("不通过" if blocked else "通过")]
        if targeted:
            lines += ["复审结论：" + ("不通过" if pending else "通过")]
        with path.open("a" if number > 1 else "w", encoding="utf-8") as stream:
            stream.write("\n".join(lines) + "\n")
        return path

    def record(self, *, issue=None, action="可延期", severity="重要", red_lines=()):
        axes = {axis: {"依据": self.reference + anchor, "发现": {}}
                for axis, anchor in (("业务契约", "#业务"), ("工程规范", "#工程"))}
        if issue:
            for axis in axes.values():
                axis["发现"][issue] = {"严重度": severity, "处置": action, "依据": self.reference + "#触发",
                                     "红线": list(red_lines), "根因": "结果页标点"}
        return {"双轴": axes, "实测": dict.fromkeys(("自检", "逐片验证", "风险专项", "全量回归"), self.reference),
                "延期": {}, "累积复核": {"编号": [], "可继续": True, "证据": self.reference + "#累积"}}

    def deferred(self, modules=("M1",), issue="M1-1", event="E1"):
        record = self.record(issue=issue)
        record["延期"][issue] = {
            "触发": "窄屏首次展示", "后果": "辅助标点换行", "影响模块": list(modules),
            "承诺验收全过": True, "目标可达": True, "涉及红线": [], "必需检查全过": True, "累积可通行": True,
            "事实证据": self.reference + "#触发", "验收证据": self.reference + "#业务",
            "替代路径证据": self.reference + "#替代", "红线排查证据": self.reference + "#工程",
            "必查及累积证据": self.reference + "#累积", "负责人": "界面负责人", "修复时机": "下次排版调整",
            "验证办法": "复跑窄屏与键盘路径", "延期依据及范围": "仅影响结果页辅助标点", "登记": event}
        record["累积复核"]["编号"] = [issue]
        return record

    def increment(self, record, event, *changes):
        record["增量"] = {"涉及": list(changes), "差异证据": self.reference + "#触发",
                        "调用方证据": self.reference + "#累积", "原编号": {"M1-1": event}}
        return record

    def test_minor_deferral_survives_all_gates_then_rollback_and_regression_reopen_it(self):
        self.setup_plan()
        self.event("E1", "登记延期", self.snapshot("M1")["fingerprint"])
        record = self.deferred()
        self.status("M1", record)
        self.status("整体", record)
        result = self.flow.audit()
        self.assertTrue(result["release_ready"] and result["test_ready"], result["warnings"])
        self.assertEqual(result["review_gates"], {"模块": {"M1": True}, "整体": True, "合并": True, "测试部署": True})
        self.assertEqual(result["module_dir"]["review"]["deferred"]["M1-1"]["负责人"], "界面负责人")
        self.plan.write_text(self.plan.read_text(encoding="utf-8").replace("已验收", "待人工测试"), encoding="utf-8")
        before_acceptance = self.flow.audit()
        self.assertFalse(before_acceptance["release_ready"])
        self.assertTrue(before_acceptance["review_gates"]["合并"] and before_acceptance["review_gates"]["测试部署"])
        self.event("E2", "人工停机", "测试环境凭据缺失")
        self.event("E3", "延期后回退", "窄屏流程已撤回")
        self.event("E4", "延期后回归", "键盘路径复现缺陷")
        result = self.flow.audit()
        self.assertFalse(result["test_ready"] or result["review_gates"]["合并"])
        for key in ("延期后回退", "延期后回归"):
            self.assertEqual(result["metrics"][key], 1)
        self.assertEqual(result["metrics"]["人工停机原因"], {"测试环境凭据缺失": 1})

    def test_five_conditions_and_critical_evidence_are_individually_required(self):
        self.setup_plan()
        self.event("E1", "登记延期", self.snapshot("M1")["fingerprint"])
        original = self.deferred()
        self.status("整体", original)
        for field, value in (("触发", ""), ("后果", "待补"), ("影响模块", []), ("承诺验收全过", False),
                             ("目标可达", False), ("替代路径证据", self.reference + "#缺失"),
                             ("涉及红线", ["权限隔离"]), ("必需检查全过", False), ("累积可通行", False),
                             ("修复时机", ""), ("验证办法", ""), ("登记", "E404")):
            with self.subTest(field=field):
                record = copy.deepcopy(original)
                record["延期"]["M1-1"][field] = value
                self.status("M1", record)
                audit = self.flow.audit()
                self.assertFalse(audit["test_ready"] or audit["review_gates"]["模块"]["M1"], field)
        self.status("M1", original)
        del original["实测"]["全量回归"]
        self.status("整体", original)
        self.assertFalse(self.flow.audit()["release_ready"])

    def test_redline_and_two_axes_one_original_repair(self):
        self.setup_plan(choice="quick")
        record = self.record(issue="M1-1", action="必须修复", severity="阻塞", red_lines=["权限隔离"])
        path = self.status("M1", record, pending=["M1-1"])
        self.status("整体", self.record())
        audit = self.flow.audit()
        self.assertEqual(audit["module_dir"]["module_reviews"]["M1"]["repair_ids"], ["M1-1"])
        self.assertFalse(audit["test_ready"])
        first = path.read_text(encoding="utf-8")
        self.event("E1", "登记延期", self.snapshot("M1")["fingerprint"])
        self.status("M1", self.increment(self.deferred(), "E1", "仅补证"), number=2, targeted=True)
        self.assertFalse(self.flow.audit()["test_ready"])
        path.write_text(first, encoding="utf-8")
        self.event("E2", "实质回修", "通过")
        self.status("M1", self.increment(self.record(), "E2", "权限"), number=2, targeted=True, resolved=["M1-1"])
        self.assertEqual(self.flow.audit()["metrics"]["按原编号实质回修次数"], {"M1-1": 1})
        different = record["双轴"]["工程规范"]["发现"]
        different["M1-2"] = different.pop("M1-1")
        self.status("M1", record, pending=["M1-1", "M1-2"])
        self.assertIn("同根因", self.flow.audit()["module_dir"]["module_reviews"]["M1"]["detail"])

    def test_evidence_only_and_targeted_reuse_require_exact_axis_version_and_callers(self):
        self.setup_plan(choice="strict")
        pending = self.record(issue="M1-1", action="待核实")
        pending["双轴"]["工程规范"]["发现"].clear()
        path = self.status("M1", pending, pending=["M1-1"])
        first = path.read_text(encoding="utf-8")
        self.status("整体", self.record())
        self.assertFalse(self.flow.audit()["test_ready"])
        (self.flow.repo / "tests").mkdir()
        (self.flow.repo / "tests/test_display.py").write_text(
            "from pathlib import Path\n\ndef test_source_exists():\n"
            "    assert (Path(__file__).parents[1] / 'src/index.py').is_file()\n", encoding="utf-8")
        self.delivery.write_text("### 4. 仓库与改动清单\n- [新增] `server:tests/test_display.py`\n", encoding="utf-8")
        original_fingerprint = self.snapshot("M1")["fingerprint"]
        self.snapshots.clear()
        overall = self.record()
        overall["增量"] = {"涉及": ["仅补证"], "差异证据": self.reference + "#触发",
                        "调用方证据": self.reference + "#累积", "原编号": {}}
        self.status("整体", overall, number=2, targeted=True)
        self.event("E1", "补证", "通过")
        second = self.increment(self.record(), "E1", "仅补证")
        second["双轴"]["工程规范"] = {"沿用": {"轮次": 1, "指纹": original_fingerprint},
                                 "依据": self.reference + "#工程"}
        self.status("M1", second, number=2, targeted=True, resolved=["M1-1"])
        audit = self.flow.audit()
        self.assertTrue(audit["test_ready"], audit["test_warnings"])
        self.assertEqual(audit["metrics"]["模块独立审查次数"], {"M1": 2})
        self.assertEqual(audit["metrics"]["实质回修"], 0)
        for key in ("共享契约", "权限", "数据", "跨模块依赖", "过期引用", "缺调用方", "代码已改"):
            with self.subTest(key=key):
                path.write_text(first, encoding="utf-8")
                modified = copy.deepcopy(second)
                if key == "过期引用":
                    modified["双轴"]["工程规范"]["沿用"]["指纹"] = "0" * 64
                elif key == "缺调用方":
                    del modified["增量"]["调用方证据"]
                elif key == "代码已改":
                    (self.flow.repo / "src/index.py").write_text("changed\n", encoding="utf-8")
                    with self.delivery.open("a", encoding="utf-8") as stream:
                        stream.write("- [修改] `server:src/index.py`\n")
                    self.snapshots.clear()
                else:
                    modified["增量"]["涉及"] = [key]
                self.status("M1", modified, number=2, targeted=True, resolved=["M1-1"])
                self.assertFalse(self.flow.audit()["review_gates"]["模块"]["M1"])

    def test_cross_module_cumulative_set_and_stale_scope(self):
        modules = ("M1", "M2")
        self.setup_plan(modules)
        self.event("E1", "登记延期", self.snapshot("M1")["fingerprint"])
        decision = self.deferred(modules)
        self.status("M1", decision)
        self.status("M2", self.record())
        self.status("整体", decision)
        audit = self.flow.audit()
        self.assertTrue(audit["review_gates"]["模块"]["M1"])
        self.assertFalse(audit["test_ready"] or audit["review_gates"]["模块"]["M2"])
        self.status("M2", decision)
        self.status("整体", self.record())
        self.assertFalse(self.flow.audit()["review_gates"]["测试部署"])
        self.status("整体", decision)
        self.assertTrue(self.flow.audit()["review_gates"]["合并"])
        mismatch = copy.deepcopy(decision)
        mismatch["延期"]["M1-1"]["负责人"] = "另一人"
        self.status("整体", mismatch)
        self.assertFalse(self.flow.audit()["release_ready"])
        self.status("整体", decision)
        with (self.reviews / "模块审查/M1.md").open("a", encoding="utf-8") as stream:
            stream.write("## 第 2 轮 定向复审\n缺少本次快照\n")
        self.assertFalse(self.flow.audit()["review_gates"]["模块"]["M2"])

    def test_two_failed_repairs_require_escalation_third_fuses_across_scopes(self):
        self.setup_plan()
        record = self.record(issue="M1-1", action="必须修复")
        self.status("M1", record, pending=["M1-1"])
        self.status("整体", self.record())
        for count in (1, 2):
            self.event(f"E{count}", "实质回修", "未过")
            self.status("M1", self.increment(copy.deepcopy(record), f"E{count}", "局部实现"),
                        number=count + 1, targeted=True, pending=["M1-1"])
        audit = self.flow.audit()
        self.assertIn("两次未过待攻坚", " ".join(audit["warnings"]))
        self.assertEqual(audit["metrics"]["实质回修"], 2)
        self.assertEqual(audit["metrics"]["模块独立审查次数"]["M1"], 3)
        second = self.plan.read_text(encoding="utf-8")
        self.event("E3", "实质回修", "未过")
        self.assertIn("先攻坚", self.flow.audit()["plan"]["issue_event_error"])
        self.plan.write_text(second, encoding="utf-8")
        self.event("E3", "攻坚", "确认调用方缓存仍命中旧值")
        self.event("E4", "实质回修", "未过", scope="整体")
        audit = self.flow.audit()
        self.assertFalse(audit["test_ready"] or audit["review_gates"]["合并"])
        self.assertIn("三次未过熔断", " ".join(audit["warnings"]))
        self.event("E5", "登记延期", self.snapshot("M1")["fingerprint"])
        self.assertIn("不能以延期", self.flow.audit()["plan"]["issue_event_error"])

    def test_individual_delays_cannot_override_failed_combined_flow(self):
        self.setup_plan(("M1", "M2"))
        first = self.deferred()
        second = self.deferred(("M2",), "M2-1", "E2")
        for axis in second["双轴"].values():
            axis["发现"]["M2-1"]["根因"] = "详情页焦点"
        self.event("E1", "登记延期", self.snapshot("M1")["fingerprint"])
        self.event("E2", "登记延期", self.snapshot("M2")["fingerprint"], issue="M2-1", scope="M2")
        self.status("M1", first)
        self.status("M2", second)
        combined = copy.deepcopy(first)
        combined["延期"].update(second["延期"])
        combined["累积复核"].update(编号=["M1-1", "M2-1"], 可继续=False)
        for axis, detail in combined["双轴"].items():
            detail["发现"].update(second["双轴"][axis]["发现"])
        combined["双轴"]["业务契约"]["发现"]["JOIN-1"] = {
            "严重度": "阻塞", "处置": "必须修复", "红线": [], "依据": self.reference + "#累积"}
        self.status("整体", combined, pending=["JOIN-1"])
        result = self.flow.audit()
        self.assertEqual(result["review_gates"]["模块"], {"M1": True, "M2": True})
        self.assertEqual(result["module_dir"]["review"]["repair_ids"], ["JOIN-1"])
        self.assertFalse(result["test_ready"] or result["review_gates"]["整体"] or result["review_gates"]["测试部署"])
        del combined["双轴"]["业务契约"]["发现"]["JOIN-1"]
        self.status("整体", combined)
        self.assertIn("累积影响", self.flow.audit()["module_dir"]["review"]["detail"])

    def test_minor_only_rereview_counts_once_after_actual_repair(self):
        self.setup_plan()
        self.event("E1", "登记延期", self.snapshot("M1")["fingerprint"])
        self.status("M1", self.deferred())
        self.event("E2", "实质回修", "通过")
        self.status("M1", self.increment(self.record(), "E2", "局部实现"), number=2,
                    targeted=True, resolved=["M1-1"])
        self.status("整体", self.record())
        audit = self.flow.audit()
        self.assertTrue(audit["test_ready"], audit["test_warnings"])
        self.assertEqual(audit["metrics"]["纯小缺陷复审"], 1)
        self.assertEqual(audit["metrics"]["实质回修"], 1)

    def test_project_limit_and_missing_event_ledger_fail_closed(self):
        self.setup_plan()
        baseline = self.flow.ws / ".agents/rules/项目基线.md"
        baseline.parent.mkdir(parents=True)
        baseline.write_text("| 配置项 | 当前设定 |\n| --- | --- |\n| auto_max_fix_rounds | 1 |\n", encoding="utf-8")
        self.event("E1", "实质回修", "未过")
        self.status("M1", self.record())
        self.status("整体", self.record())
        audit = self.flow.audit()
        self.assertIn("达到项目回修上限熔断", " ".join(audit["warnings"]))
        self.assertFalse(audit["review_gates"]["合并"])
        self.plan.write_text(self.plan.read_text(encoding="utf-8").replace("| 事件号 |", "| 原流水 |"), encoding="utf-8")
        self.assertIn("逐问题事件表", self.flow.audit()["plan"]["issue_event_error"])

    def test_legacy_step_phase1_and_skip_cannot_borrow_deferral(self):
        for legacy in ({}, {"protocol": "phase1-auto"}):
            self.flow.auto_plan("standard", **legacy)
            for scope in ("M1", "整体"):
                path = self.reviews / ("最新审查.md" if scope == "整体" else "模块审查/M1.md")
                path.write_text(self.flow.batch_report(scope), encoding="utf-8")
            self.assertTrue(self.flow.audit()["ready"])
            with path.open("a", encoding="utf-8") as stream:
                stream.write("处置记录：{}\n")
            self.assertFalse(self.flow.audit()["test_ready"])
        self.setup_plan()
        for scope in ("M1", "整体"):
            path = self.reviews / ("最新审查.md" if scope == "整体" else "模块审查/M1.md")
            path.write_text(self.flow.batch_report(scope), encoding="utf-8")
        self.assertFalse(self.flow.audit()["test_ready"])
        self.flow.auto_plan("standard", mode="step", protocol="auto-review-v2")
        self.assertFalse(self.flow.audit()["test_ready"])
        self.setup_plan(choice="skip")
        for scope in ("M1", "整体"):
            path = self.reviews / ("最新审查.md" if scope == "整体" else "模块审查/M1.md")
            path.write_text(self.flow.batch_report(scope, True), encoding="utf-8")
        audit = self.flow.audit()
        self.assertTrue(audit["test_ready"], audit["test_warnings"])
        self.assertFalse(audit["release_ready"] or audit["review_gates"]["测试部署"])
        self.assertEqual(audit["module_dir"]["review"]["status"], "skipped")
