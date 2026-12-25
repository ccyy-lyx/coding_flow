#!/usr/bin/env python3
"""Automated regression tests for wf-init, wf-review, and wf-ship read-only scripts."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROBE_SCRIPT = ROOT / ".agents" / "skills" / "wf-init" / "scripts" / "probe_workspace.py"
PREFLIGHT_SCRIPT = ROOT / ".agents" / "skills" / "wf-review" / "scripts" / "preflight.py"
HANDOFF_SCRIPT = ROOT / ".agents" / "skills" / "wf-ship" / "scripts" / "handoff_audit.py"


def run_cmd(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def init_git_repo(repo_dir: Path, initial_files: dict[str, str], branch: str = "main") -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    assert run_cmd(["git", "init", "-b", branch], repo_dir).returncode == 0
    assert run_cmd(["git", "config", "user.name", "Test Bot"], repo_dir).returncode == 0
    assert run_cmd(["git", "config", "user.email", "test@example.com"], repo_dir).returncode == 0
    for rel, content in initial_files.items():
        fp = repo_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
    assert run_cmd(["git", "add", "."], repo_dir).returncode == 0
    assert run_cmd(["git", "commit", "-m", "init"], repo_dir).returncode == 0


class TestWorkflowScripts(unittest.TestCase):
    def test_probe_workspace_multi_repo_and_env_hygiene(self) -> None:
        """验证多仓探测能识别技术栈、候选命令、整包 dist 提示以及未忽略的 .env 文件。"""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            init_git_repo(
                ws / "demo-web",
                {
                    "package.json": json.dumps(
                        {
                            "name": "demo-web",
                            "scripts": {"dev": "vite", "lint": "eslint .", "build": "vite build"},
                            "dependencies": {"vue": "^3.5.0"},
                            "devDependencies": {"vite": "^6.0.0"},
                        }
                    ),
                    "README.md": "所有页面一次构建，公共依赖输出到 dist/assets/，整份 dist 一起部署。",
                    ".gitignore": "node_modules/\ndist/\n",
                },
            )
            (ws / "demo-web" / ".env").write_text("SECRET=123456\n", encoding="utf-8")

            init_git_repo(
                ws / "demo-api",
                {
                    "pyproject.toml": "[tool.pytest.ini_options]\n[tool.ruff]\n",
                    "tests/test_ok.py": "def test_ok(): assert True\n",
                },
            )

            proc = run_cmd([sys.executable, "-B", str(PROBE_SCRIPT), "--workspace", str(ws), "--json"], ws)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["layout"], "多仓工作区")
            self.assertEqual(len(data["repos"]), 2)

            web_probe = next(r for r in data["repos"] if r["name"] == "demo-web")
            self.assertIn("Vue", web_probe["stacks"])
            self.assertIn(".env", web_probe["unignored_env_files"])
            self.assertTrue(any("dist/assets" in n for n in web_probe["notes"]))

            api_probe = next(r for r in data["repos"] if r["name"] == "demo-api")
            cmd_strings = [c["command"] for c in api_probe["candidate_commands"]]
            self.assertIn("pytest", cmd_strings)
            self.assertIn("ruff check .", cmd_strings)

    def test_preflight_working_catches_untracked_secrets_hygiene_and_zero_false_positives(self) -> None:
        """验证 working 模式能捕获未跟踪新文件、jwt-key、私钥、冲突标记、越界与原型误入，且不误报安全占位符。"""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            init_git_repo(
                ws,
                {
                    "src/app.py": "def hello():\n    return 'ok'\n",
                    "legacy/old_test.py": "assert True\n",
                    ".env.example": "JWT_KEY=changeme\nAPI_KEY=${API_KEY}\n",
                },
            )

            # Untracked file containing multiple real violations
            (ws / "src" / "bad.py").write_text(
                "\n".join(
                    [
                        'jwt_key = "realSuperSecret999"',
                        'private_ip = "10.20.30.40"',
                        'console_marker = "ok"',
                        "breakpoint()",
                        "<<<<<<< HEAD",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            # Safe file with placeholders only (must produce ZERO findings)
            (ws / "src" / "safe.py").write_text(
                "\n".join(
                    [
                        'jwt_key = "${JWT_KEY}"',
                        'password = "changeme"',
                        'api_key = os.environ.get("API_KEY")',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            # Throwaway prototype placed in src/ (violation) vs inside .docs/ (allowed)
            (ws / "src" / "prototype.html").write_text("<html></html>\n", encoding="utf-8")
            proto_ok = ws / ".docs" / "demo" / "原型" / "prototype.html"
            proto_ok.parent.mkdir(parents=True, exist_ok=True)
            proto_ok.write_text("<html></html>\n", encoding="utf-8")
            # Local .env file (violation) vs standard Vite .env.development without secrets (allowed)
            (ws / ".env").write_text("PASSWORD=realpass123\n", encoding="utf-8")
            (ws / ".env.development").write_text("VITE_APP_TITLE=DemoApp\n", encoding="utf-8")
            # Touch forbidden legacy file
            (ws / "legacy" / "old_test.py").write_text("assert False\n", encoding="utf-8")
            # Leaked private IP in .docs markdown
            docs_dir = ws / ".docs" / "demo"
            docs_dir.mkdir(parents=True, exist_ok=True)
            (docs_dir / "04-demo-交付说明.md").write_text("内网地址：192.168.8.88\n", encoding="utf-8")
            delivery_md = docs_dir / "审查" / "最新提测.md"
            delivery_md.parent.mkdir(parents=True)
            delivery_md.write_text("已改：src/safe.py\n", encoding="utf-8")

            proc = run_cmd(
                [
                    sys.executable,
                    "-B",
                    str(PREFLIGHT_SCRIPT),
                    "--workspace",
                    str(ws),
                    "--repos",
                    ".",
                    "--mode",
                    "working",
                    "--delivery",
                    str(delivery_md),
                    "--forbidden-paths",
                    "legacy/old_test.py",
                    "--scan-docs",
                    str(docs_dir),
                    "--json",
                ],
                ws,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            rep = data["repos"][0]

            file_paths = {f["path"]: f["status"] for f in rep["files"]}
            self.assertEqual(file_paths.get("src/bad.py"), "untracked")
            self.assertEqual(file_paths.get("src/safe.py"), "untracked")

            rule_ids = {f["rule_id"] for f in rep["findings"]}
            self.assertIn("MECH-SEC-01", rule_ids)
            self.assertIn("MECH-SEC-02", rule_ids)
            self.assertIn("MECH-SEC-03", rule_ids)
            self.assertIn("MECH-GIT-01", rule_ids)
            self.assertIn("MECH-HYG-01", rule_ids)
            self.assertIn("MECH-HYG-03", rule_ids)
            self.assertIn("MECH-SCOPE-01", rule_ids)

            # Zero false positives on safe.py, .docs prototype.html, and public .env.development
            safe_findings = [f for f in rep["findings"] if f["file"] == "src/safe.py"]
            self.assertEqual(safe_findings, [])
            docs_proto_findings = [f for f in rep["findings"] if f["file"].startswith(".docs/")]
            self.assertEqual(docs_proto_findings, [])
            dev_env_findings = [f for f in rep["findings"] if f["file"] == ".env.development"]
            self.assertEqual(dev_env_findings, [])

            # Delivery cross-check catches unmentioned src/bad.py
            unmentioned = data["delivery_check"]["unmentioned_files"]
            self.assertTrue(any("src/bad.py" in item for item in unmentioned))

            # Doc scan catches leaked IP in .docs
            self.assertTrue(any(f["rule_id"] == "MECH-SEC-02" for f in data["doc_findings"]))

    def test_preflight_range_mode_uses_merge_base_not_two_dot_tip(self) -> None:
        """验证 range 模式基于 merge-base 比较，主干新增提交不会被误算为当前分支改动。"""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            init_git_repo(ws, {"base.txt": "v1\n"}, branch="main")
            assert run_cmd(["git", "checkout", "-b", "feature/demo"], ws).returncode == 0
            (ws / "feature_only.py").write_text("x = 1\n", encoding="utf-8")
            assert run_cmd(["git", "add", "."], ws).returncode == 0
            assert run_cmd(["git", "commit", "-m", "feat"], ws).returncode == 0

            # Advance main with a teammate commit after branching
            assert run_cmd(["git", "checkout", "main"], ws).returncode == 0
            (ws / "teammate_on_main.py").write_text("y = 2\n", encoding="utf-8")
            assert run_cmd(["git", "add", "."], ws).returncode == 0
            assert run_cmd(["git", "commit", "-m", "main move"], ws).returncode == 0

            assert run_cmd(["git", "checkout", "feature/demo"], ws).returncode == 0

            proc = run_cmd(
                [
                    sys.executable,
                    "-B",
                    str(PREFLIGHT_SCRIPT),
                    "--workspace",
                    str(ws),
                    "--repos",
                    ".",
                    "--mode",
                    "range",
                    "--base",
                    "main",
                    "--head",
                    "HEAD",
                    "--json",
                ],
                ws,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            files = [f["path"] for f in data["repos"][0]["files"]]
            self.assertEqual(files, ["feature_only.py"])
            self.assertIsNotNone(data["repos"][0]["merge_base"])

    def test_handoff_audit_parses_plan_review_verdict_and_doc_secrets(self) -> None:
        """验证 handoff_audit 能解析 03 账本、联动识别审查不通过结论并扫描 .docs 脱敏告警。"""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            init_git_repo(ws, {"app.py": "print('ready')\n"}, branch="main")
            assert run_cmd(["git", "checkout", "-b", "feature/ship"], ws).returncode == 0
            (ws / "migration.sql").write_text("CREATE TABLE t (id INT);\n", encoding="utf-8")
            assert run_cmd(["git", "add", "."], ws).returncode == 0
            assert run_cmd(["git", "commit", "-m", "add migration"], ws).returncode == 0

            mod_dir = ws / ".docs" / "测试模块"
            (mod_dir / "审查").mkdir(parents=True)
            plan_file = mod_dir / "03-测试模块-实现切片计划.md"
            plan_file.write_text(
                "\n".join(
                    [
                        "## 2. 切片总览、6 态进度账本",
                        "### 2.1 切片总览与进度账本",
                        "| 编号 | 功能模块分组 | 切片标题 | 状态 |",
                        "| --- | --- | --- | --- |",
                        "| S1 | M1 | 核心功能 | 已验收 |",
                        "| `S2` | M2 | 扩展功能 | 待人工测试 |",
                        "## 5. 执行中变更与受阻登记",
                        "| 日期 | 受影响切片 | 变更或受阻描述 | 覆盖条款 | 处理状态 |",
                        "| --- | --- | --- | --- | --- |",
                        "| 2026-12-06 | S1 | 调整上限 | 回写 02 | 已拍板(覆盖契约) |",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            review_file = mod_dir / "审查" / "最新审查.md"
            review_file.write_text(
                "## 业务契约审查\n- **轴结论**：`不通过`（阻塞: 1）\n## 工程规范审查\n- **轴结论**：`通过`\n",
                encoding="utf-8",
            )
            (mod_dir / "01-测试模块-需求说明.md").write_text(
                "误贴密钥：jwt-key: realSecretKey987654\n", encoding="utf-8"
            )

            proc = run_cmd(
                [
                    sys.executable,
                    "-B",
                    str(HANDOFF_SCRIPT),
                    "--workspace",
                    str(ws),
                    "--repos",
                    ".",
                    "--plan",
                    str(plan_file),
                    "--module-dir",
                    str(mod_dir),
                    "--json",
                ],
                ws,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)

            self.assertEqual(data["plan"]["total_slices"], 2)
            self.assertEqual(data["plan"]["counts"]["已验收"], 1)
            self.assertEqual(data["plan"]["counts"]["待人工测试"], 1)
            self.assertEqual(data["plan"]["sec5_changes_count"], 1)
            self.assertEqual(data["module_dir"]["review"]["status"], "failed")
            self.assertEqual(len(data["module_dir"]["doc_secret_hits"]), 1)

            # Switch review to passed and verify markdown output reflects passed status
            review_file.write_text(
                "## 业务契约审查\n- **轴结论**：`通过`\n## 工程规范审查\n- **轴结论**：`通过`\n",
                encoding="utf-8",
            )
            proc2 = run_cmd(
                [
                    sys.executable,
                    "-B",
                    str(HANDOFF_SCRIPT),
                    "--workspace",
                    str(ws),
                    "--repos",
                    ".",
                    "--plan",
                    str(plan_file),
                    "--module-dir",
                    str(mod_dir),
                    "--json",
                ],
                ws,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            data2 = json.loads(proc2.stdout)
            self.assertEqual(data2["module_dir"]["review"]["status"], "passed")

    def test_template_sections_match_existing_plan_and_delivery_contracts(self) -> None:
        """验证新增资料索引/视觉基线与界面证据模板保持旧解析约定和章节边界。"""
        rules_dir = ROOT / ".agents" / "rules"
        skills_dir = ROOT / ".agents" / "skills"
        baseline = (rules_dir / "项目基线模板.md").read_text(encoding="utf-8")
        self.assertIn("## 5. 项目特有工程红线", baseline)
        self.assertIn("## 6. 风险加严与验证能力", baseline)
        self.assertIn("## 7. 项目资料索引", baseline)
        self.assertIn("## 8. 界面与视觉设计基线", baseline)

        plan_template = (skills_dir / "wf-plan" / "resources" / "实现切片计划模板.md").read_text(encoding="utf-8")
        plan_header = next(line for line in plan_template.splitlines() if line.startswith("| 编号 | 功能模块分组 |"))
        self.assertIn("切片类型", plan_header)
        self.assertIn("状态", plan_header)

        delivery_template = (skills_dir / "wf-execute" / "resources" / "提测交付模板.md").read_text(encoding="utf-8")
        manifest_at = delivery_template.index("### 4. 仓库与改动清单")
        evidence_at = delivery_template.index("### 5. 新鲜验证证据")
        visual_at = delivery_template.index("### 7. 界面与视觉自检证据")
        self.assertLess(manifest_at, evidence_at)
        self.assertLess(evidence_at, visual_at)
        self.assertIn("- [新增] `〈仓库〉:〈相对路径〉`", delivery_template[manifest_at:evidence_at])

        fix_template = (skills_dir / "wf-fix" / "resources" / "修护记录单模板.md").read_text(encoding="utf-8")
        self.assertIn("| 仓库 | 起始提交 | 起始工作区 |", fix_template)
        self.assertIn("界面与视觉核验（如涉及界面/样式）", fix_template)

    def test_prototype_style_library_and_design_brief_contracts(self) -> None:
        """验证原型阶段的风格参考库、设计简报与看后自评要求已写入并可按需引用。"""
        design_dir = ROOT / ".agents" / "skills" / "wf-design"
        design_skill = (design_dir / "SKILL.md").read_text(encoding="utf-8")
        prototype_spec = (design_dir / "resources" / "原型与风格参考规范.md").read_text(encoding="utf-8")
        style_library_path = design_dir / "resources" / "原型视觉风格参考库.md"
        style_library = style_library_path.read_text(encoding="utf-8")
        design_template = (design_dir / "resources" / "方案设计模板.md").read_text(encoding="utf-8")
        review_checklist = (design_dir / "resources" / "设计审查检查单.md").read_text(encoding="utf-8")

        self.assertIn("原型视觉风格参考库.md", design_skill)
        self.assertIn("设计简报", design_skill)
        self.assertIn("至少修正一轮", design_skill)
        self.assertIn("## 2. 原型开工前：设计简报、令牌与布局概念", prototype_spec)
        self.assertIn("原型视觉风格参考库.md", prototype_spec)
        self.assertIn("两遍完成：实际查看", prototype_spec)
        self.assertIn("给用户确认前快速自查", prototype_spec)
        self.assertIn("设计简报摘要", design_template)
        self.assertIn("风格参考与调整", design_template)
        self.assertIn("布局概念与主焦点", design_template)
        self.assertIn("设计简报", review_checklist)
        self.assertIn("截图自评", review_checklist)

        self.assertTrue(style_library_path.is_file())
        for marker in (
            "### C1 数据后台与运营控制台",
            "### C2 消费服务与展示页",
            "### C3 开发者工具与文档控制台",
            "### C4 内容阅读与知识库",
            "### C5 电商与商品展示",
            "### C6 设置、表单与引导流程",
            "### C7 移动端工具与轻量应用",
            "**适合**",
            "**布局重心**",
            "**示例色板**",
            "**避免**",
            "**原型自检**",
        ):
            self.assertIn(marker, style_library)


class ReviewScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.ws = Path(temp.name)
        self.repo = self.ws / "server"
        init_git_repo(self.repo, {"src/index.py": "old\n", "old name.txt": "rename\n", "remove.txt": "removed\n"})
        self.base = self.git("rev-parse", "HEAD")
        self.docs = self.ws / ".docs" / "demo"
        self.reviews = self.docs / "审查"
        (self.reviews / "模块审查").mkdir(parents=True)
        self.plan = self.docs / "03-demo-实现切片计划.md"

    def git(self, *args: str) -> str:
        result = run_cmd(["git", *args], self.repo)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def collect(self, *args: str, script: Path = PREFLIGHT_SCRIPT, expected: int = 0) -> dict:
        proc = run_cmd([sys.executable, "-B", str(script), *args, "--json"], self.ws)
        self.assertEqual(proc.returncode, expected, proc.stderr or proc.stdout[:500])
        return json.loads(proc.stdout)

    def module(self, *args: str) -> dict:
        return self.collect("--mode", "module", "--repos", "server", "--base", self.base, *args)

    def write_plan(self, extra: str = "") -> None:
        self.plan.write_text(
            "### 2.1 切片总览与进度账本\n| 编号 | 功能模块分组 | 状态 |\n| S1 | M1 查询 | 已验收 |\n"
            "### 2.2 断点\n### 2.3 模块基线\n| 模块 | 仓库 | 起始提交 | 起始工作区 | 开始时间 |\n"
            f"| M1 | server | {self.base} | 干净 | 2026-01-01T00:00:00Z |\n" + extra,
            encoding="utf-8",
        )

    def test_plan_template_with_slice_type_column_still_preflights(self) -> None:
        """验证 03 模板新增切片类型与界面验证列后，模块预检仍能解析账本和逐仓起点。"""
        template = (ROOT / ".agents" / "skills" / "wf-plan" / "resources" / "实现切片计划模板.md").read_text(encoding="utf-8")
        header = next(line for line in template.splitlines() if line.startswith("| 编号 | 功能模块分组 |"))
        cells = [cell.strip() for cell in header.strip("|").split("|")]
        values = {
            "编号": "S1",
            "功能模块分组": "M1 设备管理",
            "切片标题": "设备列表",
            "仓库/端": "server",
            "切片类型": "前端",
            "前置依赖": "—",
            "做完你能看到/点到什么（人话效果与黄金样例）": "能看到设备列表与状态",
            "状态": "已验收",
        }
        row = "| " + " | ".join(values.get(cell, "测试证据") for cell in cells) + " |"
        self.plan.write_text(
            "### 2.1 切片总览与进度账本\n"
            + header + "\n| " + " | ".join("---" for _ in cells) + " |\n" + row + "\n"
            "### 2.2 断点续跑记录\n\n### 2.3 模块基线与审查索引\n"
            "| 模块 | 仓库 | 起始提交 | 起始工作区 | 开始时间 | 结束时间 | 审查索引与轮次 | 结论与指纹 |\n"
            "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
            f"| M1 | server | {self.base} | 干净 | 2026-01-01T00:00:00Z | 2026-01-01T01:00:00Z | 审查/模块审查/M1.md | — |\n",
            encoding="utf-8",
        )
        data = self.collect("--mode", "module", "--plan", str(self.plan), "--module", "M1")
        self.assertEqual(data["snapshot"]["scope"], "M1")
        self.assertEqual(data["snapshot"]["bases"], {"server": self.base})

    def test_module_combines_commits_index_worktree_untracked_and_rename(self) -> None:
        source = self.repo / "src/index.py"
        source.write_text("committed\n", encoding="utf-8")
        self.git("mv", "old name.txt", "新 name.txt")
        self.git("rm", "remove.txt")
        self.git("commit", "-am", "slice")
        committed = self.module()
        self.assertEqual(len(committed["repos"][0]["files"]), 3)
        source.write_text("staged\n", encoding="utf-8")
        self.git("add", "src/index.py")
        source.write_text("breakpoint()\n", encoding="utf-8")
        (self.repo / "new.py").write_text("new\n", encoding="utf-8")
        before = self.git("status", "--porcelain")
        report = self.module()
        self.assertEqual(self.git("status", "--porcelain"), before)
        self.assertNotEqual(committed["fingerprint"], report["fingerprint"])
        repo = report["repos"][0]
        self.assertEqual(len(repo["files"]), 4)
        files = {f["path"]: f for f in repo["files"]}
        self.assertEqual(set(files["src/index.py"]["sources"]), {"committed", "staged", "unstaged"})
        self.assertEqual(files["新 name.txt"]["old_path"], "old name.txt")
        self.assertEqual(files["remove.txt"]["status"], "deleted")
        self.assertEqual(files["new.py"]["status"], "untracked")
        self.assertEqual([f["rule_id"] for f in repo["findings"]], ["MECH-HYG-03"])

    def test_module_uses_clean_repos_and_exact_delivery_paths(self) -> None:
        client = self.ws / "client"
        init_git_repo(client, {"src/index.py": "original\n"})
        client_base = run_cmd(["git", "rev-parse", "HEAD"], client).stdout.strip()
        (client / "src/index.py").write_text("changed\n", encoding="utf-8")
        (self.repo / "src/index.py").write_text("committed\n", encoding="utf-8")
        self.git("commit", "-am", "clean")
        self.write_plan(f"| M1 | client | {client_base} | 干净 | 2026-01-01T00:00:00Z |\n")
        delivery = self.reviews / "最新提测.md"
        delivery.write_text("- [修改] `client:src/index.py`\n- [新增] `client:extra.py`\n", encoding="utf-8")
        data = self.collect("--mode", "module", "--plan", str(self.plan), "--module", "M1", "--delivery", str(delivery))
        self.assertEqual({r["repo"] for r in data["repos"]}, {"client", "server"})
        self.assertEqual(data["delivery_check"]["unmentioned_files"], ["server:src/index.py (modified)"])
        self.assertEqual(data["delivery_check"]["extra_files"], ["client:extra.py"])

    def test_collection_errors_exit_nonzero(self) -> None:
        for params in [("range",), ("module",), ("module", "--base", "bad-ref")]:
            with self.subTest(params=params):
                data = self.collect("--repos", "server", "--mode", *params, expected=2)
                self.assertTrue(data["repos"][0]["errors"])
                self.assertFalse(data.get("fingerprint"))

    def audit(self) -> dict:
        return self.collect("--plan", str(self.plan), "--module-dir", str(self.docs), script=HANDOFF_SCRIPT)

    def snapshot(self, scope: str, *args: str) -> str:
        data = self.collect("--mode", "module", "--plan", str(self.plan), "--module", scope, *args)
        return "审查快照：`" + json.dumps(data["snapshot"], ensure_ascii=False) + "`\n"

    def full_review(self, scope: str) -> str:
        return ("## 第 1 轮 完整审查\n" + self.snapshot(scope) + "待核销：无\n"
                "## 业务契约审查\n- **轴结论**：`通过`\n## 工程规范审查\n- **轴结论**：`通过`\n")

    def auto_plan(self, choice: str, mode: str = "auto", **updates: object) -> dict:
        self.write_plan()
        policy = {"batch": "B1", "version": 1, "modules": ["M1"], "choice": choice,
                  "source": "conversation-17#user-4", "quote": choice}
        policy.update(updates)
        ledger = self.plan.read_text(encoding="utf-8")
        self.plan.write_text(f"> **已确认执行模式**：`{mode}`\nauto_code_review: " +
                             json.dumps(policy, ensure_ascii=False) + "\n" + ledger, encoding="utf-8")
        return policy

    def batch_report(self, scope: str, skip: bool = False, *,
                     delivery_text: str = "本轮自查、切片与风险场景实测结果，整批回归记录。\n") -> str:
        delivery = self.reviews / "最新提测.md"
        delivery.write_text(delivery_text, encoding="utf-8")
        snapshot = self.snapshot(scope, "--delivery", str(delivery))
        if skip:
            keys = ["自检", "逐片验证", "风险专项"]
            if scope == "整体":
                keys.append("全量回归")
            evidence = {key: "审查/最新提测.md" for key in keys}
            return ("## 第 1 轮 未审提测\n" + snapshot + "待核销：无\n提测证据：`" +
                    json.dumps(evidence, ensure_ascii=False) + "`\n")
        return ("## 第 1 轮 完整审查\n" + snapshot + f"业务派发：{scope}-contract\n工程派发：{scope}-engineering\n"
                "待核销：无\n## 业务契约审查\n轴结论：通过\n## 工程规范审查\n轴结论：通过\n")

    def test_auto_levels_require_independent_axes_in_each_scope(self) -> None:
        module, overall = self.reviews / "模块审查/M1.md", self.reviews / "最新审查.md"
        for choice in ("quick", "standard", "strict"):
            with self.subTest(choice=choice):
                policy = self.auto_plan(choice)
                reports = {p: self.batch_report(scope) for p, scope in ((module, "M1"), (overall, "整体"))}
                for path, body in reports.items():
                    path.write_text(body, encoding="utf-8")
                data = self.audit()
                self.assertTrue(data["ready"] and data["release_ready"] and data["test_ready"], data["warnings"])
                self.assertEqual(data["module_dir"]["review"]["snapshot"]["auto_code_review"], policy)
                for path, body in reports.items():
                    path.write_text(body.split("## 工程规范审查")[0], encoding="utf-8")
                    self.assertFalse(self.audit()["test_ready"])
                    path.write_text(body, encoding="utf-8")
                overall.write_text(reports[overall].replace("整体-engineering", "整体-contract"), encoding="utf-8")
                self.assertFalse(self.audit()["ready"])

    def test_auto_skip_binds_user_scope_and_version_only_for_human_testing(self) -> None:
        policy = self.auto_plan("skip")
        module, overall = self.reviews / "模块审查/M1.md", self.reviews / "最新审查.md"
        mod_record, all_record = self.batch_report("M1", True), self.batch_report("整体", True)
        overall.write_text(all_record, encoding="utf-8")
        self.assertEqual(self.audit()["module_dir"]["module_reviews"]["M1"]["status"], "missing")
        module.write_text(mod_record, encoding="utf-8")
        self.plan.write_text(self.plan.read_text(encoding="utf-8").replace("已验收", "待人工测试"), encoding="utf-8")
        data = self.audit()
        self.assertTrue(data["test_ready"], data["test_warnings"])
        self.assertFalse(data["ready"] or data["release_ready"])
        self.assertEqual(data["module_dir"]["review"]["status"], "skipped")
        self.assertEqual(data["metrics"]["模块首审样本"], 0)
        self.assertIsNone(data["metrics"]["整体首审通过"])
        # 续跑与验收只变动态账本，同一授权与版本可以重读，人工验收也不能替代独立通过。
        self.auto_plan("skip")
        resumed = self.audit()
        self.assertTrue(resumed["test_ready"])
        self.assertFalse(resumed["release_ready"])
        self.assertEqual(resumed["module_dir"]["module_reviews"]["M1"]["snapshot"]["auto_code_review"], policy)
        for invalid in (all_record.replace("全量回归", "缺少回归"),
                        all_record.replace("审查/最新提测.md", "证据/不存在.md"), all_record + "轴结论：通过\n",
                        all_record.replace("待核销：无", "待核销：B1"), mod_record):
            overall.write_text(invalid, encoding="utf-8")
            self.assertFalse(self.audit()["test_ready"])
        overall.write_text(all_record, encoding="utf-8")
        self.auto_plan("skip", version=2)
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "stale")
        self.auto_plan("skip")
        (self.repo / "src/index.py").write_text("later\n", encoding="utf-8")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "stale")

    def test_skip_cannot_replace_failed_or_legacy_review(self) -> None:
        self.auto_plan("skip")
        overall = self.reviews / "最新审查.md"
        skip = self.batch_report("整体", True)
        failed = self.batch_report("整体").replace("轴结论：通过", "轴结论：不通过", 1).replace("待核销：无", "待核销：B1")
        legacy_failed = failed[failed.index("## 业务契约"):]
        for body in (failed, failed + skip.replace("第 1 轮", "第 2 轮"), legacy_failed + skip):
            overall.write_text(body, encoding="utf-8")
            data = self.audit()
            self.assertEqual(data["module_dir"]["review"]["status"], "failed")
            self.assertFalse(data["test_ready"])
        overall.write_text(skip, encoding="utf-8")
        self.write_plan()
        self.assertFalse(self.audit()["test_ready"])
        self.assertNotEqual(self.audit()["module_dir"]["review"]["status"], "skipped")

    def test_auto_invalid_policy_never_authorizes_skip(self) -> None:
        self.auto_plan("skip")
        (self.reviews / "模块审查/M1.md").write_text(self.batch_report("M1", True), encoding="utf-8")
        (self.reviews / "最新审查.md").write_text(self.batch_report("整体", True), encoding="utf-8")
        for choice, updates in (("", {}), ("fastest", {}), ("skip", {"source": ""}), ("skip", {"quote": "待确认"}),
                                ("skip", {"quote": "auto"}), ("skip", {"quote": "按你推荐的来"}),
                                ("skip", {"modules": ["M2"]}), ("skip", {"version": 0}), ("skip", {"mode": "step"})):
            with self.subTest(choice=choice, updates=updates):
                self.auto_plan(choice, **updates)
                data = self.audit()
                self.assertTrue(data["plan"]["auto_code_review_error"])
                self.assertFalse(data["test_ready"] or data["ready"])
        self.write_plan()
        self.plan.write_text("> **已确认执行模式**：`auto`\n" + self.plan.read_text(encoding="utf-8"), encoding="utf-8")
        data = self.audit()
        self.assertIsNone(data["plan"]["auto_code_review_error"])
        self.assertIsNone(data["plan"]["auto_code_review"])
        self.assertFalse(data["test_ready"])

    def test_auto_targeted_review_preserves_batch_dispatches_and_open_issues(self) -> None:
        self.auto_plan("standard", quote="3")
        module, overall = self.reviews / "模块审查/M1.md", self.reviews / "最新审查.md"
        module.write_text(self.batch_report("M1"), encoding="utf-8")
        original = self.batch_report("整体").replace("轴结论：通过", "轴结论：不通过", 1).replace("待核销：无", "待核销：B1")
        snap = self.snapshot("整体", "--delivery", str(self.reviews / "最新提测.md"))
        followup = "## 第 2 轮 定向复审\n" + snap + "关联轮次：1\n已核销：B1\n待核销：无\n复审结论：通过\n"
        overall.write_text(original + followup, encoding="utf-8")
        data = self.audit()
        self.assertTrue(data["ready"], data["warnings"])
        self.assertFalse(data["module_dir"]["review"]["first_pass"])
        overall.write_text(original.replace("整体-contract", "M1-contract") + followup, encoding="utf-8")
        self.assertFalse(self.audit()["test_ready"])
        overall.write_text(original + followup.replace("已核销：B1", "已核销：无"), encoding="utf-8")
        self.assertFalse(self.audit()["test_ready"])
        self.auto_plan("quick")
        new_snapshot = self.snapshot("整体", "--delivery", str(self.reviews / "最新提测.md"))
        overall.write_text(original + followup.replace(snap, new_snapshot), encoding="utf-8")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "unknown")

    def test_skip_requires_an_unambiguous_code_review_decision(self) -> None:
        for quote in ("跳过演示，代码审查选严格", "不确定要不要跳过代码审查", "不建议跳过代码审查",
                      "跳过代码审查吗？", "如果赶时间就跳过代码审查", "暂时不要跳过代码审查",
                      "don't waive code review", "skip the demo; use strict code review"):
            with self.subTest(quote=quote):
                self.auto_plan("skip", quote=quote)
                result = self.audit()
                self.assertTrue(result["plan"]["auto_code_review_error"], quote)
                self.assertIsNone(result["plan"]["auto_code_review"])
        for quote in ("1", "我选第一项", "跳过", "本批跳过独立代码审查", "独立代码审查选跳过",
                      "本次不做独立代码审查", "Skip the independent code review."):
            with self.subTest(quote=quote):
                policy = self.auto_plan("skip", quote=quote)
                self.assertEqual(self.audit()["plan"]["auto_code_review"], policy)

    def test_overall_delivery_digest_detects_replacement_and_allows_status_updates(self) -> None:
        (self.repo / "src/index.py").write_text("changed\n", encoding="utf-8")
        self.git("commit", "-am", "fixture change")
        delivery = self.reviews / "最新提测.md"
        content = ("# 本轮提测（待审查）\n\n### 4. 仓库与改动清单\n- [修改] `server:src/index.py`\n"
                   "\n### 5. 新鲜验证证据\n本轮按计划执行切片、风险专项及整批回归。\n")
        for choice in ("standard", "skip"):
            with self.subTest(choice=choice):
                self.auto_plan(choice)
                skip = choice == "skip"
                for scope, path in (("M1", self.reviews / "模块审查/M1.md"), ("整体", self.reviews / "最新审查.md")):
                    path.write_text(self.batch_report(scope, skip, delivery_text=content), encoding="utf-8")
                original = self.audit()
                self.assertTrue(original["test_ready"], original["test_warnings"])
                snapshot = original["module_dir"]["review"]["snapshot"]
                self.assertTrue(snapshot["delivery_matched"])
                self.assertRegex(snapshot["delivery_digest"], r"^[0-9a-f]{64}$")
                updated = content.replace("待审查", "待人工测试")
                delivery.write_text(updated, encoding="utf-8")
                after_status = self.audit()
                self.assertTrue(after_status["test_ready"], after_status["test_warnings"])
                self.assertEqual(after_status["release_ready"], not skip)
                self.assertEqual(self.snapshot("整体", "--delivery", str(delivery)),
                                 "审查快照：`" + json.dumps(snapshot, ensure_ascii=False) + "`\n")
                delivery.write_text(updated.replace("server:src/index.py", "server:other.py"), encoding="utf-8")
                replaced = self.audit()
                self.assertEqual(replaced["module_dir"]["review"]["status"], "stale")
                self.assertFalse(replaced["test_ready"] or replaced["release_ready"])
                self.assertEqual(replaced["module_dir"]["module_reviews"]["M1"]["status"], "skipped" if skip else "passed")

    def test_skip_still_requires_matching_delivery_and_resolved_plan_ledger(self) -> None:
        self.auto_plan("skip", quote="本批跳过独立代码审查")
        module, overall = self.reviews / "模块审查/M1.md", self.reviews / "最新审查.md"
        module.write_text(self.batch_report("M1", True), encoding="utf-8")
        record = self.batch_report("整体", True)
        matched = self.snapshot("整体", "--delivery", str(self.reviews / "最新提测.md"))
        (self.reviews / "最新提测.md").write_text("- [修改] `server:incorrect.py`\n", encoding="utf-8")
        for snap in (self.snapshot("整体"), self.snapshot("整体", "--delivery", str(self.reviews / "最新提测.md"))):
            overall.write_text(record.replace(matched, snap), encoding="utf-8")
            self.assertFalse(self.audit()["test_ready"])
        overall.write_text(self.batch_report("整体", True), encoding="utf-8")
        with self.plan.open("a", encoding="utf-8") as stream:
            stream.write("\n| 问题编号 | 最近实测证据 | 解决状态或停机原因 |\n| B-2 | 日志 | 未核销 |\n")
        data = self.audit()
        self.assertIn("B-2", data["plan"]["open_review_items"])
        self.assertFalse(data["test_ready"])
        self.plan.write_text(self.plan.read_text(encoding="utf-8").replace("未核销 |", "已核销 |"), encoding="utf-8")
        self.assertTrue(self.audit()["test_ready"])

    def test_audit_requires_distinct_axes_and_current_version(self) -> None:
        self.write_plan()
        current = self.reviews / "最新审查.md"
        module = self.reviews / "模块审查/M1.md"
        self.assertFalse(self.audit()["ready"])
        (self.repo / "src/index.py").write_text("implemented\n", encoding="utf-8")
        self.git("commit", "-am", "feature")
        complete = self.full_review("整体")
        current.write_text(complete, encoding="utf-8")
        self.assertFalse(self.audit()["ready"])
        module.write_text(self.full_review("M1"), encoding="utf-8")
        for partial in (complete.split("## 工程")[0], complete.replace("工程规范", "业务契约")):
            current.write_text(partial, encoding="utf-8")
            audit = self.audit()
            self.assertFalse(audit["ready"])
            self.assertNotEqual(audit["module_dir"]["review"]["status"], "passed")
        current.write_text(complete, encoding="utf-8")
        result = self.audit()
        self.assertTrue(result["ready"], result["warnings"])
        (self.repo / "src/index.py").write_text("changed\n", encoding="utf-8")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "stale")
        self.git("commit", "-am", "later")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "stale")

    def test_rereview_requires_matching_round_and_resolved_findings(self) -> None:
        self.write_plan()
        current = self.reviews / "最新审查.md"
        (self.reviews / "模块审查/M1.md").write_text(self.full_review("M1"), encoding="utf-8")
        prior = self.full_review("整体").replace("`通过`", "`不通过`", 1).replace("待核销：无", "待核销：B1,B2")
        followup = ("## 第 2 轮 定向复审\n" + self.snapshot("整体") +
                    "关联轮次：1\n已核销：B1,B2\n待核销：无\n- **复审结论**：`通过`\n")
        second_full = prior.replace("第 1 轮", "第 2 轮").replace("待核销：B1,B2", "待核销：无").replace("`不通过`", "`通过`")
        for invalid in (followup, prior + followup.replace("关联轮次：1", "关联轮次：9"),
                        prior + followup.replace("已核销：B1,B2", "已核销：B1"), prior + second_full,
                        prior.split("## 工程规范")[0] + followup):
            current.write_text(invalid, encoding="utf-8")
            self.assertFalse(self.audit()["ready"])
        current.write_text(prior + followup, encoding="utf-8")
        result = self.audit()
        self.assertTrue(result["ready"], result["warnings"])
        self.assertFalse(result["module_dir"]["review"]["first_pass"])

    def test_shared_repository_checks_each_module_through_the_next_start(self) -> None:
        self.write_plan()
        text = self.plan.read_text(encoding="utf-8").replace(
            "### 2.2", "| S2 | M2 保存 | 已验收 |\n### 2.2")
        self.plan.write_text(text, encoding="utf-8")
        early = self.full_review("M1")
        (self.repo / "src/index.py").write_text("first\n", encoding="utf-8")
        self.git("commit", "-am", "first module")
        first = self.full_review("M1")
        second_start = self.git("rev-parse", "HEAD")
        with self.plan.open("a", encoding="utf-8") as stream:
            stream.write(f"| M2 | server | {second_start} | 干净 | 2026-01-01T01:00:00Z |\n")
        (self.repo / "src/index.py").write_text("second\n", encoding="utf-8")
        self.git("commit", "-am", "second module")
        first_report = self.reviews / "模块审查/M1.md"
        first_report.write_text(early, encoding="utf-8")
        (self.reviews / "模块审查/M2.md").write_text(self.full_review("M2"), encoding="utf-8")
        (self.reviews / "最新审查.md").write_text(self.full_review("整体"), encoding="utf-8")
        self.assertFalse(self.audit()["ready"], "模块一提前出具的报告漏掉了其最后一次提交")
        first_report.write_text(first, encoding="utf-8")
        result = self.audit()
        self.assertTrue(result["ready"], result["warnings"])
        self.assertEqual(result["repos"][0]["base_ref"], self.base)
        self.assertEqual(result["metrics"]["模块首审样本"], 2)
        self.assertEqual(result["metrics"]["模块首审通过率%"], 100)

    def test_plan_declared_repositories_cannot_be_omitted(self) -> None:
        self.write_plan()
        with self.plan.open("a", encoding="utf-8") as stream:
            stream.write("\n| 模块编号 | 参与仓库 |\n| M1 | server, client |\n")
        proc = run_cmd([sys.executable, "-B", str(PREFLIGHT_SCRIPT), "--mode", "module",
                        "--plan", str(self.plan), "--module", "M1"], self.ws)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("参与仓库", proc.stderr)

    def test_uncommitted_only_and_renamed_path_accounting(self) -> None:
        self.git("mv", "old name.txt", "new name.txt")
        (self.repo / "src/index.py").write_text("first\n", encoding="utf-8")
        delivery = self.reviews / "最新提测.md"
        delivery.write_text("- [修改] `.:src/index.py`\n- [重命名] `server:new name.txt`\n", encoding="utf-8")
        report = self.module("--delivery", str(delivery))
        self.assertEqual(len(report["delivery_check"]["unmentioned_files"]), 2)
        self.assertEqual(report["delivery_check"]["extra_files"], [".:src/index.py"])
        delivery.write_text("- [修改] `server:src/index.py`\n- [重命名] `server:old name.txt` → `server:new name.txt`\n", encoding="utf-8")
        self.assertTrue(self.module("--delivery", str(delivery))["delivery_check"]["matched"])
        (self.repo / "src/index.py").write_text("second\n", encoding="utf-8")
        self.assertNotEqual(report["fingerprint"], self.module()["fingerprint"])

    def test_historical_revert_and_rename_chain(self) -> None:
        (self.repo / "transient.txt").write_text("temporary\n", encoding="utf-8")
        self.git("add", "transient.txt")
        self.git("mv", "old name.txt", "intermediate.txt")
        self.git("commit", "-m", "first")
        self.git("rm", "transient.txt")
        self.git("commit", "-m", "second")
        self.git("mv", "intermediate.txt", "final.txt")
        delivery = self.reviews / "最新提测.md"
        delivery.write_text("- [还原] `server:transient.txt`\n"
                            "- [重命名] `server:old name.txt` → `server:intermediate.txt` → `server:final.txt`\n", encoding="utf-8")
        report = self.module("--delivery", str(delivery), "--forbidden-paths", "intermediate.txt,transient.txt")
        files = {item["path"]: item for item in report["repos"][0]["files"]}
        self.assertEqual(files["transient.txt"]["status"], "reverted")
        self.assertEqual(files["final.txt"]["previous_paths"], ["old name.txt", "intermediate.txt"])
        self.assertEqual(len(report["repos"][0]["findings"]), 2)
        self.assertTrue(report["delivery_check"]["matched"], report["delivery_check"])

    def test_rename_history_and_final_status_are_independent(self) -> None:
        (self.repo / "created.txt").write_text("created\n", encoding="utf-8")
        self.git("add", "created.txt")
        self.git("mv", "old name.txt", "middle.txt")
        self.git("mv", "remove.txt", "discard.txt")
        self.git("commit", "-m", "move and add")
        self.git("mv", "created.txt", "added.txt")
        self.git("mv", "middle.txt", "old name.txt")
        self.git("rm", "discard.txt")
        self.git("commit", "-m", "rename, restore and delete")
        delivery = self.reviews / "最新提测.md"
        text = ("- [重命名] `server:created.txt` → `server:added.txt`\n"
                "- [新增] `server:added.txt`\n"
                "- [还原] `server:old name.txt`\n"
                "- [重命名] `server:old name.txt` → `server:middle.txt` → `server:old name.txt`\n"
                "- [重命名] `server:remove.txt` → `server:discard.txt`\n"
                "- [删除] `server:remove.txt`\n- [还原] `server:discard.txt`\n")
        delivery.write_text(text, encoding="utf-8")
        result = self.module("--delivery", str(delivery))["delivery_check"]
        self.assertTrue(result["matched"], result)
        delivery.write_text(text + "- [删除] `server:added.txt`\n", encoding="utf-8")
        self.assertFalse(self.module("--delivery", str(delivery))["delivery_check"]["matched"])

    def test_fix_record_checks_mixed_repositories_together(self) -> None:
        client = self.ws / "client"
        init_git_repo(client, {"src/index.py": "original\n"})
        client_base = run_cmd(["git", "rev-parse", "HEAD"], client).stdout.strip()
        (self.repo / "src/index.py").write_text("committed\n", encoding="utf-8")
        self.git("commit", "-am", "repair")
        (client / "src/index.py").write_text("working\n", encoding="utf-8")
        record = self.docs / "修护单.md"
        text = ("### 5. 根因定位与改动清单\n| 仓库 | 起始提交 | 起始工作区 |\n| --- | --- | --- |\n"
                f"| server | {self.base} | 干净 |\n| client | {client_base} | 干净 |\n"
                "- [修改] `server:src/index.py`\n- [修改] `client:src/index.py`\n"
                "### 6. 新鲜验证证据\n- [修改] `server:example.py`\n")
        record.write_text(text, encoding="utf-8")
        result = self.collect("--mode", "module", "--fix-record", str(record))
        self.assertTrue(result["delivery_check"]["matched"], result["delivery_check"])
        self.assertEqual(result["snapshot"]["bases"], {"server": self.base, "client": client_base})
        self.assertEqual(result["snapshot"]["scope"], "修护")
        record.write_text(text.replace("- [修改] `client:src/index.py`", ""), encoding="utf-8")
        check = self.collect("--mode", "module", "--fix-record", str(record))["delivery_check"]
        self.assertEqual(check["unmentioned_files"], ["client:src/index.py (modified)"])

    def test_delivery_rejects_swapped_paths_conflicts_and_evidence_examples(self) -> None:
        self.git("mv", "old name.txt", "x.txt")
        self.git("mv", "remove.txt", "y.txt")
        (self.repo / "extra.py").write_text("value\n", encoding="utf-8")
        delivery = self.reviews / "最新提测.md"
        delivery.write_text("### 4. 仓库与改动清单\n- [重命名] `server:remove.txt` → `server:x.txt`\n"
                            "- [重命名] `server:old name.txt` → `server:y.txt`\n"
                            "- [删除] `server:y.txt`\n### 5. 证据\n```\nserver:extra.py\n```\n", encoding="utf-8")
        check = self.module("--delivery", str(delivery))["delivery_check"]
        self.assertFalse(check["matched"])
        self.assertIn("server:extra.py (untracked)", check["unmentioned_files"])
        self.assertTrue(any("冲突" in msg for msg in check["status_mismatches"]))
        self.assertTrue(any("去向" in msg for msg in check["status_mismatches"]))

    def test_plan_contract_requires_fresh_full_review(self) -> None:
        self.write_plan()
        original = self.full_review("整体")
        with self.plan.open("a", encoding="utf-8") as stream:
            stream.write("\n## 3. 矩阵\n新增场景\n")
        current = self.reviews / "最新审查.md"
        followup = ("## 第 2 轮 定向复审\n" + self.snapshot("整体") +
                    "关联轮次：1\n已核销：无\n待核销：无\n- **复审结论**：`通过`\n")
        current.write_text(original + followup, encoding="utf-8")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "unknown")
        current.write_text(original + self.full_review("整体").replace("第 1 轮", "第 2 轮"), encoding="utf-8")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "passed")

    def test_review_detects_changed_inputs_outside_git_and_incomplete_verdict(self) -> None:
        self.write_plan()
        scenario = self.reviews / "验收场景.md"
        scenario.write_text("AC-001 结果只能写入一次\n", encoding="utf-8")
        current = self.reviews / "最新审查.md"
        original = self.full_review("整体")
        for ambiguous in ("`通过` | `不通过`", "`通过` ｜ `不通过`", "`通过` / **不通过**", "通过（暂不通过）",
                          "`通过`（上一轮阻塞/重要项全部核销且无新破坏） | `不通过`（尚有未解决项或引入新破坏）"):
            with self.subTest(verdict=ambiguous):
                current.write_text(original.replace("`通过`", ambiguous, 1), encoding="utf-8")
                self.assertEqual(self.audit()["module_dir"]["review"]["status"], "unknown")
        current.write_text(original, encoding="utf-8")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "passed")
        mismatch = self.collect("--plan", str(self.plan), "--module-dir", str(self.docs.parent), script=HANDOFF_SCRIPT)
        self.assertTrue(any("不同目录" in warning for warning in mismatch["warnings"]))
        scenario.write_text("AC-001 结果只能写入一次，失败后可重试\n", encoding="utf-8")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "stale")

    def test_module_refuses_diverged_start_and_dirty_origin(self) -> None:
        self.git("checkout", "-b", "other")
        self.git("commit", "--allow-empty", "-m", "off branch")
        other = self.git("rev-parse", "HEAD")
        self.git("checkout", "main")
        result = self.collect("--mode", "module", "--repos", "server", "--base", other, expected=2)
        self.assertTrue(result["repos"][0]["errors"])
        self.write_plan()
        self.plan.write_text(self.plan.read_text(encoding="utf-8").replace("干净", "归属不明"), encoding="utf-8")
        proc = run_cmd([sys.executable, "-B", str(PREFLIGHT_SCRIPT), "--mode", "module",
                        "--plan", str(self.plan), "--module", "M1"], self.ws)
        self.assertEqual(proc.returncode, 2)

    def test_single_repository_review_records_and_source_versions(self) -> None:
        self.ws = self.repo
        self.docs = self.ws / ".docs" / "demo"
        self.reviews = self.docs / "审查"
        (self.reviews / "模块审查").mkdir(parents=True)
        self.plan = self.docs / "03-demo-实现切片计划.md"
        self.write_plan()
        text = self.plan.read_text(encoding="utf-8").replace("server", ".")
        self.plan.write_text("## 2. 账本\n" + text + "## 3. 矩阵\n", encoding="utf-8")
        self.git("add", ".docs")
        self.git("commit", "-m", "plan")
        initial = self.snapshot("整体")
        (self.reviews / "模块审查/M1.md").write_text(self.full_review("M1"), encoding="utf-8")
        (self.reviews / "最新审查.md").write_text(self.full_review("整体"), encoding="utf-8")
        self.assertEqual(self.snapshot("整体"), initial)
        self.assertFalse(self.audit()["ready"], "工作区有未提交的审查文档时仍须遵守存档策略")
        self.git("add", ".docs")
        self.git("commit", "-m", "archive reviews")
        result = self.audit()
        self.assertTrue(result["ready"], result["warnings"])
        source = self.repo / "src/index.py"
        original = source.read_bytes()
        source.write_text("temporary change\n", encoding="utf-8")
        self.git("commit", "-am", "intermediate business change")
        source.write_bytes(original)
        with (self.reviews / "最新审查.md").open("a", encoding="utf-8") as stream:
            stream.write("\n归档备注\n")
        self.git("commit", "-am", "restore file and archive")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "stale")
        (self.reviews / "最新审查.md").write_text(self.full_review("整体"), encoding="utf-8")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "passed")
        with self.plan.open("a", encoding="utf-8") as stream:
            stream.write("调整验收范围\n")
        self.assertEqual(self.audit()["module_dir"]["review"]["status"], "stale")

    def test_quality_metrics_merge_parallel_intervals_and_keep_missing_values(self) -> None:
        self.write_plan(
            "\n| 统计对象 | 首审缺陷 | 设计提前发现 | 开发后设计遗漏 | 测试后缺陷 | 重复缺陷 | 返工轮次 |\n"
            "| M1 | 1 | 2 | 0 | — | 1 | 1 |\n| 整体 | 0 | 0 | 0 | 0 | 0 | 0 |\n\n"
            "| 活动范围 | 活动 | 开始 | 结束 | 新增检查 | 模型 | 输入量 | 输出量 | 费用 | 币种 |\n"
            "| M1 | 设计 | 2026-01-01T00:00:00Z | 2026-01-01T01:00:00Z | 是 | A | 20 | 10 | 0.1 | USD |\n"
            "| M1 | 独立场景 | 2026-01-01T00:30:00Z | 2026-01-01T01:00:00Z | 是 | A | 15 | 5 | 0.2 | USD |\n"
            "| M1 | 返工 | 2026-01-01T01:00:00Z | 2026-01-01T02:00:00Z | 否 | — | — | — | — | — |\n"
            "| M1 | 人工等待 | 未知 | 未知 | 否 | B | 5 | 2 | 0.25 | CNY |\n"
        )
        metrics = self.audit()["metrics"]
        self.assertEqual(metrics["记录跨度秒"], 7200)
        self.assertEqual(metrics["活动耗时秒"]["新增检查"], 3600)
        self.assertEqual(metrics["返工占比%"], 50)
        self.assertEqual(metrics["无效时段"], 1)
        self.assertIsNone(metrics["测试后缺陷"])
        self.assertEqual(metrics["首审缺陷"], 1)
        self.assertEqual(metrics["模块平均返工轮次"], 1)
        self.assertEqual(metrics["实测模型用量"]["A"]["输入量"], 35)
        self.assertEqual(metrics["实测模型用量"]["B"]["输出量"], 2)
        self.assertEqual(metrics["已记录费用"], {"USD": "0.3", "CNY": "0.25"})
        with self.plan.open("a", encoding="utf-8") as stream:
            stream.write("\n| 统计对象 | 首审缺陷 | 返工轮次 |\n| M1 | 1 | 1 |\n")
        duplicated = self.audit()["metrics"]
        self.assertIsNone(duplicated["首审缺陷"])
        self.assertIsNone(duplicated["模块平均返工轮次"])


if __name__ == "__main__":
    unittest.main()
