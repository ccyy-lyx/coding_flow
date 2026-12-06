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


if __name__ == "__main__":
    unittest.main()
