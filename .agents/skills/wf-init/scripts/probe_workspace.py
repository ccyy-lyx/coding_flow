#!/usr/bin/env python3
"""Read-only workspace & tech-stack probe for wf-init.

Strictly read-only:
- Only invokes read-only git commands (rev-parse, status, remote).
- Never mutates working tree, index, branches, or files.
- Supports both single-repo workspaces and multi-repo parent workspaces.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

IGNORED_DIRS: Set[str] = {
    ".git",
    "node_modules",
    "dist",
    "build",
    "target",
    ".idea",
    ".openidea",
    ".vscode",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    ".vite",
    ".next",
    ".nuxt",
}

MANIFEST_STACK_MAP: Tuple[Tuple[str, str], ...] = (
    ("package.json", "Node.js / JavaScript / TypeScript"),
    ("pom.xml", "Java (Maven)"),
    ("build.gradle", "Java/Kotlin (Gradle)"),
    ("build.gradle.kts", "Java/Kotlin (Gradle Kotlin DSL)"),
    ("pyproject.toml", "Python (pyproject)"),
    ("requirements.txt", "Python (pip)"),
    ("go.mod", "Go"),
    ("Cargo.toml", "Rust"),
    ("pubspec.yaml", "Flutter / Dart"),
    ("Dockerfile", "Docker"),
    ("docker-compose.yml", "Docker Compose"),
    ("docker-compose.yaml", "Docker Compose"),
)


@dataclass
class CandidateCommand:
    purpose: str
    cwd: str
    command: str
    source: str


@dataclass
class RepoProbe:
    name: str
    rel_path: str
    is_git: bool
    branch: str = "N/A"
    head_sha: str = "N/A"
    remote_url: str = ""
    dirty_tracked: int = 0
    dirty_untracked: int = 0
    stacks: List[str] = field(default_factory=list)
    manifests: List[str] = field(default_factory=list)
    candidate_commands: List[CandidateCommand] = field(default_factory=list)
    existing_docs: List[str] = field(default_factory=list)
    env_files: List[str] = field(default_factory=list)
    unignored_env_files: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


def run_git(repo_path: Path, args: Sequence[str]) -> Tuple[int, str, str]:
    cmd = ["git", "-c", "core.quotepath=false", "-C", str(repo_path), *args]
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def is_git_repo(path: Path) -> bool:
    return path.is_dir() and (path / ".git").exists()


def norm_rel(base: Path, target: Path) -> str:
    try:
        rel = target.resolve().relative_to(base.resolve())
        s = str(rel).replace("\\", "/")
        return s if s else "."
    except ValueError:
        return str(target).replace("\\", "/")


def parse_status_counts(raw: str) -> Tuple[int, int]:
    tracked = 0
    untracked = 0
    entries = raw.split("\x00")
    i = 0
    while i < len(entries):
        item = entries[i]
        i += 1
        if len(item) < 4:
            continue
        xy = item[:2]
        if xy[0] in {"R", "C"} or xy[1] in {"R", "C"}:
            i += 1
        if xy == "??":
            untracked += 1
        elif xy != "!!":
            tracked += 1
    return tracked, untracked


def extract_package_json(pkg_path: Path, cwd_rel: str) -> Tuple[List[str], List[CandidateCommand]]:
    stacks: List[str] = []
    cmds: List[CandidateCommand] = []
    try:
        data = json.loads(pkg_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return stacks, cmds

    deps: Dict[str, str] = {}
    for key in ("dependencies", "devDependencies"):
        val = data.get(key)
        if isinstance(val, dict):
            deps.update({k: str(v) for k, v in val.items()})

    framework_hints = [
        ("vue", "Vue"),
        ("react", "React"),
        ("next", "Next.js"),
        ("nuxt", "Nuxt"),
        ("svelte", "Svelte"),
        ("vite", "Vite"),
        ("typescript", "TypeScript"),
        ("express", "Express"),
        ("fastify", "Fastify"),
        ("nest", "NestJS"),
        ("electron", "Electron"),
        ("tailwindcss", "Tailwind CSS"),
    ]
    for dep_key, label in framework_hints:
        if any(dep_key == d or d.startswith(f"@{dep_key}/") for d in deps):
            stacks.append(label)

    # Detect package manager
    parent = pkg_path.parent
    if (parent / "pnpm-lock.yaml").is_file():
        pm = "pnpm"
    elif (parent / "yarn.lock").is_file():
        pm = "yarn"
    elif (parent / "bun.lockb").is_file() or (parent / "bun.lock").is_file():
        pm = "bun"
    else:
        pm = "npm"

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        purpose_map = [
            ("dev", "本地开发启动"),
            ("start", "本地启动"),
            ("lint", "语法/风格检查"),
            ("typecheck", "类型检查"),
            ("check", "代码检查"),
            ("test", "自动化测试"),
            ("build", "生产构建"),
        ]
        for sname, purpose in purpose_map:
            if sname in scripts:
                run_cmd = f"{pm} run {sname}" if pm in {"npm", "pnpm", "bun"} else f"{pm} {sname}"
                cmds.append(CandidateCommand(purpose, cwd_rel, run_cmd, "package.json"))

    return stacks, cmds


def extract_python_commands(repo_path: Path, cwd_rel: str) -> List[CandidateCommand]:
    cmds: List[CandidateCommand] = []
    pyproject = repo_path / "pyproject.toml"
    text = ""
    if pyproject.is_file():
        try:
            text = pyproject.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
    if "pytest" in text or (repo_path / "tests").is_dir():
        cmds.append(
            CandidateCommand(
                "自动化测试",
                cwd_rel,
                "pytest" if "pytest" in text else "python -B -m unittest discover -s tests -v",
                "pyproject.toml / tests/",
            )
        )
    if "ruff" in text:
        cmds.append(CandidateCommand("代码检查", cwd_rel, "ruff check .", "pyproject.toml"))
    return cmds


def extract_other_commands(repo_path: Path, cwd_rel: str, manifests: Set[str]) -> List[CandidateCommand]:
    cmds: List[CandidateCommand] = []
    if "pom.xml" in manifests:
        cmds.append(CandidateCommand("编译检查", cwd_rel, "mvn -B compile", "pom.xml"))
        cmds.append(CandidateCommand("自动化测试", cwd_rel, "mvn -B test", "pom.xml"))
    if "build.gradle" in manifests or "build.gradle.kts" in manifests:
        gradlew = "./gradlew" if (repo_path / "gradlew").is_file() else "gradle"
        cmds.append(CandidateCommand("自动化测试", cwd_rel, f"{gradlew} test", "gradle"))
    if "go.mod" in manifests:
        cmds.append(CandidateCommand("静态检查", cwd_rel, "go vet ./...", "go.mod"))
        cmds.append(CandidateCommand("自动化测试", cwd_rel, "go test ./...", "go.mod"))
    if "Cargo.toml" in manifests:
        cmds.append(CandidateCommand("编译检查", cwd_rel, "cargo check", "Cargo.toml"))
        cmds.append(CandidateCommand("自动化测试", cwd_rel, "cargo test", "Cargo.toml"))
    return cmds


def check_env_hygiene(repo_path: Path, is_git: bool) -> Tuple[List[str], List[str]]:
    env_files: List[str] = []
    unignored: List[str] = []
    gitignore_text = ""
    gi = repo_path / ".gitignore"
    if gi.is_file():
        try:
            gitignore_text = gi.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass

    for child in sorted(repo_path.iterdir(), key=lambda p: p.name.lower()):
        if not child.is_file():
            continue
        name = child.name
        is_secret_env = name == ".env" or (
            name.startswith(".env.")
            and (
                name.endswith(".local")
                or "secret" in name.lower()
                or "private" in name.lower()
            )
            and not name.endswith((".example", ".sample", ".template"))
        )
        if is_secret_env:
            env_files.append(name)
            if is_git:
                rc, _, _ = run_git(repo_path, ["check-ignore", "-q", name])
                if rc != 0:
                    unignored.append(name)
            else:
                if ".env" not in gitignore_text:
                    unignored.append(name)
    return env_files, unignored


def probe_directory(workspace: Path, target: Path) -> RepoProbe:
    rel_path = norm_rel(workspace, target)
    name = target.name if rel_path != "." else target.name
    git_flag = is_git_repo(target)
    probe = RepoProbe(name=name, rel_path=rel_path, is_git=git_flag)

    if git_flag:
        rc_b, out_b, _ = run_git(target, ["rev-parse", "--abbrev-ref", "HEAD"])
        probe.branch = out_b.strip() if rc_b == 0 else "UNKNOWN"
        rc_h, out_h, _ = run_git(target, ["rev-parse", "--short", "HEAD"])
        probe.head_sha = out_h.strip() if rc_h == 0 else "UNBORN"
        rc_r, out_r, _ = run_git(target, ["remote", "get-url", "origin"])
        if rc_r == 0:
            probe.remote_url = out_r.strip()
        rc_s, out_s, _ = run_git(target, ["status", "--porcelain=v1", "-z", "-uall"])
        if rc_s == 0:
            probe.dirty_tracked, probe.dirty_untracked = parse_status_counts(out_s)

    found_manifests: Set[str] = set()
    stacks: List[str] = []
    for fname, stack_label in MANIFEST_STACK_MAP:
        if (target / fname).is_file():
            found_manifests.add(fname)
            stacks.append(stack_label)

    # Check .NET manifests
    for cs in list(target.glob("*.csproj")) + list(target.glob("*.sln")):
        found_manifests.add(cs.name)
        if ".NET / C#" not in stacks:
            stacks.append(".NET / C#")

    probe.manifests = sorted(found_manifests)

    if "package.json" in found_manifests:
        extra_stacks, pkg_cmds = extract_package_json(target / "package.json", rel_path)
        for s in extra_stacks:
            if s not in stacks:
                stacks.append(s)
        probe.candidate_commands.extend(pkg_cmds)

    if "pyproject.toml" in found_manifests or "requirements.txt" in found_manifests:
        probe.candidate_commands.extend(extract_python_commands(target, rel_path))

    probe.candidate_commands.extend(extract_other_commands(target, rel_path, found_manifests))
    probe.stacks = stacks

    # Existing docs & rules
    doc_candidates = [
        "AGENTS.md",
        "CLAUDE.md",
        "README.md",
        ".agents/rules/项目基线.md",
        ".cursor/rules",
    ]
    for dc in doc_candidates:
        if (target / dc).exists():
            probe.existing_docs.append(dc)

    probe.env_files, probe.unignored_env_files = check_env_hygiene(target, git_flag)
    if probe.unignored_env_files:
        probe.notes.append(
            f"⚠️ 检测到未加入 .gitignore 的敏感环境文件：{', '.join(probe.unignored_env_files)}"
        )

    # Check if README mentions whole-dist deployment (common frontend pitfall)
    readme = target / "README.md"
    if readme.is_file():
        try:
            rtext = readme.read_text(encoding="utf-8", errors="replace")
            if re.search(r"dist/assets|整份\s*`?dist`?", rtext):
                probe.notes.append("检测到 README 提及整份 dist/assets 共享部署，发布与回滚须按整包处理")
        except OSError:
            pass

    return probe


def discover_targets(workspace: Path) -> Tuple[str, List[Path]]:
    child_git_repos = [
        c
        for c in sorted(workspace.iterdir(), key=lambda p: p.name.lower())
        if c.is_dir() and not c.name.startswith(".") and c.name not in IGNORED_DIRS and is_git_repo(c)
    ]
    if child_git_repos and not is_git_repo(workspace):
        return "多仓工作区", child_git_repos
    if is_git_repo(workspace):
        return "单仓项目", [workspace]
    # Non-git folder: check if children look like subprojects
    child_projects = [
        c
        for c in sorted(workspace.iterdir(), key=lambda p: p.name.lower())
        if c.is_dir()
        and not c.name.startswith(".")
        and c.name not in IGNORED_DIRS
        and any((c / mf).is_file() for mf, _ in MANIFEST_STACK_MAP)
    ]
    if child_projects and not any((workspace / mf).is_file() for mf, _ in MANIFEST_STACK_MAP):
        return "多目录项目（未初始化 Git）", child_projects
    return "单目录项目（未初始化 Git）", [workspace]


def render_markdown(workspace: Path, layout: str, probes: Sequence[RepoProbe]) -> str:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    has_root_agents = (workspace / "AGENTS.md").is_file()
    has_baseline = (workspace / ".agents" / "rules" / "项目基线.md").is_file()

    lines: List[str] = [
        "# 冷启动只读体检快照（probe_workspace）",
        "",
        f"- **扫描时间**：`{now}`",
        f"- **工作区目录**：`{workspace}`（严格只读，未改动任何文件或 Git）",
        f"- **工作区形态**：{layout}（共探测到 {len(probes)} 个项目/仓库）",
        f"- **工作流接入状态**：根 `AGENTS.md` `{'已存在' if has_root_agents else '尚未创建'}`｜`.agents/rules/项目基线.md` `{'已存在（刷新模式）' if has_baseline else '尚未创建（首次建档）'}`",
        "",
        "## 1. 仓库与技术栈总览",
        "",
        "| 名称 | 相对路径 | Git 分支 / HEAD | 脏文件（M / U） | 识别到的技术栈 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for p in probes:
        git_str = f"`{p.branch}` / `{p.head_sha}`" if p.is_git else "非 Git"
        dirty_str = f"{p.dirty_tracked} / {p.dirty_untracked}" if p.is_git else "—"
        stack_str = "、".join(p.stacks) if p.stacks else "未识别（可能是空目录或文档仓）"
        lines.append(f"| `{p.name}` | `{p.rel_path}` | {git_str} | {dirty_str} | {stack_str} |")

    lines.extend(["", "## 2. 候选验证命令（均待 AI 安全实测后再标 `[已核实]`）"])
    all_cmds = [(p.name, c) for p in probes for c in p.candidate_commands]
    if not all_cmds:
        lines.append("- 未自动提取到标准构建/测试脚本，请结合目录实查或询问用户确认。")
    else:
        lines.extend([
            "",
            "| 所属项目 | 用途 | 执行目录 | 候选命令 | 提取来源 |",
            "| --- | --- | --- | --- | --- |",
        ])
        for pname, c in all_cmds:
            lines.append(f"| `{pname}` | {c.purpose} | `{c.cwd}` | `{c.command}` | `{c.source}` |")

    lines.extend(["", "## 3. 既有规范文件与安全卫生提醒"])
    any_note = False
    for p in probes:
        if p.existing_docs:
            any_note = True
            lines.append(
                f"- `{p.rel_path}` 已有文档/规则：" + "、".join(f"`{d}`" for d in p.existing_docs)
            )
        for n in p.notes:
            any_note = True
            lines.append(f"- `{p.rel_path}`：{n}")
    if not any_note:
        lines.append("- 未发现额外安全卫生告警。")

    return "\n".join(lines) + "\n"


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="wf-init 只读项目体检脚本")
    parser.add_argument("--workspace", default=".", help="项目或工作区根目录（默认当前目录）")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON 格式")
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    workspace = Path(args.workspace).resolve()
    if not workspace.is_dir():
        print(f"[ERROR] 工作区目录不存在: {workspace}", file=sys.stderr)
        return 2

    layout, targets = discover_targets(workspace)
    probes = [probe_directory(workspace, t) for t in targets]

    if args.as_json:
        payload = {
            "workspace": str(workspace),
            "layout": layout,
            "has_root_agents": (workspace / "AGENTS.md").is_file(),
            "has_project_baseline": (workspace / ".agents" / "rules" / "项目基线.md").is_file(),
            "repos": [asdict(p) for p in probes],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(workspace, layout, probes))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
