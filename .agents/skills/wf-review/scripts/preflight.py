#!/usr/bin/env python3
"""Read-only preflight collector and language-agnostic mechanical scanner for wf-review.

Strictly read-only:
- Only invokes read-only git commands (rev-parse, status, merge-base, diff, show, log, ls-files).
- Never mutates working tree, index, branches, or repository files.
- Captures BOTH tracked modifications AND all untracked new files (-uall) in working mode.
- Uses git merge-base in range mode so diverged base-branch commits never pollute feature reviews.
- In module mode anchors each participating repository to its own immutable starting commit.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_shared"))
from review_scope import (AUTO_REVIEW_V2, auto_review_policy, contract_digest, delivery_scope_text, digest, git_output, plan_bases,
                          repo_id, review_fingerprint, run_git, scope_bases, validate_base, worktree_digest)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

IGNORED_DIR_PARTS: Set[str] = {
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
    ".vite",
    ".pytest_cache",
}

BINARY_EXTENSIONS: Set[str] = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".xlsx", ".xls",
    ".docx", ".doc", ".zip", ".tar", ".gz", ".jar", ".war",
    ".class", ".exe", ".dll", ".mp4", ".mov", ".webm", ".pyc",
}

LOCK_FILENAMES: Set[str] = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "poetry.lock",
    "go.sum",
}

LARGE_FILE_BYTES = 1024 * 1024  # 1 MiB

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

SECRET_KV_RE = re.compile(
    r"""(?i)\b(password|passwd|jwt[-_]?key|jwt[-_]?secret|sm4[-_]?key|api[-_]?key|secret[-_]?key|access[-_]?secret|private[-_]?key|auth[-_]?token|access[-_]?token)\b\s*[:=]\s*["']?([^"'\s,;}{]{6,})["']?"""
)
PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
TOKEN_PREFIX_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)
SAFE_VALUE_RE = re.compile(
    r"(?i)(\$\{|process\.env|os\.environ|System\.getenv|example|changeme|placeholder|your[_-]|dummy|fake|test|mock|\*{3,}|<[^>]+>|〈[^〉]+〉|null|none|true|false)"
)
CONFLICT_MARKER_RE = re.compile(r"^(?:<{7}\s|={7}$|>{7}\s)")
DEBUG_LEFTOVER_RE = re.compile(
    r"(?:\bSystem\.out\.print|\.printStackTrace\s*\(|\bconsole\.log\s*\(|\bdebugger\s*;|\bpdb\.set_trace\s*\(|\bbreakpoint\s*\()"
)


@dataclass
class ChangedFile:
    path: str
    status: str  # untracked | added | modified | deleted | renamed | reverted
    old_path: Optional[str] = None
    line_count: Optional[int] = None
    added_lines: int = 0
    sources: List[str] = field(default_factory=list)
    previous_paths: List[str] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    severity: str  # 阻塞 | 重要
    repo: str
    file: str
    line: int
    message: str
    snippet: str = ""


@dataclass
class RepoReport:
    repo: str
    repo_path: str
    branch: str
    head_sha: str
    mode: str
    base_ref: Optional[str] = None
    merge_base: Optional[str] = None
    head_ref: Optional[str] = None
    files: List[ChangedFile] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    worktree_digest: str = ""


def is_git_repo(path: Path) -> bool:
    return path.is_dir() and (path / ".git").exists()


def normalize_rel_path(raw: str) -> str:
    p = raw.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def should_skip_content_scan(rel_path: str) -> bool:
    norm = normalize_rel_path(rel_path)
    parts = norm.split("/")
    if any(p in IGNORED_DIR_PARTS for p in parts):
        return True
    name = parts[-1]
    if name in LOCK_FILENAMES:
        return True
    return Path(name).suffix.lower() in BINARY_EXTENSIONS


def is_test_path(rel_path: str) -> bool:
    norm = "/" + normalize_rel_path(rel_path).lower()
    return (
        "/src/test/" in norm
        or "/tests/" in norm
        or "/__tests__/" in norm
        or norm.endswith(("test.java", "tests.java", "it.java", "_test.go", "_test.py"))
        or Path(norm).name.startswith("test_")
        or ".spec." in norm
        or ".test." in norm
    )


def implementation_state(repo: Path, plan: Path) -> str:
    """给补证与实质回修区分实现版本，完整范围与脱敏仍使用原快照。"""
    def included(name: str) -> bool:
        artifact = plan.parent.parent.name == ".docs" and (repo / name).is_relative_to(plan.parent)
        return not artifact and not is_test_path(name)

    contents, staged = {}, {}
    for entry in git_output(repo, "ls-files", "--stage", "-z").split("\0"):
        metadata, _, name = entry.partition("\t")
        if entry and included(name):
            mode, blob, stage = metadata.split()
            if stage != "0":
                raise ValueError(f"{name} 仍有合并冲突")
            contents[name] = [mode, blob]
    for entry in git_output(repo, "status", "--porcelain=v1", "--no-renames", "-z", "-uall").split("\0"):
        if not entry or entry[1] == " " or not included(entry[3:]):
            continue
        name = entry[3:]
        path = repo / name
        indexed = contents.get(name)
        if entry[0] not in " ?" and indexed:
            staged[name] = indexed
        if path.is_symlink():
            content = str(path.readlink())
        elif path.is_file():
            content = git_output(repo, "hash-object", f"--path={name}", "--", name).strip()
        elif path.is_dir():
            content = worktree_digest(path) + git_output(path, "rev-parse", "HEAD").strip()
        else:
            contents.pop(name, None)
            continue
        contents[name] = [indexed[0] if indexed else "100644", content]
    return digest([contents, staged])


def snippet_of(line: str, limit: int = 120) -> str:
    s = line.strip()
    return s if len(s) <= limit else s[: limit - 3] + "..."


def discover_repos(workspace: Path) -> List[Path]:
    if is_git_repo(workspace):
        return [workspace]
    repos: List[Path] = []
    for child in sorted(workspace.iterdir(), key=lambda p: p.name.lower()):
        if child.name.startswith(".") or not is_git_repo(child):
            continue
        if git_output(child, "status", "--porcelain=v1", "-uall").strip():
            repos.append(child)
    return repos


def parse_status_porcelain_z(raw: str) -> List[ChangedFile]:
    entries = raw.split("\x00")
    results: List[ChangedFile] = []
    i = 0
    while i < len(entries):
        item = entries[i]
        i += 1
        if len(item) < 4:
            continue
        xy = item[:2]
        path = normalize_rel_path(item[3:])
        old_path: Optional[str] = None
        if xy[0] in {"R", "C"} or xy[1] in {"R", "C"}:
            if i < len(entries):
                old_path = normalize_rel_path(entries[i])
                i += 1
            status = "renamed"
        elif xy == "??":
            status = "untracked"
        elif xy == "!!":
            continue
        elif "D" in xy and xy[0] != "A":
            status = "deleted"
        elif xy[0] == "A" or xy[1] == "A":
            status = "added"
        else:
            status = "modified"
        results.append(ChangedFile(path=path, status=status, old_path=old_path))
    return results


def parse_diff_name_status_z(raw: str) -> List[ChangedFile]:
    tokens = [t for t in raw.split("\x00") if t != ""]
    results: List[ChangedFile] = []
    i = 0
    while i < len(tokens):
        code = tokens[i]
        i += 1
        if not code:
            continue
        kind = code[0]
        if kind in {"R", "C"}:
            if i + 1 >= len(tokens):
                break
            old_p = normalize_rel_path(tokens[i])
            new_p = normalize_rel_path(tokens[i + 1])
            i += 2
            results.append(ChangedFile(path=new_p, status="renamed", old_path=old_p))
        else:
            if i >= len(tokens):
                break
            p = normalize_rel_path(tokens[i])
            i += 1
            status_map = {"A": "added", "M": "modified", "D": "deleted", "T": "modified"}
            results.append(ChangedFile(path=p, status=status_map.get(kind, "modified")))
    return results


def get_added_line_numbers(diff_text: str) -> Set[int]:
    added: Set[int] = set()
    cur_line = 0
    in_hunk = False
    for line in diff_text.splitlines():
        m = HUNK_RE.match(line)
        if m:
            cur_line = int(m.group(1))
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if line.startswith(("\\", "-")):
            continue
        if line.startswith("+"):
            added.add(cur_line)
            cur_line += 1
        else:
            cur_line += 1
    return added


def read_file_text(
    repo_path: Path, rel_path: str, mode: str, head_ref: Optional[str]
) -> Optional[str]:
    if mode == "range" and head_ref:
        rc, out, _ = run_git(repo_path, ["show", f"{head_ref}:{rel_path}"])
        return out if rc == 0 else None
    full = repo_path / rel_path
    if full.is_symlink():
        return str(full.readlink())
    if not full.is_file():
        return None
    try:
        return full.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def check_file_level_rules(
    repo_name: str,
    repo_path: Path,
    changed: ChangedFile,
    mode: str,
    forbidden_paths: Sequence[str],
) -> List[Finding]:
    findings: List[Finding] = []
    norm = normalize_rel_path(changed.path)
    low = norm.lower()
    fname = Path(norm).name.lower()

    # MECH-SEC-03: local secret .env files (.env / .env.local / .env.*.local / *secret* / *private*)
    is_secret_env = fname == ".env" or (
        fname.startswith(".env.")
        and (fname.endswith(".local") or "secret" in fname or "private" in fname)
        and not fname.endswith((".example", ".sample", ".template"))
    )
    if is_secret_env:
        findings.append(
            Finding(
                "MECH-SEC-03",
                "阻塞",
                repo_name,
                norm,
                1,
                "检测到本地敏感环境文件 .env，严禁提交进代码仓（应加入 .gitignore，只提交 .env.example）",
            )
        )

    # MECH-HYG-01: throwaway prototype accidentally placed outside .docs/
    if fname in {"prototype.html", "style-options.html"} and not low.startswith(".docs/"):
        findings.append(
            Finding(
                "MECH-HYG-01",
                "阻塞",
                repo_name,
                norm,
                1,
                "可丢弃原型 HTML 必须隔离在 .docs/<名称>/原型/，严禁放入业务源码目录",
            )
        )

    # MECH-SCOPE-01: forbidden paths from 项目基线.md
    for fp in forbidden_paths:
        fp_norm = normalize_rel_path(fp).lower()
        paths = [low, changed.old_path or "", *changed.previous_paths]
        if fp_norm and any(fp_norm in path.lower() for path in paths):
            findings.append(
                Finding(
                    "MECH-SCOPE-01",
                    "阻塞",
                    repo_name,
                    norm,
                    1,
                    f"命中项目保护禁区路径 `{fp}`，严禁擅自删改受保护目录/文件",
                )
            )

    # MECH-HYG-02: oversized file in working tree
    if mode != "range" and changed.status != "deleted" and Path(norm).name not in LOCK_FILENAMES:
        full = repo_path / norm
        try:
            if full.is_file() and full.stat().st_size > LARGE_FILE_BYTES:
                size_mb = full.stat().st_size / (1024 * 1024)
                findings.append(
                    Finding(
                        "MECH-HYG-02",
                        "重要",
                        repo_name,
                        norm,
                        1,
                        f"文件体积达 {size_mb:.2f} MiB（超过 1 MiB），请核实是否误放入大体积产物或数据文件",
                    )
                )
        except OSError:
            pass

    return findings


def scan_secrets_and_ips(
    repo_name: str,
    rel_path: str,
    content: str,
    target_lines: Set[int],
    allow_md: bool = False,
) -> List[Finding]:
    findings: List[Finding] = []
    norm = normalize_rel_path(rel_path)
    ext = Path(norm).suffix.lower()
    fname = Path(norm).name.lower()

    if not allow_md and ext == ".md":
        return findings
    if is_test_path(norm):
        return findings
    if fname.endswith((".example", ".sample", ".template")):
        return findings

    for idx, raw in enumerate(content.splitlines(), start=1):
        if idx not in target_lines:
            continue
        stripped = raw.strip()
        if not allow_md and stripped.startswith(("//", "#", "*", "--")):
            continue

        if PRIVATE_KEY_HEADER_RE.search(raw):
            findings.append(
                Finding(
                    "MECH-SEC-01",
                    "阻塞",
                    repo_name,
                    norm,
                    idx,
                    "检测到明文私钥头（PRIVATE KEY），严禁写入源码或文档",
                    "-----BEGIN ... PRIVATE KEY-----",
                )
            )
            continue

        tm = TOKEN_PREFIX_RE.search(raw)
        if tm and not SAFE_VALUE_RE.search(tm.group(0)):
            masked = raw.replace(tm.group(0), tm.group(0)[:6] + "***")
            findings.append(
                Finding(
                    "MECH-SEC-01",
                    "阻塞",
                    repo_name,
                    norm,
                    idx,
                    "检测到疑似明文 API Key / 访问令牌前缀",
                    snippet_of(masked),
                )
            )

        km = SECRET_KV_RE.search(raw)
        if km and not SAFE_VALUE_RE.search(km.group(2)):
            masked = re.sub(re.escape(km.group(2)), "***", raw)
            findings.append(
                Finding(
                    "MECH-SEC-01",
                    "阻塞",
                    repo_name,
                    norm,
                    idx,
                    f"疑似明文写入敏感凭据字段 `{km.group(1)}`",
                    snippet_of(masked),
                )
            )

        ip_m = PRIVATE_IP_RE.search(raw)
        if ip_m and not norm.endswith("application-local.yml"):
            findings.append(
                Finding(
                    "MECH-SEC-02",
                    "阻塞",
                    repo_name,
                    norm,
                    idx,
                    f"检测到疑似硬编码内网私有 IP `{ip_m.group(0)}`",
                    snippet_of(raw),
                )
            )

    return findings


def scan_common_code_hygiene(
    repo_name: str, rel_path: str, content: str, target_lines: Set[int]
) -> List[Finding]:
    findings: List[Finding] = []
    norm = normalize_rel_path(rel_path)
    ext = Path(norm).suffix.lower()
    test_flag = is_test_path(norm)
    is_mybatis_xml = ext == ".xml" and ("<mapper" in content or "mybatis" in content.lower())

    for idx, raw in enumerate(content.splitlines(), start=1):
        if idx not in target_lines:
            continue

        # MECH-GIT-01: unresolved merge conflict markers
        if CONFLICT_MARKER_RE.match(raw):
            findings.append(
                Finding(
                    "MECH-GIT-01",
                    "阻塞",
                    repo_name,
                    norm,
                    idx,
                    "检测到未解决的 Git 合并冲突标记",
                    snippet_of(raw),
                )
            )

        if test_flag or ext == ".md":
            continue

        stripped = raw.strip()
        if stripped.startswith(("//", "#", "*", "--")):
            continue

        # MECH-HYG-03: debug leftovers
        if ext in {".java", ".js", ".ts", ".jsx", ".tsx", ".vue", ".py"}:
            if DEBUG_LEFTOVER_RE.search(raw):
                findings.append(
                    Finding(
                        "MECH-HYG-03",
                        "重要",
                        repo_name,
                        norm,
                        idx,
                        "生产代码疑似残留调试输出或断点，请核实并清理",
                        snippet_of(raw),
                    )
                )

        # MECH-SQL-01: MyBatis ${} dynamic SQL interpolation
        if is_mybatis_xml and re.search(r"\$\{[^}]+\}", raw):
            findings.append(
                Finding(
                    "MECH-SQL-01",
                    "阻塞",
                    repo_name,
                    norm,
                    idx,
                    "MyBatis XML 出现 ${} 字符串拼接，存在 SQL 注入风险，请核实并改用 #{}",
                    snippet_of(raw),
                )
            )
        elif ext == ".java" and re.search(r"@(Select|Update|Delete|Insert)\b.*\$\{", raw):
            findings.append(
                Finding(
                    "MECH-SQL-01",
                    "阻塞",
                    repo_name,
                    norm,
                    idx,
                    "SQL 注解中出现 ${} 字符串拼接，存在 SQL 注入风险，请改用 #{}",
                    snippet_of(raw),
                )
            )

    return findings


def module_files(repo: Path, base: str, head: str) -> List[ChangedFile]:
    """分别追踪改动来源，再用起点到磁盘的净差异确定最终状态。"""
    def changes(*refs: str) -> List[ChangedFile]:
        raw = git_output(repo, "diff", "--name-status", "-z", "-M", *refs, "--")
        return parse_diff_name_status_z(raw)

    if git_output(repo, "ls-files", "--unmerged", "-z"):
        raise ValueError("存在未合并文件，无法确定模块最终内容")
    sources: Dict[str, List[str]] = {}
    origins: Dict[str, List[str]] = {}
    # 逐个提交列出历史路径，覆盖先提交后还原的内容。首父链上的合并按实际引入的树差异采集。
    committed = git_output(repo, "log", "--reverse", "--first-parent", "--diff-merges=first-parent",
                           "--format=", "--name-status", "-z", "-M", f"{base}..{head}", "--")
    for layer, files in [("committed", parse_diff_name_status_z(committed)),
                         ("staged", changes("--cached", head)), ("unstaged", changes())]:
        for change in files:
            if change.old_path:
                origins[change.path] = origins.pop(change.old_path, []) + [change.old_path]
                sources[change.path] = sources.pop(change.old_path, [])
            layers = sources.setdefault(change.path, [])
            if layer not in layers:
                layers.append(layer)

    final = {change.path: change for change in changes(base)}
    untracked = git_output(repo, "ls-files", "--others", "--exclude-standard", "-z")
    for name in untracked.split("\0"):
        if name:
            # 暂存删除又在原路径重建时，实际磁盘仍有内容，须全量扫描。
            final[name] = ChangedFile(name, "untracked")
            sources.setdefault(name, []).append("untracked")
    for name in sources.keys() - final.keys():
        # 包括已提交后本地撤回、暂存后又还原的路径，保留来源以便对账。
        final[name] = ChangedFile(name, "reverted")
    for name, change in final.items():
        change.sources = sources.get(name, [])
        change.previous_paths = origins.get(name, [])
        if not change.old_path and change.previous_paths:
            change.old_path = change.previous_paths[0]
    return [final[name] for name in sorted(final)]


def inspect_repo(
    repo_path: Path,
    mode: str,
    base_ref: Optional[str],
    head_ref: Optional[str],
    forbidden_paths: Sequence[str],
    name: Optional[str] = None,
    plan_path: Optional[Path] = None,
) -> RepoReport:
    repo_name = name or repo_path.name
    if not is_git_repo(repo_path):
        return RepoReport(
            repo=repo_name,
            repo_path=str(repo_path),
            branch="N/A",
            head_sha="N/A",
            mode=mode,
            base_ref=base_ref,
            head_ref=head_ref,
            errors=[f"不是有效的 Git 仓库目录: {repo_path}"],
        )

    rc_b, out_b, _ = run_git(repo_path, ["rev-parse", "--abbrev-ref", "HEAD"])
    branch = out_b.strip() if rc_b == 0 else "UNKNOWN"
    rc_h, out_h, _ = run_git(repo_path, ["rev-parse", "--verify", "HEAD"])
    head_sha = out_h.strip() if rc_h == 0 else "UNBORN"

    report = RepoReport(
        repo=repo_name,
        repo_path=str(repo_path),
        branch=branch,
        head_sha=head_sha,
        mode=mode,
        base_ref=base_ref,
        head_ref=head_ref,
    )

    try:
        if mode != "range":
            report.worktree_digest = worktree_digest(repo_path, plan_path)
        collect_files(repo_path, report, forbidden_paths)
        if mode != "range":
            changed_head = rc_h == 0 and git_output(repo_path, "rev-parse", "HEAD").strip() != head_sha
            if changed_head or worktree_digest(repo_path, plan_path) != report.worktree_digest:
                raise ValueError("采集期间版本或工作区变化，请重新预检")
    except (OSError, ValueError) as error:
        report.errors.append(str(error))
    return report


def collect_files(repo_path: Path, report: RepoReport, forbidden_paths: Sequence[str]) -> None:
    mode, base_ref, head_ref = report.mode, report.base_ref, report.head_ref
    repo_name = report.repo
    diff_base = "HEAD"
    if mode == "working":
        files = parse_status_porcelain_z(git_output(repo_path, "status", "--porcelain=v1", "-z", "-uall"))
    elif mode == "module":
        if not base_ref or head_ref != "HEAD":
            raise ValueError("module 模式须提供模块起始提交并以当前 HEAD 与工作区为终点")
        diff_base = validate_base(repo_path, base_ref, report.head_sha)
        report.base_ref = diff_base
        files = module_files(repo_path, diff_base, report.head_sha)
    else:
        if not base_ref:
            raise ValueError("range 模式必须指定 --base")
        head_ref = git_output(repo_path, "rev-parse", "--verify", "--end-of-options", f"{head_ref or 'HEAD'}^{{commit}}").strip()
        base = git_output(repo_path, "rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}").strip()
        report.head_sha = head_ref
        report.merge_base = git_output(repo_path, "merge-base", base, head_ref).strip()
        diff_base = f"{report.merge_base}..{head_ref}"
        files = parse_diff_name_status_z(git_output(repo_path, "diff", "--name-status", "-z", "-M", diff_base))

    for cf in files:
        report.files.append(cf)
        report.findings.extend(
            check_file_level_rules(repo_name, repo_path, cf, mode, forbidden_paths)
        )
        if cf.status in {"deleted", "reverted"} or should_skip_content_scan(cf.path):
            continue

        content = read_file_text(
            repo_path, cf.path, mode, head_ref if mode == "range" else None
        )
        if content is None:
            raise ValueError(f"无法读取被审文件 {cf.path}")
        total_lines = len(content.splitlines())
        cf.line_count = total_lines

        if cf.status in {"untracked", "added"}:
            target_lines = set(range(1, total_lines + 1))
            cf.added_lines = total_lines
        else:
            diff_out = git_output(repo_path, "diff", "--no-ext-diff", "--unified=0", diff_base, "--", cf.path)
            target_lines = get_added_line_numbers(diff_out)
            cf.added_lines = len(target_lines)

        if not target_lines:
            continue

        report.findings.extend(scan_common_code_hygiene(repo_name, cf.path, content, target_lines))
        report.findings.extend(scan_secrets_and_ips(repo_name, cf.path, content, target_lines))


def scan_docs_dir(docs_dir: Path) -> List[Finding]:
    findings: List[Finding] = []
    if not docs_dir.is_dir():
        raise ValueError(f"文档扫描目录不存在 {docs_dir}")
    for fp in sorted(docs_dir.rglob("*.md")):
        if not fp.is_file():
            continue
        text = fp.read_text(encoding="utf-8", errors="replace")
        rel = normalize_rel_path(str(fp.relative_to(docs_dir)))
        all_lines = set(range(1, len(text.splitlines()) + 1))
        findings.extend(scan_secrets_and_ips(".docs", rel, text, all_lines, allow_md=True))
    return findings


def delivery_paths(text: str, reports: Sequence[RepoReport]) -> Tuple[Dict[str, str], Counter, List[str]]:
    """只解析清单条目，兼容旧版按仓库分组的路径，禁止文件名子串匹配。"""
    paths = {}
    renames = Counter()
    conflicts = []
    default = reports[0].repo if len(reports) == 1 else ""
    current = default
    labels = {"新增": "added", "修改": "modified", "删除": "deleted", "重命名": "renamed",
              "移动": "renamed", "还原": "reverted", "未跟踪": "untracked"}
    for line in text.replace("\\", "/").splitlines():
        heading = re.search(r"仓库\s*`([^`]+)`", line)
        if heading:
            current = heading.group(1)
            continue
        entry = re.match(r"^\s*[-*]?\s*`?\[([^\]]+)\]`?\s*(.*)", line)
        status = ""
        if entry:
            status = labels.get(entry[1], entry[1])
            if status not in labels.values():
                continue
            values = re.findall(r"`([^`]+)`", entry[2]) or [entry[2].strip()]
        elif line.startswith("已改："):
            values = [line[3:].strip(" `")]
        elif re.fullmatch(r"[\w./-]+:[^`]+", line.strip(" `")):
            values = [line.strip(" `")]
        else:
            continue
        chain = []
        for value in values:
            repo, sep, name = value.partition(":")
            if not sep:
                repo, name = current, value
            key = f"{repo}:{normalize_rel_path(name)}"
            # 改名链描述历史，同一路径还可单列最终的新增、删除或还原。
            if status in ("renamed", ""):
                paths.setdefault(key, status)
            else:
                if paths.get(key) not in (None, "", "renamed", status):
                    conflicts.append(f"{key} 的清单类型相互冲突")
                paths[key] = status
            chain.append(key)
        if status == "renamed":
            if len(chain) < 2:
                conflicts.append(f"重命名缺少两端 {chain}")
            renames.update(zip(chain, chain[1:]))
    return paths, renames, conflicts


def cross_check_delivery(
    delivery_path: Path, reports: Sequence[RepoReport]
) -> Dict[str, object]:
    exists = delivery_path.is_file()
    text = delivery_path.read_text(encoding="utf-8-sig") if exists else ""
    manifest = delivery_scope_text(text)
    declared, renames, mismatches = delivery_paths(manifest, reports)
    actual = {}
    expected_renames = Counter()
    for rep in reports:
        for cf in rep.files:
            actual[f"{rep.repo}:{cf.path}"] = cf.status
            previous = cf.previous_paths or ([cf.old_path] if cf.old_path else [])
            for old, new in zip(previous, previous[1:] + [cf.path]):
                actual.setdefault(f"{rep.repo}:{old}", "原路径")
                expected_renames[(f"{rep.repo}:{old}", f"{rep.repo}:{new}")] += 1
    missing = [f"{key} ({actual[key]})" for key in sorted(actual.keys() - declared.keys())]
    extra = sorted(declared.keys() - actual.keys())
    if renames != expected_renames:
        mismatches.append("重命名起点、去向或中间路径与实际不符")
    for key in sorted(declared.keys() & actual.keys()):
        status = actual[key]
        expected = {"untracked": ("added", "untracked"), "原路径": ("renamed", "deleted")}.get(status, (status,))
        if declared[key] and declared[key] not in expected:
            mismatches.append(f"{key} 的清单类型 {declared[key]} 与实际状态 {status} 冲突")
    return {
        "exists": exists,
        "path": str(delivery_path),
        "unmentioned_files": missing,
        "extra_files": extra,
        "status_mismatches": mismatches,
        "manifest_digest": digest(manifest) if exists else None,
        "matched": exists and not missing and not extra and not mismatches,
        "note": f"漏报 {len(missing)} 项，多报 {len(extra)} 项，类型不符 {len(mismatches)} 项" if exists else "未找到提测清单",
    }


def render_markdown(
    workspace: Path,
    mode: str,
    reports: Sequence[RepoReport],
    delivery_check: Optional[Dict[str, object]],
    doc_findings: Sequence[Finding],
    snapshot: Optional[dict] = None,
) -> str:
    now_str = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines: List[str] = [
        "# Stage 0 只读预检快照（preflight）",
        "",
        f"- **扫描时间**：`{now_str}`",
        f"- **工作区**：`{workspace}`",
        f"- **审查模式**：`{mode}`（只读，未修改任何 Git 或源码状态）",
        "",
        "## 1. 仓库快照指纹",
        "",
        "| 仓库 | 分支 | HEAD | merge-base | Modified/Added/Deleted | Untracked（新文件） | 机械命中（阻塞 / 重要） |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]

    all_findings: List[Finding] = list(doc_findings)
    for rep in reports:
        untracked_cnt = sum(1 for f in rep.files if f.status == "untracked")
        tracked_cnt = len(rep.files) - untracked_cnt
        b_cnt = sum(1 for x in rep.findings if x.severity == "阻塞")
        m_cnt = sum(1 for x in rep.findings if x.severity == "重要")
        all_findings.extend(rep.findings)
        mb = f"`{rep.merge_base}`" if rep.merge_base else "—"
        lines.append(
            f"| `{rep.repo}` | `{rep.branch}` | `{rep.head_sha}` | {mb} | {tracked_cnt} | {untracked_cnt} | {b_cnt} / {m_cnt} |"
        )

    if any(rep.errors for rep in reports):
        lines.extend(["", "### 仓库读取告警"])
        for rep in reports:
            for e in rep.errors:
                lines.append(f"- `{rep.repo}`：{e}")
    elif snapshot:
        lines.append(f"\n审查快照：`{json.dumps(snapshot, ensure_ascii=False, sort_keys=True)}`")

    lines.extend(["", "## 2. 全量变动文件清单（含 Untracked 新文件）"])
    for rep in reports:
        lines.append(f"\n### `{rep.repo}`（{len(rep.files)} 个文件）")
        if not rep.files:
            lines.append("- （无变动）")
            continue
        for cf in rep.files:
            extra = (
                f"，共 {cf.line_count} 行"
                if cf.status in {"untracked", "added"} and cf.line_count is not None
                else (f"，+{cf.added_lines} 行" if cf.added_lines else "")
            )
            old_names = cf.previous_paths or ([cf.old_path] if cf.old_path else [])
            rename_info = f"（原 `{' → '.join(old_names)}`）" if old_names else ""
            sources = f"，来源 {', '.join(cf.sources)}" if cf.sources else ""
            lines.append(f"- `[{cf.status}]` `{cf.path}`{rename_info}{extra}{sources}")

    if delivery_check is not None:
        lines.extend(["", "## 3. 交接快照 `最新提测.md` 对账"])
        lines.append(f"- **路径**：`{delivery_check['path']}`")
        lines.append(f"- **结论**：{delivery_check['note']}")
        for item in delivery_check.get("unmentioned_files", []):  # type: ignore[union-attr]
            lines.append(f"  - 未在交接单提及：`{item}`")
        for item in delivery_check.get("extra_files", []):
            lines.append(f"  - 清单多报：`{item}`")
        for item in delivery_check.get("status_mismatches", []):
            lines.append(f"  - 类型不符：`{item}`")

    unreviewed = (snapshot or {}).get("auto_code_review", {}).get("choice") == "skip"
    reviewer = "执行者自检" if unreviewed else "工程规范审查"
    lines.extend(["", f"## 4. 通用机械红线预检命中（须在{reviewer}中逐条复核）"])
    if not all_findings:
        lines.append("- 无机械红线命中。按本批约定完成项目基线与风险要求的核验。")
    else:
        lines.append("")
        lines.append("| 级别 | 规则编号 | 定位（repo:file:line） | 说明 | 代码片段 |")
        lines.append("| --- | --- | --- | --- | --- |")
        sev_order = {"阻塞": 0, "重要": 1}
        for f in sorted(
            all_findings, key=lambda x: (sev_order.get(x.severity, 9), x.repo, x.file, x.line)
        ):
            snip = f.snippet.replace("|", "\\|").replace("`", "'")
            msg = f.message.replace("|", "\\|")
            lines.append(
                f"| `{f.severity}` | `{f.rule_id}` | `{f.repo}:{f.file}:{f.line}` | {msg} | `{snip}` |"
            )

    return "\n".join(lines) + "\n"


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="wf-review 只读多仓采集与通用机械红线预检脚本")
    parser.add_argument("--workspace", default=".", help="工作区根目录（默认当前目录）")
    parser.add_argument(
        "--repos",
        default="auto",
        help="逗号分隔的仓库目录名/路径（单仓可传 .），或 auto 自动发现",
    )
    parser.add_argument(
        "--mode",
        choices=["working", "range", "module"],
        default="working",
        help="working=工作区，range=提交区间，module=从各仓固定起点到当前磁盘",
    )
    parser.add_argument("--base", default=None, help="range 基线或单仓 module 起始提交 SHA")
    parser.add_argument("--plan", help="含 2.3 节逐仓基线的 03 计划")
    parser.add_argument("--fix-record", help="读取修护单的逐仓起点，合并全部仓库与同一修护单对账")
    parser.add_argument("--module", help="模块编号如 M1，或 整体")
    parser.add_argument("--head", default="HEAD", help="range 模式的终点 commit/分支")
    parser.add_argument("--delivery", default=None, help="可选：最新提测.md 路径，用于改动对账")
    parser.add_argument(
        "--forbidden-paths",
        default="",
        help="可选：逗号分隔的受保护禁区路径片段（来自 项目基线.md §4）",
    )
    parser.add_argument(
        "--scan-docs",
        default=None,
        help="可选：同步扫描指定 .docs 目录下的 Markdown 脱敏告警",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON 格式")
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    workspace = Path(args.workspace).resolve()
    if not workspace.is_dir():
        print(f"[ERROR] 工作区目录不存在: {workspace}", file=sys.stderr)
        return 2

    repo_paths: List[Path] = []
    bases = {}
    contract = ""
    policy = None
    if args.module and args.mode != "module":
        raise ValueError("--module 仅适用于 module 模式")
    plan_path = (workspace / args.plan).resolve() if args.plan else None
    if args.fix_record:
        if args.mode != "module" or args.plan or args.module or args.base or args.delivery or args.repos != "auto":
            raise ValueError("--fix-record 只与 module 模式搭配，由同一修护单提供起点和清单")
        record = (workspace / args.fix_record).read_text(encoding="utf-8-sig")
        args.module = "修护"
        args.delivery = args.fix_record
        bases = scope_bases(plan_bases(record, fix_record=True), args.module)
    if plan_path:
        if args.mode != "module" or args.base or not args.module or args.repos != "auto":
            raise ValueError("--plan 需与 --mode module --module 编号搭配，仓库和基线由计划提供")
        text = plan_path.read_text(encoding="utf-8-sig")
        policy = auto_review_policy(text)
        if policy and args.module != "整体" and args.module not in policy["modules"]:
            raise ValueError("模块超出本次 auto 代码审查批次")
        contract = contract_digest(plan_path, text)
        modules = plan_bases(text)
        if args.module == "整体":
            planned = set(re.findall(r"^\|\s*`?S\d+`?\s*\|\s*`?(M\d+)", text, re.M))
            if planned and planned != set(modules):
                raise ValueError("整体预检需要全部计划模块的基线")
        bases = scope_bases(modules, args.module)
    if bases:
        repo_paths = [(workspace / key).resolve() for key in bases]
        if any(repo_id(workspace, path) != key for path, key in zip(repo_paths, bases)):
            raise ValueError("登记目录与实际仓库路径不一致")
    elif args.repos.strip().lower() == "auto":
        if args.mode == "range" and not is_git_repo(workspace):
            print("[ERROR] 多仓工作区的 range 模式请通过 --repos 显式指定仓库列表", file=sys.stderr)
            return 2
        if args.mode == "module" and not is_git_repo(workspace):
            raise ValueError("多仓模块请使用 --plan 和 --module")
        repo_paths = discover_repos(workspace)
    else:
        for raw in args.repos.split(","):
            name = raw.strip()
            if not name:
                continue
            p = Path(name)
            repo_paths.append(p.resolve() if p.is_absolute() else (workspace / name).resolve())

    if not bases and args.mode == "module" and len(repo_paths) != 1:
        raise ValueError("多仓模块必须逐仓登记基线")
    if len(set(repo_paths)) != len(repo_paths):
        raise ValueError("仓库列表重复")
    forbidden_paths = [x.strip() for x in args.forbidden_paths.split(",") if x.strip()]

    reports = [
        inspect_repo(
            rp,
            mode=args.mode,
            base_ref=bases.get(repo_id(workspace, rp), args.base),
            head_ref=args.head,
            forbidden_paths=forbidden_paths,
            name=repo_id(workspace, rp),
            plan_path=plan_path,
        )
        for rp in repo_paths
    ]

    if plan_path and contract != contract_digest(plan_path, plan_path.read_text(encoding="utf-8-sig")):
        raise ValueError("采集期间审查依据变化，请重新预检")
    failed = any(r.errors for r in reports)
    delivery_check: Optional[Dict[str, object]] = None
    if args.delivery:
        dp = Path(args.delivery)
        delivery_path = dp.resolve() if dp.is_absolute() else (workspace / dp).resolve()
        delivery_check = cross_check_delivery(delivery_path, reports)

    snapshot = None
    if reports and not failed:
        scope = args.module or args.mode
        starts = {r.repo: r.merge_base or r.base_ref or r.head_sha for r in reports}
        heads = {r.repo: r.head_sha for r in reports}
        dirty = {r.repo: r.worktree_digest for r in reports if r.worktree_digest}
        matched = delivery_check["matched"] if delivery_check is not None else None
        manifest = delivery_check["manifest_digest"] if delivery_check is not None else None
        implementation = None
        if (policy or {}).get("protocol") == AUTO_REVIEW_V2:
            implementation = {repo_id(workspace, repo): implementation_state(repo, plan_path) for repo in repo_paths}
        snapshot = {"scope": scope, "bases": starts, "heads": heads, "dirty": dirty, "contract": contract,
                    "fingerprint": review_fingerprint(scope, starts, heads, dirty, contract, policy, matched, manifest, implementation)}
        if implementation is not None:
            snapshot["implementation"] = implementation
        if policy is not None:
            snapshot.update(auto_code_review=policy, delivery_matched=matched, delivery_digest=manifest)

    doc_findings: List[Finding] = []
    if args.scan_docs:
        sd = Path(args.scan_docs)
        docs_dir = sd.resolve() if sd.is_absolute() else (workspace / sd).resolve()
        doc_findings = scan_docs_dir(docs_dir)

    if args.as_json:
        payload = {
            "workspace": str(workspace),
            "mode": args.mode,
            "snapshot": snapshot,
            "fingerprint": snapshot["fingerprint"] if snapshot else None,
            "repos": [asdict(r) for r in reports],
            "delivery_check": delivery_check,
            "doc_findings": [asdict(f) for f in doc_findings],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(workspace, args.mode, reports, delivery_check, doc_findings, snapshot))
    return 2 if failed else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        raise SystemExit(2)
