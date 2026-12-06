#!/usr/bin/env python3
"""Read-only preflight collector and language-agnostic mechanical scanner for wf-review.

Strictly read-only:
- Only invokes read-only git commands (rev-parse, status, merge-base, diff, show).
- Never mutates working tree, index, branches, or repository files.
- Captures BOTH tracked modifications AND all untracked new files (-uall) in working mode.
- Uses git merge-base in range mode so diverged base-branch commits never pollute feature reviews.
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
    status: str  # untracked | added | modified | deleted | renamed
    old_path: Optional[str] = None
    line_count: Optional[int] = None
    added_lines: int = 0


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
        rc, out, _ = run_git(child, ["status", "--porcelain=v1", "-uall"])
        if rc == 0 and out.strip():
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
        if line.startswith(("+++", "---", "\\", "-")):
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
        if fp_norm and fp_norm in low:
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
    if mode == "working" and changed.status != "deleted" and Path(norm).name not in LOCK_FILENAMES:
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


def inspect_repo(
    repo_path: Path,
    mode: str,
    base_ref: Optional[str],
    head_ref: Optional[str],
    forbidden_paths: Sequence[str],
) -> RepoReport:
    repo_name = repo_path.name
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
    rc_h, out_h, _ = run_git(repo_path, ["rev-parse", "--short", "HEAD"])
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

    diff_base = base_ref
    if mode == "working":
        rc, out, err = run_git(repo_path, ["status", "--porcelain=v1", "-z", "-uall"])
        if rc != 0:
            report.errors.append(f"git status 失败: {err.strip()}")
            return report
        files = parse_status_porcelain_z(out)
    else:
        if not base_ref:
            report.errors.append("range 模式必须指定 --base")
            return report
        href = head_ref or "HEAD"
        rc_mb, out_mb, _ = run_git(repo_path, ["merge-base", base_ref, href])
        if rc_mb == 0 and out_mb.strip():
            diff_base = out_mb.strip()
            report.merge_base = diff_base[:7]
        rc, out, err = run_git(
            repo_path, ["diff", "--name-status", "-z", f"{diff_base}..{href}"]
        )
        if rc != 0:
            report.errors.append(f"git diff {diff_base}..{href} 失败: {err.strip()}")
            return report
        files = parse_diff_name_status_z(out)

    for cf in files:
        report.files.append(cf)
        report.findings.extend(
            check_file_level_rules(repo_name, repo_path, cf, mode, forbidden_paths)
        )
        if cf.status == "deleted" or should_skip_content_scan(cf.path):
            continue

        content = read_file_text(
            repo_path, cf.path, mode, head_ref if mode == "range" else None
        )
        if content is None:
            continue
        total_lines = len(content.splitlines())
        cf.line_count = total_lines

        if cf.status in {"untracked", "added"}:
            target_lines = set(range(1, total_lines + 1))
            cf.added_lines = total_lines
        else:
            if mode == "working":
                rc_d, diff_out, _ = run_git(
                    repo_path, ["diff", "HEAD", "--unified=0", "--", cf.path]
                )
            else:
                href = head_ref or "HEAD"
                rc_d, diff_out, _ = run_git(
                    repo_path,
                    ["diff", "--unified=0", f"{diff_base}..{href}", "--", cf.path],
                )
            target_lines = get_added_line_numbers(diff_out) if rc_d == 0 else set()
            cf.added_lines = len(target_lines)

        if not target_lines:
            continue

        report.findings.extend(scan_common_code_hygiene(repo_name, cf.path, content, target_lines))
        report.findings.extend(scan_secrets_and_ips(repo_name, cf.path, content, target_lines))

    return report


def scan_docs_dir(docs_dir: Path) -> List[Finding]:
    findings: List[Finding] = []
    if not docs_dir.is_dir():
        return findings
    for fp in sorted(docs_dir.rglob("*.md")):
        if not fp.is_file():
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = normalize_rel_path(str(fp.relative_to(docs_dir)))
        all_lines = set(range(1, len(text.splitlines()) + 1))
        findings.extend(scan_secrets_and_ips(".docs", rel, text, all_lines, allow_md=True))
    return findings


def cross_check_delivery(
    delivery_path: Path, reports: Sequence[RepoReport]
) -> Dict[str, object]:
    if not delivery_path.is_file():
        return {
            "exists": False,
            "path": str(delivery_path),
            "unmentioned_files": [],
            "note": "未找到 最新提测.md（可能尚未落盘或非阶段 4 交付）",
        }
    text = delivery_path.read_text(encoding="utf-8", errors="replace").replace("\\", "/")
    unmentioned: List[str] = []
    for rep in reports:
        for cf in rep.files:
            if should_skip_content_scan(cf.path):
                continue
            norm = normalize_rel_path(cf.path)
            base = Path(norm).name
            if norm not in text and base not in text:
                unmentioned.append(f"{rep.repo}:{norm} ({cf.status})")
    return {
        "exists": True,
        "path": str(delivery_path),
        "unmentioned_files": unmentioned,
        "note": (
            "全部磁盘源码变动均已在交接单中提及"
            if not unmentioned
            else f"发现 {len(unmentioned)} 个磁盘变动文件未在 最新提测.md 中提及，请核实是否漏报或越界改动"
        ),
    }


def render_markdown(
    workspace: Path,
    mode: str,
    reports: Sequence[RepoReport],
    delivery_check: Optional[Dict[str, object]],
    doc_findings: Sequence[Finding],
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
            rename_info = f"（原 `{cf.old_path}`）" if cf.old_path else ""
            lines.append(f"- `[{cf.status}]` `{cf.path}`{rename_info}{extra}")

    if delivery_check is not None:
        lines.extend(["", "## 3. 交接快照 `最新提测.md` 对账"])
        lines.append(f"- **路径**：`{delivery_check['path']}`")
        lines.append(f"- **结论**：{delivery_check['note']}")
        for item in delivery_check.get("unmentioned_files", []):  # type: ignore[union-attr]
            lines.append(f"  - 未在交接单提及：`{item}`")

    lines.extend(["", "## 4. 通用机械红线预检命中（须在工程规范审查中逐条复核）"])
    if not all_findings:
        lines.append("- 无机械红线命中（仍须完成双轴语义审查与项目基线红线核验）。")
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
        choices=["working", "range"],
        default="working",
        help="working=未提交改动(含全量Untracked新文件)；range=基于 merge-base 的已提交区间",
    )
    parser.add_argument("--base", default=None, help="range 模式的基线 commit/分支")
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
    if args.repos.strip().lower() == "auto":
        if args.mode == "range" and not is_git_repo(workspace):
            print("[ERROR] 多仓工作区的 range 模式请通过 --repos 显式指定仓库列表", file=sys.stderr)
            return 2
        repo_paths = discover_repos(workspace)
    else:
        for raw in args.repos.split(","):
            name = raw.strip()
            if not name:
                continue
            p = Path(name)
            repo_paths.append(p.resolve() if p.is_absolute() else (workspace / name).resolve())

    forbidden_paths = [x.strip() for x in args.forbidden_paths.split(",") if x.strip()]

    reports = [
        inspect_repo(
            rp,
            mode=args.mode,
            base_ref=args.base,
            head_ref=args.head,
            forbidden_paths=forbidden_paths,
        )
        for rp in repo_paths
    ]

    delivery_check: Optional[Dict[str, object]] = None
    if args.delivery:
        dp = Path(args.delivery)
        delivery_path = dp.resolve() if dp.is_absolute() else (workspace / dp).resolve()
        delivery_check = cross_check_delivery(delivery_path, reports)

    doc_findings: List[Finding] = []
    if args.scan_docs:
        sd = Path(args.scan_docs)
        docs_dir = sd.resolve() if sd.is_absolute() else (workspace / sd).resolve()
        doc_findings = scan_docs_dir(docs_dir)

    if args.as_json:
        payload = {
            "workspace": str(workspace),
            "mode": args.mode,
            "repos": [asdict(r) for r in reports],
            "delivery_check": delivery_check,
            "doc_findings": [asdict(f) for f in doc_findings],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(workspace, args.mode, reports, delivery_check, doc_findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
