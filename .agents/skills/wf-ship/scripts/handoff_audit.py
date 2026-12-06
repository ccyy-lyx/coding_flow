#!/usr/bin/env python3
"""Read-only multi-repo handoff inventory, plan ledger parser, review verdict checker, and dual sanitization audit for wf-ship.

Strictly read-only:
- Only invokes read-only git commands (rev-parse, status, rev-list, diff, merge-base).
- Never mutates working tree, index, branches, or repository files.
- Parses BOTH 03 plan ledger AND 最新审查.md verdict (通过/不通过) for readiness gating.
- Scans BOTH changed repo files AND .docs/<模块> markdown artifacts for secrets/private IPs.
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
    ".vite",
    ".pytest_cache",
}

BINARY_EXTS: Set[str] = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".xlsx", ".xls",
    ".docx", ".doc", ".zip", ".tar", ".gz", ".jar", ".war",
    ".class", ".exe", ".dll", ".mp4", ".mov", ".webm", ".pyc",
}

LOCK_FILES: Set[str] = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "poetry.lock",
    "go.sum",
}

KNOWN_SLICE_STATES: Tuple[str, ...] = (
    "已验收",
    "待人工测试",
    "自测通过",
    "进行中",
    "待开工",
    "受阻",
)

SECRET_KV_RE = re.compile(
    r"""(?i)\b(password|passwd|jwt[-_]?key|jwt[-_]?secret|sm4[-_]?key|api[-_]?key|secret[-_]?key|access[-_]?secret|private[-_]?key|auth[-_]?token|access[-_]?token)\b\s*[:=]\s*["']?([^"'\s,;}{]{6,})["']?"""
)
PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
TOKEN_PREFIX_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)
SAFE_VAL_RE = re.compile(
    r"(?i)(\$\{|process\.env|os\.environ|System\.getenv|example|changeme|placeholder|your[_-]|dummy|fake|test|mock|\*{3,}|<[^>]+>|〈[^〉]+〉|null|none|true|false)"
)
MARKER_RE = re.compile(
    r"(?:\b(TODO|FIXME|mockDict\w*|MOCK_DICT\w*)\b|降级桩|暂用桩|\bclass\s+\w*(?:Stub|Fallback)\w*\b)"
)


@dataclass
class AuditHit:
    category: str  # 脱敏告警 | 降级桩/遗留标记
    repo: str
    file: str
    line: int
    message: str
    snippet: str = ""


@dataclass
class RepoInventory:
    repo: str
    repo_path: str
    branch: str
    head_sha: str
    base_ref: Optional[str] = None
    ahead_commits: int = 0
    dirty_tracked: List[str] = field(default_factory=list)
    dirty_untracked: List[str] = field(default_factory=list)
    sql_files: List[str] = field(default_factory=list)
    wiki_docs: List[str] = field(default_factory=list)
    secret_hits: List[AuditHit] = field(default_factory=list)
    marker_hits: List[AuditHit] = field(default_factory=list)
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


def norm_path(raw: str) -> str:
    p = raw.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def should_skip_scan(rel: str) -> bool:
    parts = norm_path(rel).split("/")
    if any(p in IGNORED_DIRS for p in parts):
        return True
    name = parts[-1]
    if name in LOCK_FILES:
        return True
    return Path(name).suffix.lower() in BINARY_EXTS


def is_test_path(rel: str) -> bool:
    low = "/" + norm_path(rel).lower()
    return (
        "/src/test/" in low
        or "/tests/" in low
        or "/__tests__/" in low
        or low.endswith(("test.java", "tests.java", "it.java", "_test.go", "_test.py"))
        or Path(low).name.startswith("test_")
        or ".spec." in low
        or ".test." in low
    )


def snippet(line: str, limit: int = 100) -> str:
    s = line.strip()
    return s if len(s) <= limit else s[: limit - 3] + "..."


def resolve_base_ref(repo_path: Path, explicit_base: Optional[str]) -> Optional[str]:
    candidates = [explicit_base] if explicit_base else ["origin/main", "main", "origin/master", "master"]
    for ref in candidates:
        if not ref:
            continue
        rc, _, _ = run_git(repo_path, ["rev-parse", "--verify", "--quiet", ref])
        if rc == 0:
            return ref
    return None


def parse_status_z(raw: str) -> Tuple[List[str], List[str]]:
    tracked: List[str] = []
    untracked: List[str] = []
    entries = raw.split("\x00")
    i = 0
    while i < len(entries):
        item = entries[i]
        i += 1
        if len(item) < 4:
            continue
        xy = item[:2]
        p = norm_path(item[3:])
        if xy[0] in {"R", "C"} or xy[1] in {"R", "C"}:
            i += 1
        if xy == "??":
            untracked.append(p)
        elif xy != "!!":
            tracked.append(p)
    return sorted(set(tracked)), sorted(set(untracked))


def parse_name_status_z(raw: str) -> List[str]:
    tokens = [t for t in raw.split("\x00") if t != ""]
    paths: List[str] = []
    i = 0
    while i < len(tokens):
        code = tokens[i]
        i += 1
        if not code:
            continue
        if code[0] in {"R", "C"}:
            if i + 1 >= len(tokens):
                break
            paths.append(norm_path(tokens[i + 1]))
            i += 2
        else:
            if i >= len(tokens):
                break
            if code[0] != "D":
                paths.append(norm_path(tokens[i]))
            i += 1
    return sorted(set(paths))


def scan_text_for_secrets(
    scope_name: str,
    rel: str,
    lines: Sequence[str],
    allow_md: bool = False,
) -> List[AuditHit]:
    hits: List[AuditHit] = []
    fname = Path(rel).name.lower()
    if fname.endswith((".example", ".sample", ".template")):
        return hits

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not allow_md and stripped.startswith(("//", "#", "*", "--")):
            continue

        if PRIVATE_KEY_HEADER_RE.search(raw):
            hits.append(
                AuditHit("脱敏告警", scope_name, rel, idx, "检测到明文私钥头（PRIVATE KEY）", "-----BEGIN ... PRIVATE KEY-----")
            )
            continue

        tm = TOKEN_PREFIX_RE.search(raw)
        if tm and not SAFE_VAL_RE.search(tm.group(0)):
            masked = raw.replace(tm.group(0), tm.group(0)[:6] + "***")
            hits.append(
                AuditHit("脱敏告警", scope_name, rel, idx, "检测到疑似明文 API Key / 访问令牌前缀", snippet(masked))
            )

        km = SECRET_KV_RE.search(raw)
        if km and not SAFE_VAL_RE.search(km.group(2)):
            masked = re.sub(re.escape(km.group(2)), "***", raw)
            hits.append(
                AuditHit("脱敏告警", scope_name, rel, idx, f"疑似明文敏感字段 `{km.group(1)}`", snippet(masked))
            )

        ip_m = PRIVATE_IP_RE.search(raw)
        if ip_m and not rel.endswith("application-local.yml"):
            hits.append(
                AuditHit("脱敏告警", scope_name, rel, idx, f"疑似硬编码私有 IP `{ip_m.group(0)}`", snippet(raw))
            )
    return hits


def scan_file_for_handoff(repo_name: str, repo_path: Path, rel: str, inv: RepoInventory) -> None:
    if should_skip_scan(rel) or is_test_path(rel):
        return
    full = repo_path / rel
    if not full.is_file():
        return
    try:
        lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return

    ext = Path(rel).suffix.lower()
    is_md = ext == ".md"
    inv.secret_hits.extend(scan_text_for_secrets(repo_name, rel, lines, allow_md=is_md))

    if not is_md:
        for idx, raw in enumerate(lines, start=1):
            if len(inv.marker_hits) >= 40:
                break
            mm = MARKER_RE.search(raw)
            if mm:
                inv.marker_hits.append(
                    AuditHit("降级桩/遗留标记", repo_name, rel, idx, f"命中标记 `{mm.group(0)}`", snippet(raw))
                )


def inspect_repo(repo_path: Path, explicit_base: Optional[str]) -> RepoInventory:
    repo_name = repo_path.name
    if not is_git_repo(repo_path):
        return RepoInventory(
            repo=repo_name,
            repo_path=str(repo_path),
            branch="N/A",
            head_sha="N/A",
            errors=[f"非有效 Git 仓库: {repo_path}"],
        )

    rc_b, out_b, _ = run_git(repo_path, ["rev-parse", "--abbrev-ref", "HEAD"])
    branch = out_b.strip() if rc_b == 0 else "UNKNOWN"
    rc_h, out_h, _ = run_git(repo_path, ["rev-parse", "--short", "HEAD"])
    head_sha = out_h.strip() if rc_h == 0 else "UNBORN"

    inv = RepoInventory(repo=repo_name, repo_path=str(repo_path), branch=branch, head_sha=head_sha)

    rc_s, out_s, err_s = run_git(repo_path, ["status", "--porcelain=v1", "-z", "-uall"])
    if rc_s != 0:
        inv.errors.append(f"git status 失败: {err_s.strip()}")
    else:
        inv.dirty_tracked, inv.dirty_untracked = parse_status_z(out_s)

    base_ref = resolve_base_ref(repo_path, explicit_base)
    inv.base_ref = base_ref
    branch_files: List[str] = []
    if base_ref and head_sha != "UNBORN":
        rc_cnt, out_cnt, _ = run_git(repo_path, ["rev-list", "--count", f"{base_ref}..HEAD"])
        if rc_cnt == 0 and out_cnt.strip().isdigit():
            inv.ahead_commits = int(out_cnt.strip())
        rc_mb, out_mb, _ = run_git(repo_path, ["merge-base", base_ref, "HEAD"])
        diff_base = out_mb.strip() if rc_mb == 0 and out_mb.strip() else base_ref
        rc_d, out_d, _ = run_git(repo_path, ["diff", "--name-status", "-z", f"{diff_base}..HEAD"])
        if rc_d == 0:
            branch_files = parse_name_status_z(out_d)

    all_changed = sorted(set(branch_files + inv.dirty_tracked + inv.dirty_untracked))
    sqls: Set[str] = set()
    wikis: Set[str] = set()

    for rel in all_changed:
        low = rel.lower()
        if low.endswith(".sql") and not is_test_path(rel):
            sqls.add(rel)
        if "wiki" in repo_name.lower() and low.endswith((".md", ".docx")):
            wikis.add(rel)
        scan_file_for_handoff(repo_name, repo_path, rel, inv)

    inv.sql_files = sorted(sqls)
    inv.wiki_docs = sorted(wikis)
    return inv


def parse_plan_file(plan_path: Path) -> Dict[str, object]:
    if not plan_path.is_file():
        return {"exists": False, "path": str(plan_path)}
    lines = plan_path.read_text(encoding="utf-8", errors="replace").splitlines()
    section = ""
    status_col: Optional[int] = None
    slices: List[Dict[str, str]] = []
    changes: List[Dict[str, str]] = []
    in_sec5_table = False

    for raw in lines:
        s = raw.strip()
        if s.startswith("## 2.") or s.startswith("### 2.1"):
            section = "2.1"
            status_col = None
            continue
        if s.startswith("### 2.2") or s.startswith("## 3.") or s.startswith("## 4."):
            section = "other"
            continue
        if s.startswith("## 5."):
            section = "5"
            in_sec5_table = False
            continue

        if section == "2.1" and s.startswith("|"):
            cells = [c.strip() for c in s.strip("|").split("|")]
            if status_col is None:
                for idx, c in enumerate(cells):
                    if c == "状态":
                        status_col = idx
                        break
                continue
            if all(re.match(r"^:?-+:?$", c) for c in cells if c):
                continue
            sid = cells[0].strip("`* ") if cells else ""
            if re.match(r"^S\d+$", sid) and status_col is not None and status_col < len(cells):
                slices.append({
                    "id": sid,
                    "group": cells[1] if len(cells) > 1 else "",
                    "status": cells[status_col].strip("`* "),
                })
        elif section == "5" and s.startswith("|"):
            cells = [c.strip() for c in s.strip("|").split("|")]
            if not in_sec5_table:
                if any("处理状态" in c or "受影响切片" in c for c in cells):
                    in_sec5_table = True
                continue
            if all(re.match(r"^:?-+:?$", c) for c in cells if c):
                continue
            if all(c in {"", "—", "-"} for c in cells):
                continue
            changes.append({
                "date": cells[0] if len(cells) > 0 else "",
                "slice": cells[1] if len(cells) > 1 else "",
                "desc": cells[2] if len(cells) > 2 else "",
                "status": cells[-1].strip("`* ") if cells else "",
            })

    counts: Dict[str, int] = {st: 0 for st in KNOWN_SLICE_STATES}
    not_accepted: List[str] = []
    for sl in slices:
        st = sl["status"]
        counts[st] = counts.get(st, 0) + 1
        if st != "已验收":
            not_accepted.append(f"{sl['id']}({st})")

    return {
        "exists": True,
        "path": str(plan_path),
        "total_slices": len(slices),
        "counts": counts,
        "not_accepted": not_accepted,
        "sec5_changes_count": len(changes),
        "sec5_changes": changes,
    }


def parse_review_verdict(review_path: Path) -> Dict[str, object]:
    if not review_path.is_file():
        return {"exists": False, "status": "missing", "detail": "尚未触发独立审查（未找到 审查/最新审查.md）"}
    text = review_path.read_text(encoding="utf-8", errors="replace")

    verdicts: List[str] = []
    for m in re.finditer(r"(?:轴结论|复审结论|总结论)\s*\*?\*?[：:]\s*`?(不通过|通过)`?", text):
        verdicts.append(m.group(1))

    if not verdicts:
        # Fallback for concise summary style such as "**定向复审通过...**" or "**通过。**"
        if re.search(r"(?:定向复审|双轴审查|总体|整体)[^。\n]{0,8}不通过|\*\*不通过\b", text):
            verdicts.append("不通过")
        elif re.search(r"(?:定向复审|双轴审查|总体|整体)[^。\n]{0,8}通过|\*\*通过[。.\s*]", text):
            verdicts.append("通过")

    if "不通过" in verdicts:
        return {
            "exists": True,
            "status": "failed",
            "detail": f"审查报告存在 `不通过` 结论（解析到：{', '.join(verdicts)}），上线前必须核销阻塞/重要项",
        }
    if verdicts and all(v == "通过" for v in verdicts):
        return {
            "exists": True,
            "status": "passed",
            "detail": f"审查报告结论为 `通过`（解析到：{', '.join(verdicts)}）",
        }
    return {
        "exists": True,
        "status": "unknown",
        "detail": "存在 审查/最新审查.md 但未能自动解析明确 `通过/不通过` 结论，请人工核对原文",
    }


def inspect_module_dir(module_dir: Path) -> Dict[str, object]:
    if not module_dir.is_dir():
        return {
            "exists": False,
            "path": str(module_dir),
            "artifacts": [],
            "review": {"exists": False, "status": "missing", "detail": "模块目录不存在"},
            "doc_secret_hits": [],
        }

    found: List[Dict[str, str]] = []
    patterns = [
        "01-*.md",
        "02-*.md",
        "03-*.md",
        "04-*.md",
        "原型/*.html",
        "审查/最新提测.md",
        "审查/最新审查.md",
        "交接/最新交接卡.md",
    ]
    for pat in patterns:
        for fp in sorted(module_dir.glob(pat)):
            if fp.is_file():
                mtime = dt.datetime.fromtimestamp(fp.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
                found.append({"rel": norm_path(str(fp.relative_to(module_dir))), "mtime": mtime})

    review_info = parse_review_verdict(module_dir / "审查" / "最新审查.md")

    # Dual sanitization: scan all markdown docs under module_dir
    doc_secrets: List[AuditHit] = []
    for fp in sorted(module_dir.rglob("*.md")):
        if not fp.is_file():
            continue
        try:
            lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel = norm_path(str(fp.relative_to(module_dir)))
        doc_secrets.extend(scan_text_for_secrets(".docs", rel, lines, allow_md=True))

    return {
        "exists": True,
        "path": str(module_dir),
        "artifacts": found,
        "review": review_info,
        "doc_secret_hits": [asdict(h) for h in doc_secrets],
    }


def render_markdown(
    workspace: Path,
    repos: Sequence[RepoInventory],
    plan_info: Optional[Dict[str, object]],
    mod_info: Optional[Dict[str, object]],
) -> str:
    now_str = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines: List[str] = [
        "# Stage 0 只读交付盘点快照（handoff_audit）",
        "",
        f"- **扫描时间**：`{now_str}`",
        f"- **工作区**：`{workspace}`（严格只读，未修改任何 Git 或源码状态）",
    ]

    warnings: List[str] = []
    for r in repos:
        if r.dirty_tracked or r.dirty_untracked:
            warnings.append(
                f"仓库 `{r.repo}` 存在未提交改动（已跟踪 {len(r.dirty_tracked)} / 未跟踪 {len(r.dirty_untracked)}）"
            )
        if r.secret_hits:
            warnings.append(f"仓库 `{r.repo}` 源码/配置检出 {len(r.secret_hits)} 条脱敏告警，交付前须清理")
    if plan_info and plan_info.get("exists"):
        na = plan_info.get("not_accepted", [])
        if na:
            warnings.append(f"`03` 计划尚有 {len(na)} 个切片未达到 `已验收`：{', '.join(na)}")  # type: ignore[arg-type]
        c5 = plan_info.get("sec5_changes_count", 0)
        if c5:
            warnings.append(f"`03` 第 5 节存在 {c5} 条变更登记，须核查是否已回写 `01`/`02`")
    if mod_info and mod_info.get("exists"):
        rev = mod_info.get("review", {})
        if isinstance(rev, dict):
            rst = rev.get("status")
            if rst == "failed":
                warnings.append(f"独立审查未通过：{rev.get('detail')}")
            elif rst == "unknown":
                warnings.append(f"独立审查结论待核：{rev.get('detail')}")
        doc_sec = mod_info.get("doc_secret_hits", [])
        if doc_sec:
            warnings.append(f"`.docs` 文档目录检出 {len(doc_sec)} 条脱敏告警，交付前须清理")  # type: ignore[arg-type]

    lines.extend(["", "## 1. 模式 A 收官就绪预警"])
    if not warnings:
        lines.append("- ✅ 未发现脏工作区、未验收切片、审查阻断或源码/文档脱敏告警。")
    else:
        for w in warnings:
            lines.append(f"- ⚠️ {w}")

    lines.extend([
        "",
        "## 2. 仓库状态与变更要素",
        "",
        "| 仓库 | 分支 | HEAD | 基线 / 领先提交 | 脏文件（M / U） | SQL 脚本数 | 脱敏告警 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ])
    for r in repos:
        base_str = f"`{r.base_ref}` (+{r.ahead_commits})" if r.base_ref else "—"
        lines.append(
            f"| `{r.repo}` | `{r.branch}` | `{r.head_sha}` | {base_str} | {len(r.dirty_tracked)} / {len(r.dirty_untracked)} | {len(r.sql_files)} | {len(r.secret_hits)} |"
        )

    for r in repos:
        if r.sql_files or r.wiki_docs or r.dirty_tracked or r.dirty_untracked or r.errors:
            lines.append(f"\n### `{r.repo}` 明细")
            for e in r.errors:
                lines.append(f"- 错误：{e}")
            if r.sql_files:
                lines.append("- **涉及 SQL 脚本**：" + "、".join(f"`{p}`" for p in r.sql_files))
            if r.wiki_docs:
                lines.append("- **涉及 Wiki 文档**：" + "、".join(f"`{w}`" for w in r.wiki_docs))
            if r.dirty_tracked:
                lines.append("- **未提交已跟踪文件**：" + "、".join(f"`{f}`" for f in r.dirty_tracked[:15]) + (" ..." if len(r.dirty_tracked) > 15 else ""))
            if r.dirty_untracked:
                lines.append("- **未跟踪新文件**：" + "、".join(f"`{f}`" for f in r.dirty_untracked[:15]) + (" ..." if len(r.dirty_untracked) > 15 else ""))

    if plan_info is not None:
        lines.extend(["", "## 3. `03` 切片计划账本统计"])
        if not plan_info.get("exists"):
            lines.append(f"- 未找到计划文件：`{plan_info['path']}`")
        else:
            counts: Dict[str, int] = plan_info["counts"]  # type: ignore[assignment]
            stat_text = " / ".join(f"{k}:{v}" for k, v in counts.items() if v > 0) or "无"
            lines.append(f"- **计划路径**：`{plan_info['path']}`（共 {plan_info['total_slices']} 片：{stat_text}）")
            lines.append(f"- **第 5 节执行中变更数**：{plan_info['sec5_changes_count']}")
            for ch in plan_info.get("sec5_changes", []):  # type: ignore[union-attr]
                lines.append(f"  - `{ch['slice']}`｜{ch['desc']}｜状态：`{ch['status']}`")

    if mod_info is not None:
        lines.extend(["", "## 4. 模块文档、原型与审查结论盘点"])
        if not mod_info.get("exists"):
            lines.append(f"- 未找到模块目录：`{mod_info['path']}`")
        else:
            rev = mod_info.get("review", {})
            if isinstance(rev, dict):
                lines.append(f"- **独立审查状态（`审查/最新审查.md`）**：{rev.get('detail')}")
            arts = mod_info.get("artifacts", [])
            for a in arts:  # type: ignore[union-attr]
                lines.append(f"- `{a['rel']}`（更新时间：`{a['mtime']}`）")

    all_secrets: List[AuditHit] = [h for r in repos for h in r.secret_hits]
    if mod_info and mod_info.get("exists"):
        for raw_h in mod_info.get("doc_secret_hits", []):  # type: ignore[union-attr]
            all_secrets.append(AuditHit(**raw_h))

    all_markers = [h for r in repos for h in r.marker_hits]

    lines.extend(["", "## 5. 源码与 `.docs` 双重脱敏终检"])
    if not all_secrets:
        lines.append("- ✅ 0 告警。")
    else:
        lines.append("")
        lines.append("| 类别 | 定位（scope:file:line） | 说明 | 片段 |")
        lines.append("| --- | --- | --- | --- |")
        for h in all_secrets:
            snip = h.snippet.replace("|", "\\|").replace("`", "'")
            lines.append(f"| `{h.category}` | `{h.repo}:{h.file}:{h.line}` | {h.message} | `{snip}` |")

    lines.extend(["", "## 6. 降级桩与遗留标记盘点"])
    if not all_markers:
        lines.append("- 无明显 `Stub`/`Fallback`/`TODO`/`FIXME` 标记命中。")
    else:
        lines.append("")
        lines.append("| 定位（repo:file:line） | 命中说明 | 代码片段 |")
        lines.append("| --- | --- | --- |")
        for h in all_markers:
            snip = h.snippet.replace("|", "\\|").replace("`", "'")
            lines.append(f"| `{h.repo}:{h.file}:{h.line}` | {h.message} | `{snip}` |")

    return "\n".join(lines) + "\n"


def discover_repos(workspace: Path) -> List[Path]:
    if is_git_repo(workspace):
        return [workspace]
    return [
        c
        for c in sorted(workspace.iterdir(), key=lambda x: x.name.lower())
        if not c.name.startswith(".") and is_git_repo(c)
    ]


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="wf-ship 只读多仓交付盘点、审查联动与双脱敏脚本")
    p.add_argument("--workspace", default=".", help="工作区根目录（默认当前目录）")
    p.add_argument("--repos", default="auto", help="逗号分隔的仓库名/路径（单仓可传 .），或 auto 自动扫描")
    p.add_argument("--base", default=None, help="可选：对比基线分支（默认自动检测 main / master）")
    p.add_argument("--plan", default=None, help="可选：03-实现切片计划.md 路径")
    p.add_argument("--module-dir", default=None, help="可选：.docs/<名称> 目录路径（同时解析审查结论与文档脱敏）")
    p.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON 格式")
    return p.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    workspace = Path(args.workspace).resolve()
    if not workspace.is_dir():
        print(f"[ERROR] 工作区目录不存在: {workspace}", file=sys.stderr)
        return 2

    if args.repos.strip().lower() == "auto":
        repo_paths = discover_repos(workspace)
    else:
        repo_paths = []
        for raw in args.repos.split(","):
            name = raw.strip()
            if not name:
                continue
            rp = Path(name)
            repo_paths.append(rp.resolve() if rp.is_absolute() else (workspace / name).resolve())

    repos = [inspect_repo(rp, args.base) for rp in repo_paths]

    plan_info = None
    if args.plan:
        pp = Path(args.plan)
        plan_info = parse_plan_file(pp.resolve() if pp.is_absolute() else (workspace / pp).resolve())

    mod_info = None
    if args.module_dir:
        mp = Path(args.module_dir)
        mod_info = inspect_module_dir(mp.resolve() if mp.is_absolute() else (workspace / mp).resolve())

    if args.as_json:
        print(json.dumps({
            "workspace": str(workspace),
            "repos": [asdict(r) for r in repos],
            "plan": plan_info,
            "module_dir": mod_info,
        }, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(workspace, repos, plan_info, mod_info))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
