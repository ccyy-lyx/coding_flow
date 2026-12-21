#!/usr/bin/env python3
"""Read-only multi-repo handoff inventory, plan ledger parser, review verdict checker, and dual sanitization audit for wf-ship.

Strictly read-only:
- Only invokes read-only git commands (rev-parse, status, rev-list, diff, merge-base, show).
- Never mutates working tree, index, branches, or repository files.
- Parses BOTH 03 plan ledger AND 最新审查.md verdict (通过/不通过) for readiness gating.
- Scans BOTH changed repo files AND .docs/<模块> markdown artifacts for secrets/private IPs.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

sys.dont_write_bytecode = True
sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "_shared"), str(Path(__file__).resolve().parent)]
from issue_dispositions import disposition_gates, disposition_metrics, read_events, repair_limit
from review_scope import AUTO_REVIEW_V2, auto_review_policy, plan_bases, recorded_value, repo_id, run_git, table_rows
from review_records import parse_review_verdict, verify_scope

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
        rc, _, _ = run_git(repo_path, ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}"])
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
    if not full.is_file() or full.is_symlink():
        return
    try:
        lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as error:
        inv.errors.append(f"无法读取 {rel}，{error}")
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
    rc_h, out_h, _ = run_git(repo_path, ["rev-parse", "--verify", "HEAD"])
    head_sha = out_h.strip() if rc_h == 0 else "UNBORN"

    inv = RepoInventory(repo=repo_name, repo_path=str(repo_path), branch=branch, head_sha=head_sha)

    rc_s, out_s, err_s = run_git(repo_path, ["status", "--porcelain=v1", "-z", "-uall"])
    if rc_s != 0:
        inv.errors.append(f"git status 失败: {err_s.strip()}")
    else:
        inv.dirty_tracked, inv.dirty_untracked = parse_status_z(out_s)

    base_ref = resolve_base_ref(repo_path, explicit_base)
    inv.base_ref = base_ref
    if explicit_base and not base_ref:
        inv.errors.append("无法解析指定的交付基线")
    if rc_h != 0:
        inv.errors.append("缺少有效 HEAD")
    branch_files: List[str] = []
    if base_ref and head_sha != "UNBORN":
        rc_cnt, out_cnt, _ = run_git(repo_path, ["rev-list", "--count", f"{base_ref}..HEAD"])
        if rc_cnt == 0 and out_cnt.strip().isdigit():
            inv.ahead_commits = int(out_cnt.strip())
        rc_mb, out_mb, _ = run_git(repo_path, ["merge-base", base_ref, "HEAD"])
        if rc_mb or not out_mb.strip():
            inv.errors.append("无法确定交付比较起点")
            return inv
        diff_base = out_mb.strip()
        rc_d, out_d, _ = run_git(repo_path, ["diff", "--name-status", "-z", f"{diff_base}..HEAD"])
        if rc_d == 0:
            branch_files = parse_name_status_z(out_d)
        else:
            inv.errors.append("无法读取交付变动范围")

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


def parse_plan_file(plan_path: Path, workspace: Path | None = None) -> Dict[str, object]:
    if not plan_path.is_file():
        return {"exists": False, "path": str(plan_path)}
    text = plan_path.read_text(encoding="utf-8-sig")
    lines = text.splitlines()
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

    groups = set()
    for sl in slices:
        match = re.match(r"(M\d+)(?!\d)", sl["group"].strip("`* "))
        groups.add(match[1] if match else "未识别模块")
    policy = None
    policy_error = None
    try:
        policy = auto_review_policy(text)
    except ValueError as error:
        policy_error = str(error)
    modern = (policy or {}).get("protocol") == AUTO_REVIEW_V2
    issue_events, issue_states, event_error = {}, {}, None
    if modern:
        try:
            root = workspace or (plan_path.parent.parent.parent if plan_path.parent.parent.name == ".docs" else plan_path.parent)
            issue_events, issue_states = read_events(text, plan_path.parent, policy["modules"], repair_limit(plan_path, root))
        except (OSError, ValueError) as error:
            event_error = str(error)
    open_items = []
    if modern or (policy and policy["choice"] == "skip"):
        for row in table_rows(text, "问题编号"):
            state = row.get("解决状态或停机原因")
            if state is not None and recorded_value(row["问题编号"]):
                if not state.startswith(("已解决", "已核销")) or not recorded_value(row.get("最近实测证据")):
                    open_items.append(row["问题编号"])
        for row in table_rows(text, "模块"):
            if "不通过" in row.get("结论与指纹", ""):
                open_items.append(f"{row['模块']} 的当前审查索引不通过")
    return {
        "exists": True,
        "path": str(plan_path),
        "modules": sorted(groups),
        "baselines": plan_bases(text),
        "auto_code_review": policy,
        "auto_code_review_error": policy_error,
        **({"issue_events": issue_events, "issue_states": issue_states, "issue_event_error": event_error} if modern else {}),
        "open_review_items": open_items,
        "quality": list(table_rows(text, "统计对象")),
        "activities": list(table_rows(text, "活动范围")),
        "total_slices": len(slices),
        "counts": counts,
        "not_accepted": not_accepted,
        "sec5_changes_count": len(changes),
        "sec5_changes": changes,
    }


def inspect_module_dir(module_dir: Path, plan: dict, repos: Sequence[RepoInventory]) -> Dict[str, object]:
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
        "审查/*.md",
        "审查/模块审查/*.md",
        "交接/最新交接卡.md",
    ]
    for pat in patterns:
        for fp in sorted(module_dir.glob(pat)):
            if fp.is_file():
                mtime = dt.datetime.fromtimestamp(fp.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
                found.append({"rel": norm_path(str(fp.relative_to(module_dir))), "mtime": mtime})

    events = plan.get("issue_events", {})
    review_info = parse_review_verdict(module_dir / "审查" / "最新审查.md", module_dir, events)
    inventory = {repo.repo: repo for repo in repos}
    bases = plan.get("baselines", {})
    plan_path = Path(plan["path"]) if plan.get("exists") else None
    policy = plan.get("auto_code_review")
    verify_scope(review_info, "整体", bases, inventory, plan_path, policy)
    module_reviews = {}
    for group in plan.get("modules", []):
        report = parse_review_verdict(module_dir / "审查" / "模块审查" / f"{group}.md", module_dir, events)
        verify_scope(report, group, bases, inventory, plan_path, policy)
        module_reviews[group] = report

    # Dual sanitization: scan all markdown docs under module_dir
    doc_secrets: List[AuditHit] = []
    for fp in sorted(module_dir.rglob("*.md")):
        if not fp.is_file():
            continue
        lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        rel = norm_path(str(fp.relative_to(module_dir)))
        doc_secrets.extend(scan_text_for_secrets(".docs", rel, lines, allow_md=True))

    return {
        "exists": True,
        "path": str(module_dir),
        "artifacts": found,
        "review": review_info,
        "module_reviews": module_reviews,
        "disposition_warnings": (disposition_gates(plan, {**module_reviews, "整体": review_info})
                                 if (policy or {}).get("protocol") == AUTO_REVIEW_V2 else {}),
        "doc_secret_hits": [asdict(h) for h in doc_secrets],
    }


def union_seconds(intervals: list) -> float:
    total = 0.0
    last = None
    for start, end in sorted(intervals):
        if last is None or last < start:
            last = start
        if end > last:
            total += (end - last).total_seconds()
            last = end
    return total


def quality_metrics(plan: dict, module: dict) -> dict:
    """按真实记录汇总。缺测值留空，并行时段按时间并集计算。"""
    reviews = module.get("module_reviews", {}).values()
    first = [report["first_pass"] for report in reviews if "first_pass" in report]
    metrics = {
        "模块首审样本": len(first),
        "模块首审通过率%": round(100 * sum(first) / len(first), 2) if first else None,
        "整体首审通过": module.get("review", {}).get("first_pass"),
    }
    quality = plan.get("quality", [])
    groups = set(plan.get("modules", []))
    subjects = [row["统计对象"] for row in quality]
    complete = bool(groups) and set(subjects) == groups | {"整体"} and len(subjects) == len(groups) + 1
    metrics["质量记录齐全且无重复"] = complete
    for key in ("首审缺陷", "设计提前发现", "开发后设计遗漏", "测试后缺陷", "重复缺陷", "返工轮次"):
        values = [row.get(key, "") for row in quality]
        metrics[key] = sum(map(int, values)) if complete and all(v.isdecimal() for v in values) else None
    rounds = [row.get("返工轮次", "") for row in quality if row["统计对象"] in groups]
    metrics["模块平均返工轮次"] = None
    if complete and all(value.isdecimal() for value in rounds):
        metrics["模块平均返工轮次"] = round(sum(map(int, rounds)) / len(groups), 2)
    intervals = {}
    timeline = []
    costs = {}
    usage = {}
    skipped = 0
    for row in plan.get("activities", []):
        model = row.get("模型")
        if model and model != "—":
            for key in ("输入量", "输出量"):
                if row.get(key, "").isdecimal():
                    counts = usage.setdefault(model, {})
                    counts[key] = counts.get(key, 0) + int(row[key])
        currency = row.get("币种")
        if currency and currency != "—":
            try:
                value = Decimal(row.get("费用", ""))
                if value.is_finite() and value >= 0:
                    costs[currency] = costs.get(currency, Decimal(0)) + value
            except InvalidOperation:
                pass
        try:
            start, end = (dt.datetime.fromisoformat(row[key].replace("Z", "+00:00")) for key in ("开始", "结束"))
            if not start.tzinfo or not end.tzinfo or end < start or not row.get("活动"):
                raise ValueError
        except (KeyError, ValueError):
            skipped += 1
            continue
        timeline.append((start, end))
        intervals.setdefault(row["活动"], []).append((start, end))
        if row.get("新增检查") == "是":
            intervals.setdefault("新增检查", []).append((start, end))
    elapsed = (max(b for _, b in timeline) - min(a for a, _ in timeline)).total_seconds() if timeline else None
    durations = {key: union_seconds(values) for key, values in intervals.items()}
    metrics.update({
        "记录跨度秒": elapsed, "活动耗时秒": durations, "无效时段": skipped,
        "返工占比%": round(durations["返工"] * 100 / elapsed, 2) if elapsed and "返工" in durations else None,
        "实测模型用量": usage or None, "已记录费用": {key: str(value) for key, value in costs.items()} or None,
    })
    if (plan.get("auto_code_review") or {}).get("protocol") == AUTO_REVIEW_V2 and not plan.get("issue_event_error"):
        metrics.update(disposition_metrics(plan, {**module.get("module_reviews", {}), "整体": module.get("review", {})}))
    return metrics


def readiness_warnings(repos: Sequence[RepoInventory], plan_info: dict, mod_info: dict, *, for_testing: bool = False) -> List[str]:
    warnings = []
    if not repos:
        warnings.append("未采集到仓库")
    for repo in repos:
        warnings.extend(f"{repo.repo} 采集错误 {error}" for error in repo.errors)
        if not for_testing and (repo.dirty_tracked or repo.dirty_untracked):
            warnings.append(f"仓库 `{repo.repo}` 存在未提交改动")
        if repo.secret_hits:
            warnings.append(f"仓库 `{repo.repo}` 有 {len(repo.secret_hits)} 条脱敏告警")
    if not plan_info.get("total_slices"):
        warnings.append("缺少可核实的 03 切片账本")
    if plan_info.get("auto_code_review_error"):
        warnings.append(f"auto 代码审查选择无效，{plan_info['auto_code_review_error']}")
    if plan_info.get("open_review_items"):
        warnings.append("计划仍有未核销项，" + ", ".join(plan_info["open_review_items"]))
    if plan_info.get("issue_event_error"):
        warnings.append(plan_info["issue_event_error"])
    if for_testing:
        if any(n for state, n in plan_info.get("counts", {}).items() if state not in ("待人工测试", "已验收")):
            warnings.append("仍有切片未达到待人工测试状态")
    elif plan_info.get("not_accepted"):
        warnings.append("尚未验收 " + ", ".join(plan_info["not_accepted"]))
    if set(plan_info.get("modules", [])) != set(plan_info.get("baselines", {})):
        warnings.append("模块与逐仓基线不匹配，旧计划请补核起始提交")
    for change in plan_info.get("sec5_changes", []):
        if "待拍板" in change["status"]:
            warnings.append(f"{change['slice']} 尚有待拍板事项")
    if not mod_info.get("exists"):
        warnings.append("缺少交付目录及审查记录")
    else:
        if plan_info.get("exists") and Path(plan_info["path"]).parent != Path(mod_info["path"]):
            warnings.append("计划与审查材料分属不同目录，请核实交付范围")
        dispatches = set()
        for scope, report in {**mod_info["module_reviews"], "整体": mod_info["review"]}.items():
            if dispatches.intersection(report.get("dispatches", [])):
                warnings.append(f"{scope} 与其他范围重复使用独立审查派发记录")
            dispatches.update(report.get("dispatches", []))
            if report["status"] == "skipped":
                if not for_testing:
                    warnings.append(f"{scope} 已授权跳过且未独立审查，仅可交人工测试，发布条件未满足")
            elif report["status"] != "passed" or report.get("legacy"):
                warnings.append(f"{scope} 审查待处理，{report['detail']}")
            warnings.extend(f"{scope} {reason}" for reason in mod_info.get("disposition_warnings", {}).get(scope, []))
        if mod_info["doc_secret_hits"]:
            warnings.append("交付文档有脱敏告警")
    return warnings


def review_gates(plan: dict, module: dict, repos: list, test_warnings: list) -> dict:
    policy = plan.get("auto_code_review") or {}
    notes = module.get("disposition_warnings", {})
    eligible = (policy.get("protocol") == AUTO_REVIEW_V2 and policy.get("choice") in ("quick", "standard", "strict")
                and not plan.get("open_review_items") and not plan.get("issue_event_error")
                and not module.get("doc_secret_hits") and not any("待拍板" in change["status"] for change in plan["sec5_changes"]))
    unsafe = {repo.repo for repo in repos if repo.errors or repo.secret_hits}
    modules = {group: bool(eligible and group in notes and not notes[group]
                          and not unsafe.intersection(plan["baselines"].get(group, {}))) for group in plan.get("modules", [])}
    overall = bool(modules and all(modules.values()) and "整体" in notes and not notes["整体"])
    candidate = overall and not test_warnings
    clean = all(not repo.dirty_tracked and not repo.dirty_untracked for repo in repos)
    return {"模块": modules, "整体": overall, "合并": candidate and clean, "测试部署": candidate}


def render_markdown(
    workspace: Path,
    repos: Sequence[RepoInventory],
    plan_info: Optional[Dict[str, object]],
    mod_info: Optional[Dict[str, object]],
    warnings: List[str],
    metrics: dict,
    test_warnings: List[str],
) -> str:
    now_str = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines: List[str] = [
        "# Stage 0 只读交付盘点快照（handoff_audit）",
        "",
        f"- **扫描时间**：`{now_str}`",
        f"- **工作区**：`{workspace}`（严格只读，未修改任何 Git 或源码状态）",
    ]

    lines.extend(["", "## 1. 模式 A 收官就绪预警"])
    lines.append("- 人工提测检查通过。" if not test_warnings else "- 人工提测受阻，" + " / ".join(test_warnings))
    if ((plan_info or {}).get("auto_code_review") or {}).get("protocol") == AUTO_REVIEW_V2:
        gates = review_gates(plan_info, mod_info or {}, repos, test_warnings)
        lines.append("- 本批审查门禁 " + json.dumps(gates, ensure_ascii=False))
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
            for group, report in mod_info["module_reviews"].items():
                lines.append(f"- {group} {report['detail']}")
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

    lines.extend(["", "## 7. 本次质量与耗时统计", ""])
    for key, value in metrics.items():
        lines.append(f"- {key} {json.dumps(value, ensure_ascii=False) if value is not None else '未采集'}")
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

    plan_path = (workspace / args.plan).resolve() if args.plan else None
    module_dir = (workspace / args.module_dir).resolve() if args.module_dir else None
    if plan_path and not module_dir:
        module_dir = plan_path.parent
    if module_dir and not plan_path:
        plans = list(module_dir.glob("03-*.md"))
        if len(plans) == 1:
            plan_path = plans[0]
    plan_info = parse_plan_file(plan_path, workspace) if plan_path else None
    starts = {}
    for bases in (plan_info or {}).get("baselines", {}).values():
        for key, base in bases.items():
            starts.setdefault(key, base)
    if args.repos.strip().lower() == "auto" and starts:
        repo_paths = [(workspace / key).resolve() for key in starts]
        if any(repo_id(workspace, path) != key for path, key in zip(repo_paths, starts)):
            raise ValueError("登记目录与实际仓库路径不一致")
    repos = []
    for path in repo_paths:
        name = repo_id(workspace, path)
        inventory = inspect_repo(path, starts.get(name, args.base))
        inventory.repo = name
        repos.append(inventory)
    mod_info = inspect_module_dir(module_dir, plan_info or {}, repos) if module_dir else None
    warnings = readiness_warnings(repos, plan_info or {}, mod_info or {})
    test_warnings = readiness_warnings(repos, plan_info or {}, mod_info or {}, for_testing=True)
    metrics = quality_metrics(plan_info or {}, mod_info or {})
    gates = review_gates(plan_info or {}, mod_info or {}, repos, test_warnings)

    if args.as_json:
        print(json.dumps({
            "workspace": str(workspace),
            "repos": [asdict(r) for r in repos],
            "plan": plan_info,
            "module_dir": mod_info,
            "ready": not warnings,
            "release_ready": not warnings,
            "test_ready": not test_warnings,
            **({"review_gates": gates} if ((plan_info or {}).get("auto_code_review") or {}).get("protocol") == AUTO_REVIEW_V2 else {}),
            "test_warnings": test_warnings,
            "warnings": warnings,
            "metrics": metrics,
        }, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(workspace, repos, plan_info, mod_info, warnings, metrics, test_warnings))
    return 2 if any(repo.errors for repo in repos) else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        raise SystemExit(2)
