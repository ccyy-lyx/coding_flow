"""预检与交付共用的只读 Git 查询、模块基线和审查指纹。"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Dict, Iterator, Optional, Sequence, Tuple


def run_git(repo_path: Path, args: Sequence[str]) -> Tuple[int, str, str]:
    # status 也可能刷新索引。禁用可选写锁，按字面值解释文件名。
    command = ["git", "--no-optional-locks", "--literal-pathspecs", "-c", "core.quotepath=false"]
    try:
        proc = subprocess.run(
            [*command, "-C", str(repo_path), *args], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", errors="replace", check=False,
        )
    except OSError as exc:
        return 2, "", str(exc)
    return proc.returncode, proc.stdout, proc.stderr


def git_output(repo: Path, *args: str) -> str:
    code, output, error = run_git(repo, args)
    if code:
        raise ValueError(f"{repo.name} git {args[0]} 失败，{error.strip() or code}")
    return output


def repo_id(workspace: Path, repo: Path) -> str:
    try:
        return repo.relative_to(workspace).as_posix()
    except ValueError:
        return repo.as_posix()


def table_rows(text: str, first_column: str) -> Iterator[Dict[str, str]]:
    """按表头读取固定字段，避免把相邻的进度、审查、耗时表混在一起。"""
    columns = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("|"):
            columns = []
            continue
        cells = [cell.strip(" `*") for cell in line.strip("|").split("|")]
        if cells[0] == first_column:
            columns = cells
        elif columns and not re.fullmatch(r":?-+:?", cells[0]):
            yield dict(zip(columns, cells))


def plan_bases(text: str, *, fix_record: bool = False) -> Dict[str, Dict[str, str]]:
    """修护单按仓登记同一次修护的起点，完整流按模块、仓库登记。"""
    result = {}
    planned = {}
    for row in table_rows(text, "模块编号"):
        if "参与仓库" in row:
            names = re.split(r"[,，、]", row["参与仓库"].replace("\\", "/"))
            planned[row["模块编号"]] = {Path(name.strip(" `")).as_posix() for name in names}
    for row in table_rows(text, "仓库" if fix_record else "模块"):
        if "起始提交" not in row:
            continue
        module = "修护" if fix_record else row["模块"]
        repo = row.get("仓库", "").replace("\\", "/")
        if not fix_record and not re.fullmatch(r"M\d+", module):
            raise ValueError(f"模块编号无效 {module}")
        if not repo or ".." in repo.split("/") or Path(repo).anchor:
            raise ValueError(f"模块或仓库标识无效 {module} / {repo}")
        name = Path(repo).as_posix()
        bases = result.setdefault(module, {})
        if name in bases:
            raise ValueError(f"重复基线 {module} / {name}")
        bases[name] = row["起始提交"]
        if row.get("起始工作区") != "干净" and not re.fullmatch(r"已隔离\+.+", row.get("起始工作区", "")):
            raise ValueError(f"{module} / {name} 起始改动归属待核实")
    for module, bases in result.items():
        if planned and planned.get(module) != bases.keys():
            raise ValueError(f"{module} 的参与仓库与逐仓起点不一致，请对照 03 第 1.3、2.3 节")
    return result


def scope_bases(modules: Dict[str, Dict[str, str]], scope: str) -> Dict[str, str]:
    if scope == "整体":
        # 基线行按实际开工顺序追加，跨模块复用的仓库取第一次起点。
        result = {}
        for bases in modules.values():
            for name, base in bases.items():
                result.setdefault(name, base)
    else:
        result = modules.get(scope, {})
    if not result:
        raise ValueError(f"{scope} 缺少逐仓起始提交")
    return result


def validate_base(repo: Path, base: str, head: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{7,64}", base) or not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", head):
        raise ValueError(f"{repo.name} 模块起点须为固定提交 SHA")
    full = git_output(repo, "rev-parse", "--verify", f"{base}^{{commit}}").strip()
    if run_git(repo, ["merge-base", "--is-ancestor", full, head])[0]:
        raise ValueError(f"{repo.name} 模块起点不在被审版本历史中，请核实分支或重建基线")
    return full


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def review_fingerprint(scope: str, bases: Dict[str, str], heads: Dict[str, str], dirty: Dict[str, str], contract: str) -> str:
    return digest([scope, bases, heads, dirty, contract])


def is_review_output(path: Path, plan: Optional[Path]) -> bool:
    """只识别本计划的可变输出，防止写入报告本身令刚核验的源码指纹过期。"""
    if not plan or plan.parent.parent.name != ".docs":
        return False
    try:
        relative = path.relative_to(plan.parent).as_posix()
    except ValueError:
        return False
    return bool(re.fullmatch(
        r"审查/(?:最新提测|最新审查|模块审查/M\d+)\.md|04-[^/]+-交付说明\.md", relative
    ))


def plan_contract(text: str) -> str:
    """只剔除运行记录，保留切片范围、效果、依赖、执行限制和第 5 节。"""
    text = re.sub(r"^### 2\.[234]\b.*?(?=^## [0-9]+\.|\Z)", "", text, flags=re.S | re.M)
    stable = []
    variable = set()
    for line in text.splitlines():
        if not line.startswith("|"):
            variable.clear()
        elif line.startswith("|"):
            cells = line.strip("|").split("|")
            if cells[0].strip() == "编号" and any(cell.strip() == "功能模块分组" for cell in cells):
                variable = {i for i, cell in enumerate(cells) if cell.strip() == "状态" or cell.strip().startswith("验收证据")}
            if variable:
                line = "|".join(cell.strip() for i, cell in enumerate(cells) if i not in variable)
        stable.append(line.rstrip())
    return "\n".join(stable)


def contract_digest(plan: Path, text: str) -> str:
    """多仓工作区的需求、方案和独立审查材料可能位于所有 Git 仓库之外。"""
    inputs = {}
    for pattern in ("01-*.md", "02-*.md", "审查/验收场景.md", "审查/设计审查.md"):
        for source in plan.parent.glob(pattern):
            inputs[source.relative_to(plan.parent).as_posix()] = source.read_text(encoding="utf-8-sig")
    contract = plan_contract(text)
    return digest([contract, inputs]) if inputs else digest(contract)


def only_review_updates(repo: Path, plan: Optional[Path], before: str, after: str) -> bool:
    """逐次检查首父链，防止业务改动先提交再撤回，被误认为只归档了审查记录。"""
    if not plan or plan.parent.parent.name != ".docs":
        return False
    previous = validate_base(repo, before, after)
    history = git_output(repo, "rev-list", "--first-parent", "--parents", "--reverse", f"{previous}..{after}")
    has_records = False
    for entry in history.splitlines():
        current, *parents = entry.split()
        if not parents or parents[0] != previous:
            return False
        changed = git_output(repo, "diff", "--name-only", "--no-renames", "-z", previous, current, "--")
        for name in changed.split("\0"):
            if not name:
                continue
            has_records = True
            path = repo / name
            if is_review_output(path, plan):
                continue
            if path != plan:
                return False
            old = git_output(repo, "show", f"{previous}:{name}")
            new = git_output(repo, "show", f"{current}:{name}")
            if plan_contract(old) != plan_contract(new):
                return False
        previous = current
    return has_records and previous == after


def worktree_digest(repo: Path, plan: Optional[Path] = None) -> str:
    """HEAD 以外的变化还需覆盖暂存内容和实际文件字节，包括未跟踪文件。"""
    status = git_output(repo, "status", "--porcelain=v1", "-z", "-uall", "--no-renames")
    changes = []
    for record in status.split("\0"):
        if not record:
            continue
        name = record[3:]
        path = repo / name
        if is_review_output(path, plan):
            continue
        if path.is_symlink():
            content = str(path.readlink())
        elif path == plan and path.is_file() and plan.parent.parent.name == ".docs":
            text = plan_contract(path.read_text(encoding="utf-8-sig"))
            if record[:2] == " M" and text == plan_contract(git_output(repo, "show", f"HEAD:{name}")):
                continue
            content = digest(text)
        elif path.is_file():
            hasher = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    hasher.update(chunk)
            content = hasher.hexdigest()
        elif not path.exists() and "D" in record[:2]:
            content = None
        else:
            raise ValueError(f"请单独核实仓库或不可读路径 {name}")
        changes.append((record, content))
    if not changes:
        return ""
    staged = git_output(repo, "diff", "--cached", "--raw", "--no-abbrev", "-z")
    return digest([staged, changes])
