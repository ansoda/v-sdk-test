#!/usr/bin/env python3
"""
Hourly Multi-Worktree Git Auto-Sync for v-sdk-test (internal repository).

Evaluates changes across:
  1. The current active worktree (repo_root), AND
  2. All sibling v-sdk-test worktrees (/Users/admin/work/code/app-singbox/v-sdk-test
     and /Users/admin/.t3/worktrees/v-sdk-test/*), including orphaned-.git worktrees
     whose base commit is 6371a6a.

Safety guards:
  - Skips if an active EIP/protocol swap process is running.
  - Never modifies sibling worktrees (strictly read-only on them, except ff-only pull
    on MAIN_WORKTREE when completely clean).
  - Ignores OS/IDE/runtime junk (.DS_Store, .idea/, __pycache__/, *.pyc,
    last_patrol_output.txt, last_round_*.log, *.local.md except allowed Mac doc).
  - Validates .py (py_compile) and .json (json.loads) before absorbing sibling files
    so half-written or broken files are never synced.
  - Never overwrites a file that has concurrent local edits in repo_root (logs conflict).
  - Rebases cleanly onto origin/main (aborts on conflict, never force-pushes).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import py_compile
import shutil
import subprocess
import sys
from pathlib import Path

MAIN_WORKTREE = Path("/Users/admin/work/code/app-singbox/v-sdk-test")
WORKTREES_PARENT = Path("/Users/admin/.t3/worktrees/v-sdk-test")
ORPHAN_BASE_COMMIT = "6371a6a"
ALLOWED_LOCAL_MD = {"docs/ios/iOS 测试 Mac 连接信息.local.md"}
FORBIDDEN_SUBSTRINGS = (
    ".DS_Store",
    ".idea/",
    "__pycache__/",
    ".pyc",
    "state/last_patrol_output.txt",
    "last_round_",
)


def run(cmd: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), text=True, capture_output=True, check=check)


def swap_in_progress() -> bool:
    p = subprocess.run(
        ["pgrep", "-f", "swap_eip_keep_config|prep_upgrade_to_b2|zenlayer_swap_to_b2|deploy_grpc_ci_pilot"],
        text=True,
        capture_output=True,
    )
    return p.returncode == 0 and bool(p.stdout.strip())


def is_ignored_rel(rel: str) -> bool:
    if rel.startswith(".git/") or rel == ".git":
        return True
    if any(pat in rel for pat in FORBIDDEN_SUBSTRINGS):
        return True
    if rel.endswith(".local.md") and rel not in ALLOWED_LOCAL_MD:
        return True
    return False


def git_blob_sha(path: Path, repo_root: Path) -> str:
    return run(["git", "hash-object", str(path)], repo_root).stdout.strip()


def tree_blobs(repo_root: Path, ref: str) -> dict[str, str]:
    out = run(["git", "-c", "core.quotepath=false", "ls-tree", "-r", ref], repo_root).stdout
    blobs: dict[str, str] = {}
    for line in out.splitlines():
        if "\t" not in line:
            continue
        meta, rel = line.split("\t", 1)
        parts = meta.split()
        if len(parts) >= 3 and parts[1] == "blob":
            blobs[rel] = parts[2]
    return blobs


def validate_file(path: Path) -> tuple[bool, str]:
    if path.suffix == ".py":
        try:
            py_compile.compile(str(path), doraise=True)
        except py_compile.PyCompileError as exc:
            return False, f"py_compile failed: {exc}"
    elif path.suffix == ".json":
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            return False, f"json invalid: {exc}"
    return True, "ok"


def discover_sibling_changes(wt: Path, repo_root: Path, orphan_base_blobs: dict[str, str]) -> list[str]:
    """Return relative paths modified or created in sibling worktree wt."""
    # Check if wt is a live git worktree
    chk = run(["git", "rev-parse", "--is-inside-work-tree"], wt, check=False)
    changed: set[str] = set()
    if chk.returncode == 0 and chk.stdout.strip() == "true":
        st = run(["git", "-c", "core.quotepath=false", "status", "--porcelain"], wt).stdout
        for line in st.splitlines():
            if not line.strip():
                continue
            code = line[:2]
            if "D" in code:
                continue  # Never auto-propagate deletions from another session blindly
            rel = line[3:].strip().strip('"')
            if " -> " in rel:
                rel = rel.split(" -> ", 1)[1].strip().strip('"')
            if not is_ignored_rel(rel) and (wt / rel).is_file():
                changed.add(rel)
        # Also check commits in wt ahead of origin/main
        ahead_files = run(
            ["git", "-c", "core.quotepath=false", "diff", "--name-only", "--diff-filter=AM", "origin/main..HEAD"],
            wt,
            check=False,
        )
        if ahead_files.returncode == 0:
            for rel in ahead_files.stdout.splitlines():
                rel = rel.strip().strip('"')
                if rel and not is_ignored_rel(rel) and (wt / rel).is_file():
                    changed.add(rel)
        return sorted(changed)

    # Orphaned-.git worktree fallback: compare all non-ignored files against ORPHAN_BASE_COMMIT
    for root, dirs, files in os.walk(wt):
        dirs[:] = [d for d in dirs if d not in (".git", ".idea", "__pycache__")]
        for fn in files:
            full = Path(root) / fn
            rel = full.relative_to(wt).as_posix()
            if is_ignored_rel(rel):
                continue
            sha = git_blob_sha(full, repo_root)
            if orphan_base_blobs.get(rel) != sha:
                changed.add(rel)
    return sorted(changed)


def sync_siblings(repo_root: Path) -> tuple[list[str], list[str], list[str]]:
    """Absorb clean, non-conflicting changes from sibling worktrees into repo_root."""
    local_dirty_out = run(["git", "-c", "core.quotepath=false", "status", "--porcelain"], repo_root).stdout
    local_dirty: set[str] = set()
    for line in local_dirty_out.splitlines():
        if not line.strip():
            continue
        rel = line[3:].strip().strip('"')
        if " -> " in rel:
            for part in rel.split(" -> ", 1):
                local_dirty.add(part.strip().strip('"'))
        else:
            local_dirty.add(rel)

    orphan_base_blobs = tree_blobs(repo_root, ORPHAN_BASE_COMMIT)
    origin_blobs = tree_blobs(repo_root, "origin/main")

    candidates: list[Path] = []
    if MAIN_WORKTREE.exists():
        candidates.append(MAIN_WORKTREE)
    if WORKTREES_PARENT.exists():
        for child in sorted(WORKTREES_PARENT.iterdir()):
            if child.is_dir():
                candidates.append(child)

    absorbed: list[str] = []
    conflicts: list[str] = []
    invalid: list[str] = []
    seen_real: set[Path] = {repo_root.resolve()}

    for wt in candidates:
        real = wt.resolve()
        if real in seen_real:
            continue
        seen_real.add(real)
        rels = discover_sibling_changes(wt, repo_root, orphan_base_blobs)
        for rel in rels:
            src = wt / rel
            dst = repo_root / rel
            if rel in local_dirty:
                conflicts.append(f"{wt.name}:{rel} (local_dirty)")
                continue
            src_sha = git_blob_sha(src, repo_root)
            dst_sha = git_blob_sha(dst, repo_root) if dst.is_file() else None
            if dst_sha == src_sha:
                continue  # Already identical in repo_root
            # If origin/main already has a newer edit distinct from orphan base and src is older, skip
            if dst.is_file() and origin_blobs.get(rel) not in (None, orphan_base_blobs.get(rel)):
                if src.stat().st_mtime < dst.stat().st_mtime:
                    conflicts.append(f"{wt.name}:{rel} (older_than_origin)")
                    continue
            ok, reason = validate_file(src)
            if not ok:
                invalid.append(f"{wt.name}:{rel} ({reason})")
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            absorbed.append(f"{wt.name}:{rel}")

    return absorbed, conflicts, invalid


def build_commit_summary(status_lines: list[str], absorbed: list[str]) -> str:
    cats = set()
    scopes = set()
    for line in status_lines:
        path = line[3:].strip().strip('"')
        if "节点巡检与自动处置" in path:
            scopes.add("节点巡检")
        if "俄罗斯德国中转巡检" in path:
            scopes.add("俄德中转")
        if "挑选高性价比 IP 段" in path:
            scopes.add("IP段采购")
        if "state/" in path:
            cats.add("台账状态")
        elif "scripts/" in path:
            cats.add("脚本")
        elif path.endswith(".md"):
            cats.add("文档")
        elif "config/" in path:
            cats.add("内部配置")
        elif path == ".gitignore":
            cats.add("忽略规则")
        else:
            cats.add("项目文件")
    scope_str = "+".join(sorted(scopes)) if scopes else "sync"
    cat_order = ["脚本", "文档", "台账状态", "内部配置", "忽略规则", "项目文件"]
    cat_str = "/".join(c for c in cat_order if c in cats) or "项目改动"
    cst = dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).strftime("%Y-%m-%d %H:%M CST")
    extra = f" [含跨会话同步 {len(absorbed)} 项]" if absorbed else ""
    return f"chore({scope_str}): 定期同步{cat_str}{extra} ({cst})"


def main() -> int:
    repo_root = Path(run(["git", "rev-parse", "--show-toplevel"], Path.cwd()).stdout.strip())
    if swap_in_progress():
        print("GIT_SYNC: SKIPPED (active EIP/protocol swap in progress)")
        return 0

    run(["git", "fetch", "origin", "main"], repo_root)

    absorbed, conflicts, invalid = sync_siblings(repo_root)
    for item in conflicts:
        print(f"SIBLING_CONFLICT_SKIPPED: {item}")
    for item in invalid:
        print(f"SIBLING_INVALID_SKIPPED: {item}")

    status = run(["git", "-c", "core.quotepath=false", "status", "--porcelain"], repo_root).stdout
    status_lines = [ln for ln in status.splitlines() if ln.strip()]
    ahead = int(run(["git", "rev-list", "--count", "origin/main..HEAD"], repo_root).stdout.strip())

    if not status_lines and ahead == 0:
        print("GIT_SYNC: NO_CHANGES (all worktrees clean & synced with origin/main)")
        return 0

    committed = False
    commit_msg = ""
    if status_lines:
        run(["git", "add", "-A"], repo_root)
        staged = run(
            ["git", "-c", "core.quotepath=false", "diff", "--cached", "--name-only"],
            repo_root,
        ).stdout.splitlines()
        bad = [f for f in staged if is_ignored_rel(f)]
        if bad:
            run(["git", "reset", "HEAD", "--"] + bad, repo_root, check=False)
            staged = [f for f in staged if f not in bad]
        if staged:
            commit_msg = build_commit_summary(status_lines, absorbed)
            run(["git", "commit", "-m", commit_msg], repo_root)
            committed = True
            ahead = int(run(["git", "rev-list", "--count", "origin/main..HEAD"], repo_root).stdout.strip())

    if ahead == 0 and not committed:
        print("GIT_SYNC: NO_CHANGES (nothing staged after filtering)")
        return 0

    behind = int(run(["git", "rev-list", "--count", "HEAD..origin/main"], repo_root).stdout.strip())
    if behind > 0:
        rb = run(["git", "rebase", "origin/main"], repo_root, check=False)
        if rb.returncode != 0:
            run(["git", "rebase", "--abort"], repo_root, check=False)
            print("GIT_SYNC: FAILED_REBASE_CONFLICT", file=sys.stderr)
            print(rb.stderr.strip(), file=sys.stderr)
            return 2

    push = run(["git", "push", "origin", "HEAD:refs/heads/main"], repo_root, check=False)
    if push.returncode != 0:
        print("GIT_SYNC: FAILED_PUSH", file=sys.stderr)
        print(push.stderr.strip(), file=sys.stderr)
        return 3

    head_sha = run(["git", "rev-parse", "--short", "HEAD"], repo_root).stdout.strip()
    stat = run(["git", "-c", "core.quotepath=false", "show", "--stat", "--format=", "HEAD"], repo_root).stdout.strip()
    summary_line = stat.splitlines()[-1].strip() if stat else ""

    main_ff = "skipped"
    if MAIN_WORKTREE.exists() and MAIN_WORKTREE.resolve() != repo_root.resolve():
        m_status = run(["git", "status", "--porcelain"], MAIN_WORKTREE, check=False)
        if m_status.returncode == 0 and not m_status.stdout.strip():
            m_pull = run(["git", "pull", "--ff-only", "origin", "main"], MAIN_WORKTREE, check=False)
            main_ff = "ok" if m_pull.returncode == 0 else "pull_failed"
        else:
            main_ff = "dirty_skipped"

    print(
        f"GIT_SYNC: PUSHED {head_sha} -> origin/main | {summary_line} "
        f"| sibling_absorbed={len(absorbed)} | conflicts={len(conflicts)} | main_worktree_ff={main_ff}"
    )
    if commit_msg:
        print(f"COMMIT_MSG: {commit_msg}")
    for item in absorbed:
        print(f"  ABSORBED: {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
