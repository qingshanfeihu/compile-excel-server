"""cexg gc: clean up records of tasks finished more than N days ago and staging directories left by the gateway.
Lists only by default; deletes only with --apply.

Scope (nothing else is touched):
- Tasks: <state>/tasks/<task_id>.* (executor script, log, status, junit, alive lock, process record)
  and its state.db row, only when the last write is older than N days and the executor no longer holds the alive lock;
- Staging directories: <staging_parent>/ist_staging_*/<autoid>/ and build-install <staging_parent>/cex_*/ist_install/,
  when the last write is older than N days;
- Gateway-staged slices inside framework reports: <apv_src>/report/<run>/<module>/ist_staging_*/
  (or .../cex_*/ist_install/ for build install), when the last write is older than N days. Empty
  report/<run>/<module> and report/<run> parent dirs are removed afterward; reports outside ist_staging_* are untouched.
Running tasks are protected by their .alive lock regardless of age.
When deleting, take the test environment lock before scanning and deleting so a new submission cannot race into the same staging directory.
"""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path
from typing import Any

from . import framework
from .config import GatewayConfig
from .state import StateStore

DAY_S = 86400


class PruneError(RuntimeError):
    pass


def _scan(path: Path) -> tuple[float, int]:
    """Newest mtime and total bytes of a directory tree (or single file); does not follow symlinks."""
    info = path.lstat()
    newest, size = info.st_mtime, info.st_size
    if path.is_dir() and not path.is_symlink():
        for root, dirs, files in os.walk(path):
            for name in dirs + files:
                try:
                    info = os.lstat(os.path.join(root, name))
                except OSError:
                    continue
                newest, size = max(newest, info.st_mtime), size + info.st_size
    return newest, size


def _inside(path: Path, root: Path) -> bool:
    """True for a real directory whose resolved path stays under root (rejects symlinks pointing elsewhere)."""
    return path.is_dir() and not path.is_symlink() and \
        path.resolve().is_relative_to(root.resolve())


def _task_id(name: str) -> str | None:
    for _, suffix in framework.TASK_FILES:
        for tail in (suffix, suffix + ".tmp"):
            if name.endswith(tail) and len(name) > len(tail):
                return name[:-len(tail)]
    return None


def collect(cfg: GatewayConfig, days: float, now: float | None = None) -> dict[str, Any]:
    if days < 1:
        raise PruneError("--days must be at least 1")
    cutoff = (time.time() if now is None else now) - days * DAY_S
    store = StateStore(cfg.state_dir, cfg.lease_ttl_s)
    protected = store.protected_request_tasks()
    groups: dict[str, list[Path]] = {}
    tasks_dir = cfg.state_dir / "tasks"
    if tasks_dir.is_dir():
        for path in sorted(tasks_dir.iterdir()):
            task_id = _task_id(path.name)
            if task_id is not None and not path.is_dir():
                groups.setdefault(task_id, []).append(path)
    tasks: list[str] = []
    files: list[Path] = []
    size = 0
    for task_id in sorted(set(groups) | set(store.tasks_created_before(cutoff))):
        if task_id in protected:
            continue
        paths = groups.get(task_id, [])
        scans = [_scan(path) for path in paths]
        if any(newest >= cutoff for newest, _ in scans):
            continue
        # Executor still holds the alive lock (process group still has live members): keep regardless of age
        if paths and framework.task_paths(cfg, task_id)["alive"].exists() \
                and not framework.runner_gone(cfg, task_id):
            continue
        tasks.append(task_id)
        files.extend(paths)
        size += sum(bytes_ for _, bytes_ in scans)
    trees: dict[str, list[Path]] = {"staging": [], "reports": []}
    for key, root, pattern in (("staging", cfg.staging_parent, "ist_staging_*/*"),
                               ("delivery_staging", cfg.staging_parent, "cex_*/ist_staging_*/*"),
                               ("install_staging", cfg.staging_parent, f"cex_*/{framework.INSTALL_DIR}"),
                               ("delivery_reports", cfg.apv_src / "report", "*/*/cex_*/ist_staging_*"),
                               ("install_reports", cfg.apv_src / "report", f"*/*/cex_*/{framework.INSTALL_DIR}"),
                               ("reports", cfg.apv_src / "report", "*/*/ist_staging_*")):
        for path in sorted(root.glob(pattern)) if root.is_dir() else []:
            if any(part in protected for part in path.parts):
                continue
            if not _inside(path, root):
                continue
            if key == 'reports' and not (cfg.staging_parent / path.name).exists():
                continue
            newest, bytes_ = _scan(path)
            if newest < cutoff:
                trees["staging" if "staging" in key else "reports"].append(path)
                size += bytes_
    return {"days": days, "cutoff": int(cutoff), "tasks": tasks, "task_files": files,
            **trees, "bytes": size, "requests_deleted": store.count_gc_requests(int(cutoff))}


def run(cfg: GatewayConfig, days: float, *, apply: bool) -> dict[str, Any]:
    """Inventory candidates; with apply=True, inventory and delete under the test environment lock. Returns the inventory."""
    if not apply:
        return collect(cfg, days)
    store = StateStore(cfg.state_dir, cfg.lease_ttl_s)
    fd = store.try_bed_lock()
    if fd is None:
        raise PruneError("bed busy: a run or device operation is in progress; run gc later")
    try:
        plan = collect(cfg, days)
        _delete(store, plan, cfg)
    finally:
        os.close(fd)
    return plan


def _delete(store: StateStore, plan: dict[str, Any], cfg: GatewayConfig) -> None:
    for path in plan["task_files"]:
        path.unlink(missing_ok=True)
    store.delete_tasks(plan["tasks"])
    plan["requests_deleted"] = store.gc_requests(plan["cutoff"])
    for path in plan["staging"] + plan["reports"]:
        shutil.rmtree(path)
    # Follow each layout only as far as its explicit ownership root, never delete the root itself.
    for key, root in [('staging', cfg.staging_parent), ('reports', cfg.apv_src / 'report')]:
        for path in plan[key]:
            parent = path.parent
            while parent != root and parent.is_relative_to(root):
                if not _rmdir_if_empty(parent):
                    break
                parent = parent.parent


def _rmdir_if_empty(path: Path) -> bool:
    try:
        path.rmdir()
    except OSError:
        return False
    return True


def report(plan: dict[str, Any], applied: bool) -> dict[str, Any]:
    return {"ok": True, "applied": applied, "days": plan["days"],
            "cutoff": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(plan["cutoff"])),
            "requests_deleted": plan.get("requests_deleted", 0),
            "tasks": plan["tasks"], "staging": [str(p) for p in plan["staging"]],
            "reports": [str(p) for p in plan["reports"]], "bytes": plan["bytes"]}
