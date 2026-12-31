"""Interface to the test framework on the jumphost: read conf, stage test cases, launch pytest,
read status and logs, and query results or run probes via the py38 agent.

Merged from InfoTest device_mcp_server/tools.py and device_mcp_client.py (nearly line-for-line duplicates).
Changes:
- The conf name comes only from gateway.toml;
- The executor is spawned directly by the gateway (bash, without setsid), inherits the test environment lock fd,
  and the kernel releases the lock automatically when pytest exits;
- Status files are written to a temp file and renamed; the executor never touches the lock file;
- The executor process group also inherits a per-task .alive lock: if status still says running while
  nothing holds that lock, the executor died before writing a final state (gateway restart, OOM, or manual kill)
  and the task is reported as lost instead of staying running forever;
- case.xlsx is set read-only after staging, and its remote SHA-256 must match the frozen SHA-256;
- Credentials go to the py38 agent over stdin, never in CLI arguments;
- In an internal isolated test environment, session output is neither redacted nor truncated; raw content is returned as-is.
"""

from __future__ import annotations

import configparser
import fcntl
import json
import math
import os
import re
import shlex
import signal
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import GatewayConfig

AGENT = Path(__file__).resolve().parent / "agent" / "jumphost_agent.py"
_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")

# Stall watchdog thresholds: no total run wall-clock cap; a run stops only after provable zero file/log
# progress longer than (max_declared_step_s + STALL_MARGIN_S).
DEFAULT_STEP_TIMEOUT_S = 180.0
INSTALL_STEP_TIMEOUT_S = 600.0
STALL_MARGIN_S = 120.0
WATCHDOG_POLL_S = 5.0

_WATCHDOG_HOOK_DIR = AGENT.parent
_STEP_LOG_RE = re.compile(r"#######\s+step(\d+):\s*(.*)$")
_WATCHDOG_LOCK = threading.Lock()
_WATCHDOGS: dict[tuple[str, str], threading.Event] = {}
_STOP_LOCK = threading.RLock()


class FrameworkError(RuntimeError):
    pass


def safe(value: Any, what: str) -> str:
    text = str(value or "")
    if not _SAFE.match(text) or ".." in text:
        raise FrameworkError(f"{what} must be a safe name (letters, digits, . _ -): {text!r}")
    return text


def read_conf(cfg: GatewayConfig) -> configparser.ConfigParser:
    try:
        text = cfg.conf_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise FrameworkError(f"framework conf unreadable: {cfg.conf_path.name} "
                             f"({type(exc).__name__})") from None
    conflicts = [line_no for line_no, line in enumerate(text.splitlines(), start=1)
                 if line.strip().startswith(("<<<<<<", "======", ">>>>>>"))]
    if conflicts:
        raise FrameworkError(
            f"framework conf has git conflict marker(s) at line(s) {conflicts}: "
            f"{cfg.conf_path.name}")
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.read_string(text)
    return parser


def device_ips(parser: configparser.ConfigParser) -> list[str]:
    if not parser.has_option("comm", "ssh_ips"):
        return []
    return [ip.strip() for ip in parser.get("comm", "ssh_ips").split(",") if ip.strip()]


def device_names(parser: configparser.ConfigParser) -> list[str]:
    """Device names from conf [comm] marks in the same order as ssh_ips (same rule as cex_core parse_conf: text after %%).

    Returns an empty list when conf has no marks so callers omit the field instead of faking device names.
    """
    if not parser.has_option("comm", "marks"):
        return []
    raw = parser.get("comm", "marks")
    tail = raw.split("%%", 1)[1] if "%%" in raw else raw
    return [name.strip() for name in tail.split(",") if name.strip()]


def credential_sections(parser: configparser.ConfigParser, build: str) -> list[str]:
    """The conf sections device credentials are read from for this build (InfoTest _parse_device_conn's rule)."""
    prefix = ""
    if re.search(r"array", build, re.I) or re.search(r"nodebug[-_](Beta|Rel)_APV", build, re.I):
        prefix = "array"
    elif re.search(r"infosec.*APV", build, re.I):
        prefix = "infosec"
    elif re.search(r"nsae", build, re.I):
        prefix = "nsae"
    if re.search(r"HG[-_]U", build, re.I):
        suffix = "_hgu"
    elif re.search(r"HG[-_]K", build, re.I):
        suffix = "_hgk"
    else:
        suffix = "_ustack"
    section = (prefix + suffix) if prefix else ""
    return [section] if (section and parser.has_section(section)) else [
        s for s in parser.sections() if s not in ("comm", "other", "env")]


def device_section(parser: configparser.ConfigParser, build: str, explicit: str = "") -> str:
    """A configured binding or the unique section, never the first of several accounts."""
    if explicit:
        if explicit in ("comm", "other", "env") or not parser.has_section(explicit):
            raise FrameworkError("framework.device_section does not name a device section in the conf")
        return explicit
    sections = credential_sections(parser, build)
    if len(sections) != 1:
        raise FrameworkError("the build does not uniquely select a device account; set framework.device_section")
    return sections[0]


def device_credentials(parser: configparser.ConfigParser, build: str, explicit: str = "") -> dict[str, str]:
    name = device_section(parser, build, explicit)
    user = parser.get(name, "user", fallback="")
    passwd = parser.get(name, "passwd", fallback="") or parser.get(name, "password", fallback="")
    if not user or not passwd:
        raise FrameworkError("device credentials not found in the framework conf")
    return {"user": user, "passwd": passwd, "hostname": parser.get(name, "hostname", fallback="")}


# A line ends at LF, CRLF or a lone CR: the endings a terminal capture can carry.
_LINE_END = re.compile(r"\r\n|\r|\n")


def read_verbatim(path: Path) -> str:
    """The text of a device or framework file exactly as it was written.

    Text mode folds CRLF and a lone CR into LF before the reader sees them, and the verifier matches its
    patterns against the device's own text. Decode the bytes instead and leave every line ending alone.
    """
    return path.read_bytes().decode("utf-8", errors="replace")


def tail_lines(text: str, max_chars: int | None) -> str:
    """Return the last max_chars characters starting on a whole line when max_chars is given.

    When a single trailing line exceeds max_chars, return the sliced tail instead of empty text.
    """
    if max_chars is None or len(text) <= max_chars:
        return text
    if max_chars <= 0:
        return ""
    cut = text[-max_chars:]
    end = _LINE_END.search(cut)
    return cut[end.end():] if end and end.end() < len(cut) else cut


def mysql_ip(parser: configparser.ConfigParser) -> str:
    value = parser.get("other", "mysql_ip", fallback="").strip()
    if not value:
        raise FrameworkError("framework conf has no [other] mysql_ip")
    return value


def ports(parser: configparser.ConfigParser) -> list[str]:
    if parser.has_option("comm", "ports"):
        values = [p.strip() for p in parser.get("comm", "ports").split(",") if p.strip()]
        if len(values) >= 3:
            return values[:3]
    return ["port1", "port2", "port3"]


# ── Test case staging and execution ──────────────────────────────────────────
def staging_dir(cfg: GatewayConfig, module: str, autoid: str, task_id: str | None = None) -> Path:
    parent = cfg.staging_parent / safe(task_id,'task_id') if task_id else cfg.staging_parent
    return parent / f"ist_staging_{safe(module, 'module')}" / safe(autoid, 'autoid')


def stage_case(cfg: GatewayConfig, module: str, autoid: str, data: bytes,
               expected_sha256: str, task_id: str | None = None) -> dict[str, Any]:
    import hashlib

    stg = staging_dir(cfg, module, autoid, task_id)
    stg.mkdir(parents=True, exist_ok=True)
    final = stg / "case.xlsx"
    tmp = stg / f".case.xlsx.{os.getpid()}.tmp"
    with open(tmp, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(tmp, 0o444)
    os.replace(tmp, final)
    for name in ("test_xlsx.py", "excel_contract.json"):
        target = cfg.apv_src / "lib" / name
        link = stg / name
        if link.is_symlink() or link.exists():
            link.unlink()
        if target.exists():
            link.symlink_to(os.path.relpath(target, stg))
    remote = hashlib.sha256(final.read_bytes()).hexdigest()
    if remote != expected_sha256:
        raise FrameworkError("staged workbook sha does not match the frozen upload; not running")
    return {"staging_dir": str(stg), "xlsx": str(final), "bytes": final.stat().st_size,
            "sha256": remote}


# ── Build install: InfoTest upgrade test cases ──────────────────────────────
# InfoTest upgrades are ordinary test cases smoke_test/system/upgrade/99999999{0,1,2}.py, one per device
# (device 0 in conf uses 999999990, and so on): the image name comes from env var test_build; if show version
# already matches the target it skips, otherwise downloads the image if missing on server231, runs system update,
# waits for reboot, and checks show version. The gateway copies the framework files byte-for-byte into this task's
# staging directory without modifying them, so the report directory carries the task id and ownership is unique.
# Results are read from the result database and report directory like workbook runs.
INSTALL_DIR = "ist_install"
INSTALL_REQUEST = "install.json"
# The case's cleanup step removes old *.click and *.array images, so those are the image files it handles.
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.(?:click|array)\Z")


def image_version(image: str) -> str | None:
    """The target version InfoTest's upgrade case derives from the image name (999999990.py): the text after the first
    '-' up to the last '.', with '_' written as '.'."""
    if not _IMAGE_RE.match(image):
        return None
    match = re.search(r"-(.+)\.", image)
    return match.group(1).replace("_", ".") if match else None


def install_dir(cfg: GatewayConfig, task_id: str) -> Path:
    return cfg.staging_parent / safe(task_id, "task_id") / INSTALL_DIR


def upgrade_inventory(cfg: GatewayConfig) -> tuple[list[tuple[str, Path]], list[dict[str, Any]]]:
    """Check the actual positional mapping without opening sessions, staging a task or calling a device."""
    conf = read_conf(cfg)
    addresses = device_ips(conf)
    names = device_names(conf)
    count = len(addresses)
    selected = cfg.upgrade_cases[:count]
    checks: list[dict[str, Any]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, **({} if ok else {"error": detail})})

    try:
        device_credentials(conf, cfg.build, cfg.device_section)
    except FrameworkError as exc:
        record("device_section", False, str(exc))
    else:
        record("device_section", True, "")

    raw = conf.get("comm", "ssh_ips", fallback="")
    record("device_addresses", count > 0 and len(raw.split(",")) == count == len(set(addresses)),
           "upgrade needs a distinct, nonempty address for each device")
    if conf.has_option("comm", "marks"):
        tail = conf.get("comm", "marks").split("%%", 1)[-1]
        record("device_names", len(tail.split(",")) == len(names) == count == len(set(names)),
               f"the conf has {count} address(es) and {len(names)} device name(s); marks must name each device once, in order")
    record("upgrade_cases", len(selected) == count == len(set(selected)),
           f"the conf lists {count} device(s); declare a distinct upgrade case for each device")
    try:
        cases = upgrade_case_files(cfg, count)
    except FrameworkError as exc:
        record("upgrade_files", False, str(exc))
        cases = []
    else:
        record("upgrade_files", True, "")
    if cfg.recovery:
        import hashlib
        actual = tuple(hashlib.sha256(path.read_bytes()).hexdigest() for _, path in cases)
        record("recovery_scripts", len(names) == count and actual == cfg.recovery.scripts,
               "recovery requires named devices and matching scripts in device order")
    return cases, checks


def upgrade_case_files(cfg: GatewayConfig, count: int) -> list[tuple[str, Path]]:
    """The framework's upgrade case of each of the first `count` conf devices, as declared in the gateway config."""
    if count < 1 or count > len(cfg.upgrade_cases):
        raise FrameworkError(f"the conf lists {count} device(s) but the gateway config declares upgrade cases for "
                             f"{len(cfg.upgrade_cases)}; declare upgrade.cases for every conf device")
    root = (cfg.apv_src / "smoke_test").resolve()
    out = []
    for case in cfg.upgrade_cases[:count]:
        path = cfg.apv_src / "smoke_test" / cfg.upgrade_dir / f"{safe(case, 'upgrade case')}.py"
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
            raise FrameworkError(f"upgrade case {case} is not a regular file under the framework's smoke_test/{cfg.upgrade_dir}")
        out.append((case, path))
    return out


def stage_install(cfg: GatewayConfig, task_id: str, data: bytes, expected_sha256: str,
                  cases: list[tuple[str, Path]]) -> dict[str, Any]:
    import hashlib

    stg = install_dir(cfg, task_id)
    stg.mkdir(parents=True, exist_ok=True)
    copied = [(stg / INSTALL_REQUEST, data)] + [(stg / source.name, source.read_bytes()) for _, source in cases]
    if cfg.recovery and tuple(hashlib.sha256(content).hexdigest() for _, content in copied[1:]) != cfg.recovery.scripts:
        raise FrameworkError("the recovery scripts changed after the inventory check")
    for target, content in copied:
        tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
        with open(tmp, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, 0o444)
        os.replace(tmp, target)
    if hashlib.sha256((stg / INSTALL_REQUEST).read_bytes()).hexdigest() != expected_sha256:
        raise FrameworkError("staged install request sha does not match the frozen upload; not running")
    return {"staging_dir": str(stg), "bytes": len(data), "sha256": expected_sha256,
            "cases": [{"case_id": case, "sha256": hashlib.sha256((stg / source.name).read_bytes()).hexdigest()}
                      for case, source in cases]}


def is_install_staging(cfg: GatewayConfig, staging: str) -> bool:
    try:
        relative = Path(staging).relative_to(cfg.staging_parent)
    except ValueError:
        return False
    return len(relative.parts) == 2 and relative.parts[0].startswith("cex_") and relative.parts[1] == INSTALL_DIR


def install_request(staging: str) -> dict[str, Any]:
    try:
        return json.loads((Path(staging) / INSTALL_REQUEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


# Files per task under <state>/tasks/ (shared table used by cexg gc)
TASK_FILES = (("runner", ".sh"), ("log", ".log"), ("status", ".status.json"), ("junit", ".xml"),
              ("start", ".started"), ("alive", ".alive"), ("process", ".runner.json"), ("stage", ".stage.json"),
              ("stage_progress", ".stage.progress"), ("pypid", ".pypid"), ("traceback", ".traceback.txt"),
              ("stall_meta", ".stall.json"), ("stop", ".stop.json"))


def task_paths(cfg: GatewayConfig, task_id: str) -> dict[str, Path]:
    root = cfg.state_dir / "tasks"
    root.mkdir(parents=True, exist_ok=True)
    return {name: root / f"{task_id}{suffix}" for name, suffix in TASK_FILES}


def _finite_step_floor(value: Any, floor: float = DEFAULT_STEP_TIMEOUT_S) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return float(floor)
    if not math.isfinite(num) or num <= 0:
        return float(floor)
    return max(float(floor), num)


def write_stall_meta(cfg: GatewayConfig, task_id: str, staging_dir_path: str,
                     case_ids: list[str] | tuple[str, ...] = (),
                     max_declared_step_s: float = 0.0,
                     case_steps: tuple[tuple[str, tuple[tuple[int, int | None, str], ...]], ...] = ()) -> None:
    step_floor = _finite_step_floor(max_declared_step_s, DEFAULT_STEP_TIMEOUT_S)
    steps_map = {
        cid: [{"row": int(r), "stmt": s, "desc": str(d)} for r, s, d in rows]
        for cid, rows in case_steps
    }
    _write_json(task_paths(cfg, task_id)["stall_meta"], {
        "task_id": task_id,
        "staging_dir": str(staging_dir_path),
        "case_ids": list(case_ids),
        "max_declared_step_s": step_floor,
        "case_steps": steps_map,
    })


def launch_run(cfg: GatewayConfig, task_id: str, module: str, autoid: str, build: str,
               bed_lock_fd: int) -> None:
    """Start the executor. The test environment lock fd is inherited by the executor process group; the caller closes its own copy after return."""
    stg = staging_dir(cfg, module, autoid, task_id)
    node = stg / "test_xlsx.py"
    if not node.exists():
        node = stg
    if not task_paths(cfg, task_id)["stall_meta"].is_file():
        write_stall_meta(cfg, task_id, str(stg))
    _launch(cfg, task_id, [node], build, bed_lock_fd)
    start_watchdog(cfg, task_id)


def stage_request(cfg: GatewayConfig, image: str) -> dict[str, Any] | None:
    """The agent request that puts the image on the bed's file server before the upgrade cases look for it, or None when
    the gateway declares no build repository (the cases then download from InfoTest's own image mirror only)."""
    expected = cfg.upgrade_image_sha256.get(image)
    if cfg.upgrade_image_sha256 and not expected:
        raise FrameworkError("the selected image has no registered SHA-256")
    if not cfg.upgrade_image_source:
        return None
    ip = read_conf(cfg).get("env", cfg.upgrade_stage_host, fallback="").split(",")[0].strip()
    if not re.match(r"^[0-9a-fA-F.:]{3,45}\Z", ip):
        raise FrameworkError(f"the framework conf [env] has no address for the image host {cfg.upgrade_stage_host}")
    return {"op": "stage_image", "apv_src": str(cfg.apv_src), "host": cfg.upgrade_stage_host, "ip": ip,
            **({"expected_sha256": expected} if expected else {}),
            "dir": cfg.upgrade_stage_dir, "image": image, "source": cfg.upgrade_image_source,
            "pins": str(cfg.state_dir / "bed_host_key_pins.json")}


def launch_install(cfg: GatewayConfig, task_id: str, cases: list[tuple[str, Path]], image: str, build: str,
                   bed_lock_fd: int, stage: dict[str, Any] | None = None) -> None:
    """Run the staged upgrade cases with test_build naming the image, as InfoTest's scheduler runs them; with a staging
    request (stage_request) the image is first put on the bed's file server."""
    if image_version(image) is None:
        raise FrameworkError("image is not an image file name the upgrade case can derive a version from")
    stg = install_dir(cfg, task_id)
    before: list[str] = []
    if stage is not None:
        paths = task_paths(cfg, task_id)
        request = paths["stage"]
        stage_payload = {**stage, "progress_file": str(paths["stage_progress"])}
        _write_json(request, stage_payload)
        q = shlex.quote
        # A pinned build must pass staging before pytest can run. Preserve the task's final status on failure.
        digest = stage.get("expected_sha256")
        verify = f" --image-sha256 {q(digest)}" if digest else ""
        gate = "&&" if digest else "|| true"
        before = [f"IST_APV_SRC={q(str(cfg.apv_src))} {q(str(cfg.py38))} {q(str(AGENT))}{verify} < {q(str(request))} "
                  f">> {q(str(paths['log']))} 2>&1 {gate}"]
    _write_json(task_paths(cfg, task_id)["stall_meta"], {
        "task_id": task_id,
        "staging_dir": str(stg),
        "case_ids": [case for case, _ in cases],
        "max_declared_step_s": max(float(DEFAULT_STEP_TIMEOUT_S), float(INSTALL_STEP_TIMEOUT_S)),
        "case_steps": {},
    })
    _launch(cfg, task_id, [stg / source.name for _, source in cases], build, bed_lock_fd, {"test_build": image}, before)
    start_watchdog(cfg, task_id)


def _launch(cfg: GatewayConfig, task_id: str, nodes: list[Path], build: str, bed_lock_fd: int,
            env: dict[str, str] | None = None, before: list[str] | None = None) -> None:
    paths = task_paths(cfg, task_id)
    q = shlex.quote
    status_tmp = str(paths["status"]) + ".tmp"
    done_json = ('{"task_id": "%s", "state": "done", "rc": %%d, "finished_at": %%d}' % task_id)
    exports = [
        "export PYTHONUNBUFFERED=1",
        f"export CEXG_PYPID_FILE={q(str(paths['pypid']))}",
        f"export CEXG_TRACEBACK_FILE={q(str(paths['traceback']))}",
        f"export PYTHONPATH={q(str(_WATCHDOG_HOOK_DIR))}${{PYTHONPATH:+:$PYTHONPATH}}",
    ] + [f"export {name}={q(value)}" for name, value in (env or {}).items()]
    script = "\n".join([
        "#!/bin/bash",
        f"printf started > {q(str(paths['start']))} || exit 98",
        f"cd {q(str(cfg.apv_src))} || exit 97",
        *exports,
        *(before or []),
        f"{q(str(cfg.py38))} -m pytest -p cexg_watchdog_hook -s "
        f"{' '.join(q(str(node)) for node in nodes)} --build {q(build)} --junitxml {q(str(paths['junit']))} "
        f">> {q(str(paths['log']))} 2>&1",
        "RC=$?",
        f"printf {q(done_json)} \"$RC\" \"$(date +%s)\" > {q(status_tmp)} && "
        f"mv -f {q(status_tmp)} {q(str(paths['status']))}",
        "",
    ])
    paths["runner"].write_text(script, encoding="utf-8")
    os.chmod(paths["runner"], 0o700)
    # Per-task liveness lock: inherited by the executor process group like the test environment lock; released only once all exit
    alive = os.open(paths["alive"], os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(alive, fcntl.LOCK_EX | fcntl.LOCK_NB)
        running = {"task_id": task_id, "state": "running", "started_at": int(time.time())}
        _write_json(paths["status"], running)
        proc = subprocess.Popen(
            ["bash", str(paths["runner"])], cwd=str(cfg.apv_src), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
            pass_fds=(bed_lock_fd, alive), close_fds=True)
    finally:
        os.close(alive)
    # Session leader of a new session: pgid equals pid; operators stop a run with kill -TERM -<pgid>.
    # Informational only: failing to write it must not orphan a run that has already started.
    try:
        _write_json(paths["process"], {"pid": proc.pid, "pgid": proc.pid,
                                        "started_at": running["started_at"]})
    except OSError:
        pass


def _read_json_optional(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _read_json_required_if_present(path: Path) -> dict[str, Any] | None:
    """Read a JSON object file when present; return None only on ENOENT, raise FrameworkError otherwise."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise FrameworkError(f"state file {path.name} cannot be inspected: {type(exc).__name__}: {exc}") from None
    if stat.S_ISLNK(st.st_mode):
        raise FrameworkError(f"state file {path.name} is a symlink; refusing to read")
    if not stat.S_ISREG(st.st_mode):
        raise FrameworkError(f"state file {path.name} is not a regular file; refusing to read")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise FrameworkError(
            f"state file {path.name} is unreadable or invalid JSON: {type(exc).__name__}: {exc}"
        ) from None
    if not isinstance(data, dict):
        raise FrameworkError(f"state file {path.name} must contain a JSON object, got {type(data).__name__}")
    return data


def read_stop(cfg: GatewayConfig, task_id: str) -> dict[str, Any] | None:
    return _read_json_optional(task_paths(cfg, task_id)["stop"])


def _candidate_report_dirs(cfg: GatewayConfig, staging_dir_str: str) -> list[Path]:
    """All report directories matching this task's staging path (even when ambiguous or still initializing)."""
    if not staging_dir_str:
        return []
    try:
        relative = Path(staging_dir_str).relative_to(cfg.staging_parent)
    except ValueError:
        return []
    report_root = cfg.apv_src / "report"
    if not report_root.is_dir():
        return []
    if is_install_staging(cfg, staging_dir_str):
        candidates = list(report_root.glob("*/*/" + relative.as_posix()))
    elif len(relative.parts) == 3 and relative.parts[0].startswith("cex_"):
        candidates = list(report_root.glob("*/*/" + relative.as_posix() + "/test_xlsx/case.xlsx"))
        if not candidates:
            candidates = list(report_root.glob("*/*/" + relative.parts[0]))
    else:
        return []
    resolved_root = report_root.resolve()
    out: list[Path] = []
    for p in sorted(candidates):
        try:
            if p.is_dir() and p.resolve().is_relative_to(resolved_root):
                out.append(p)
        except OSError:
            continue
    return out


def _task_activity_fingerprint(cfg: GatewayConfig, task_id: str, staging_dir_str: str) -> tuple[tuple[str, int, int], ...]:
    """Stat fingerprint strictly of this task's own log/junit/staging/report/session files."""
    paths = task_paths(cfg, task_id)
    watched: list[Path] = [
        paths["log"], paths["start"], paths["junit"], paths["pypid"],
        paths["stage"], paths["stage_progress"],
    ]
    base = delivery_report_base(cfg, staging_dir_str) if staging_dir_str else None
    report_dirs = [base] if (base is not None and base.is_dir()) else _candidate_report_dirs(cfg, staging_dir_str)
    for rdir in report_dirs:
        for root, _, files in os.walk(rdir):
            for fname in files:
                watched.append(Path(root) / fname)
    items: list[tuple[str, int, int]] = []
    seen: set[str] = set()
    for p in watched:
        key = str(p)
        if key in seen:
            continue
        seen.add(key)
        try:
            st = p.stat()
            items.append((key, st.st_size, st.st_mtime_ns))
        except OSError:
            continue
    items.sort()
    return tuple(items)


def _locate_active_position(cfg: GatewayConfig, task_id: str, meta: dict[str, Any]) -> dict[str, Any]:
    """Determine active case_id, unambiguous physical Excel row (or None), phase, and verbatim last log tail + path."""
    paths = task_paths(cfg, task_id)
    staging = str(meta.get("staging_dir") or "")
    case_ids = list(meta.get("case_ids") or [])
    case_steps = meta.get("case_steps") if isinstance(meta.get("case_steps"), dict) else {}
    base = delivery_report_base(cfg, staging) if staging else None

    active_cid: str | None = None
    active_log = ""
    active_log_path: Path | None = None
    any_closed = False
    if base is not None and base.is_dir():
        for cid in case_ids:
            log_path = base / cid / f"{cid}.txt"
            if not log_path.is_file():
                continue
            try:
                text = read_verbatim(log_path)
            except OSError:
                continue
            if f"end case: {cid}" in text:
                any_closed = True
                continue
            active_cid = cid
            active_log = text
            active_log_path = log_path

    if active_cid is not None:
        matched_row: int | None = None
        last_step_match = None
        for line in active_log.splitlines():
            m = _STEP_LOG_RE.search(line)
            if m:
                last_step_match = (int(m.group(1)), m.group(2).strip())
        if last_step_match is not None:
            logged_num, logged_desc = last_step_match
            steps = case_steps.get(active_cid) or []
            if logged_desc:
                exact_both = [
                    s["row"] for s in steps
                    if s.get("desc") == logged_desc and s.get("stmt") == logged_num
                ]
                exact_desc = [s["row"] for s in steps if s.get("desc") == logged_desc]
                if len(exact_both) == 1 and len(exact_desc) == 1:
                    matched_row = int(exact_both[0])
                elif len(exact_desc) == 1:
                    matched_row = int(exact_desc[0])
        tail = "\n".join(active_log.splitlines()[-20:])
        return {
            "case_id": active_cid, "row": matched_row, "phase": "case_step",
            "last_log_tail": tail,
            "last_log_path": str(active_log_path) if active_log_path is not None else str(paths["log"]),
        }

    try:
        runner_tail = "\n".join(read_verbatim(paths["log"]).splitlines()[-20:])
    except OSError:
        runner_tail = ""
    phase = "between_cases" if any_closed else "startup"
    return {
        "case_id": None, "row": None, "phase": phase,
        "last_log_tail": runner_tail,
        "last_log_path": str(paths["log"]),
    }


def _dump_python_stack(paths: dict[str, Path], expected_pgid: int | None = None, wait_s: float = 2.0) -> str | None:
    """Send SIGUSR1 to pytest Python PID only after verifying it belongs to expected_pgid; return path only if non-empty."""
    if expected_pgid is None or isinstance(expected_pgid, bool) or expected_pgid <= 0:
        return None
    try:
        pypid = int(paths["pypid"].read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    if pypid <= 0:
        return None
    try:
        if os.getpgid(pypid) != expected_pgid:
            return None
    except OSError:
        return None
    tb_path = paths["traceback"]
    try:
        os.kill(pypid, signal.SIGUSR1)
    except OSError:
        return None
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        try:
            if tb_path.is_file() and tb_path.stat().st_size > 0:
                return str(tb_path)
        except OSError:
            pass
        time.sleep(0.05)
    try:
        if tb_path.is_file() and tb_path.stat().st_size > 0:
            return str(tb_path)
    except OSError:
        pass
    return None


def _terminate_task_group(cfg: GatewayConfig, task_id: str, pgid: int | None) -> tuple[int, bool]:
    """Terminate the task process group (SIGTERM -> SIGKILL fallback) and verify .alive is actually released."""
    if pgid is None or isinstance(pgid, bool) or pgid <= 0:
        return 143, runner_gone(cfg, task_id)
    rc = 143
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return rc, runner_gone(cfg, task_id)
    except OSError:
        pass
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if runner_gone(cfg, task_id):
            return rc, True
        time.sleep(0.05)
    rc = 137
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        pass
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if runner_gone(cfg, task_id):
            return rc, True
        time.sleep(0.05)
    return rc, runner_gone(cfg, task_id)


def _stop_running_task(cfg: GatewayConfig, task_id: str, stop_info: dict[str, Any], *,
                       dump_stack: bool = False) -> tuple[dict[str, Any] | None, str]:
    """Atomically stop a still-running task, re-checking completion after stack dump and verifying termination."""
    paths = task_paths(cfg, task_id)
    with _STOP_LOCK:
        cur = task_state(cfg, task_id)
        if cur.get("state") != "running":
            return None, "not_running"
        proc_info = _read_json_optional(paths["process"])
        pgid: int | None = None
        if proc_info and type(proc_info.get("pgid")) is int and int(proc_info["pgid"]) > 0:
            pgid = int(proc_info["pgid"])
        info = dict(stop_info)
        if dump_stack:
            tb_path = _dump_python_stack(paths, expected_pgid=pgid)
            info["traceback_path"] = tb_path
            # Re-check after waiting for traceback: if the runner finished cleanly on its own, do NOT overwrite with stop.json.
            after_dump = _load_status(paths["status"])
            if after_dump.get("state") == "done":
                return None, "finished_during_dump"
        if pgid is None and not runner_gone(cfg, task_id):
            return None, "unknown_pgid_still_alive"
        rc, gone = _terminate_task_group(cfg, task_id, pgid)
        final_st = _load_status(paths["status"])
        if final_st.get("state") == "done":
            return None, "finished_before_kill"
        if not gone:
            return None, "still_alive_after_sigkill"
        info["rc"] = rc
        _write_json(paths["stop"], info)
        _write_json(paths["status"], {
            "task_id": task_id,
            "state": "done",
            "rc": rc,
            "finished_at": int(time.time()),
        })
        return info, "stopped"


def cancel_task(cfg: GatewayConfig, task: dict[str, Any], *, cancelled_by: str, reason: str = "") -> dict[str, Any]:
    """Explicitly cancel a running task, recording who cancelled it and when."""
    task_id = task["task_id"]
    cur = task_state(cfg, task_id)
    if cur.get("state") != "running":
        raise FrameworkError(f"task {task_id} is not running (state={cur.get('state', 'unknown')})")
    key = (str(cfg.state_dir.resolve()), task_id)
    with _WATCHDOG_LOCK:
        ev = _WATCHDOGS.get(key)
        if ev is not None:
            ev.set()
    meta = _read_json_optional(task_paths(cfg, task_id)["stall_meta"]) or {
        "staging_dir": task.get("staging_dir", ""),
        "case_ids": task.get("case_ids", []),
        "case_steps": {},
    }
    pos = _locate_active_position(cfg, task_id, meta)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    stop_info: dict[str, Any] = {
        "reason": "cancelled",
        "cancelled_by": cancelled_by,
        "cancelled_at": now_iso,
        **({"note": reason} if reason else {}),
        **pos,
    }
    written, outcome = _stop_running_task(cfg, task_id, stop_info, dump_stack=False)
    if written is None:
        if outcome == "unknown_pgid_still_alive":
            raise FrameworkError(f"cannot cancel task {task_id}: runner process group id is unknown while runner is still alive")
        if outcome == "still_alive_after_sigkill":
            raise FrameworkError(f"cannot confirm cancellation of task {task_id}: runner process group still holds .alive after SIGKILL")
        st_now = task_state(cfg, task_id).get("state", "unknown")
        raise FrameworkError(f"task {task_id} finished before cancellation took effect (state={st_now})")
    return written


def _watchdog_loop(cfg: GatewayConfig, task_id: str, stop_event: threading.Event) -> None:
    key = (str(cfg.state_dir.resolve()), task_id)
    paths = task_paths(cfg, task_id)
    meta = _read_json_optional(paths["stall_meta"]) or {}
    staging = str(meta.get("staging_dir") or "")
    max_step_s = _finite_step_floor(meta.get("max_declared_step_s"), DEFAULT_STEP_TIMEOUT_S)
    last_fp = _task_activity_fingerprint(cfg, task_id, staging)
    last_active = time.monotonic()
    try:
        while not stop_event.is_set():
            poll_s = max(0.05, float(WATCHDOG_POLL_S))
            if stop_event.wait(poll_s):
                return
            st = task_state(cfg, task_id)
            if st.get("state") != "running":
                return
            fp = _task_activity_fingerprint(cfg, task_id, staging)
            now = time.monotonic()
            if fp != last_fp:
                last_fp = fp
                last_active = now
                continue
            margin_s = float(STALL_MARGIN_S)
            threshold_s = max_step_s + margin_s
            silent_s = now - last_active
            if silent_s >= threshold_s:
                pos = _locate_active_position(cfg, task_id, meta)
                stop_info: dict[str, Any] = {
                    "reason": "stall",
                    "stopped_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "max_declared_step_s": round(max_step_s, 3),
                    "margin_s": round(margin_s, 3),
                    "silent_seconds": round(silent_s, 3),
                    **pos,
                }
                _stop_running_task(cfg, task_id, stop_info, dump_stack=True)
                return
    finally:
        with _WATCHDOG_LOCK:
            if _WATCHDOGS.get(key) is stop_event:
                _WATCHDOGS.pop(key, None)


def start_watchdog(cfg: GatewayConfig, task_id: str) -> None:
    key = (str(cfg.state_dir.resolve()), task_id)
    with _WATCHDOG_LOCK:
        if key in _WATCHDOGS:
            return
        stop_event = threading.Event()
        _WATCHDOGS[key] = stop_event
    t = threading.Thread(target=_watchdog_loop, args=(cfg, task_id, stop_event),
                         name=f"cexg-watchdog-{task_id}", daemon=True)
    t.start()


def reattach_watchdogs(cfg: GatewayConfig) -> None:
    """Re-attach stall watchdogs to any tasks still running after a gateway restart."""
    tasks_dir = cfg.state_dir / "tasks"
    if not tasks_dir.is_dir():
        return
    for meta_path in sorted(tasks_dir.glob("*.stall.json")):
        task_id = meta_path.name[:-len(".stall.json")]
        if task_state(cfg, task_id).get("state") == "running":
            start_watchdog(cfg, task_id)


def _write_json(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, path)


def _load_status(path: Path) -> dict[str, Any]:
    try:
        status = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"state": "unknown"}
    return status if isinstance(status, dict) else {"state": "unknown"}


def runner_gone(cfg: GatewayConfig, task_id: str) -> bool:
    """Whether the executor process group has fully exited: acquiring the .alive lock means nothing still holds it.
    Tasks started before the upgrade have no .alive file, so treat them as still running."""
    try:
        fd = os.open(task_paths(cfg, task_id)["alive"], os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    finally:
        os.close(fd)
    return True


def task_state(cfg: GatewayConfig, task_id: str) -> dict[str, Any]:
    """Read status file; if it says running while the executor process group has exited, report lost (rc is None)."""
    paths = task_paths(cfg, task_id)
    status = _load_status(paths["status"])
    if status.get("state") == "running" and runner_gone(cfg, task_id):
        # Synchronize with any in-flight _stop_running_task (stall watchdog or case_cancel)
        # so releasing .alive before status=done is written can never be misread as "lost".
        with _STOP_LOCK:
            status = _load_status(paths["status"])
            if status.get("state") == "running":
                stop = _read_json_optional(paths["stop"])
                if stop is not None:
                    status.update(state="done", rc=stop.get("rc", 143))
                else:
                    status.update(state="lost", rc=None)
    return status


def read_status(cfg: GatewayConfig, task_id: str) -> dict[str, Any]:
    paths = task_paths(cfg, task_id)
    status = task_state(cfg, task_id)
    try:
        status["log_tail"] = read_verbatim(paths["log"])
    except OSError as exc:
        status["log_tail"] = ""
        status["log_error"] = f"{type(exc).__name__}: {exc}"
    return status


def _report_bases(cfg: GatewayConfig, module: str, autoid: str) -> list[Path]:
    """Report directories from past runs of this staging directory, newest first."""
    pattern = f"report/*/*/ist_staging_{safe(module, 'module')}/{safe(autoid, 'autoid')}" \
              "/test_xlsx/case.xlsx"
    return sorted(cfg.apv_src.glob(pattern), key=lambda p: p.stat().st_mtime, reverse=True)


def delivery_report_lookup(cfg: GatewayConfig, staging: str) -> dict[str, Any]:
    try:
        relative = Path(staging).relative_to(cfg.staging_parent)
    except ValueError:
        return {'base': None, 'reason': 'outside_staging_root'}
    if is_install_staging(cfg, staging):
        # The framework mirrors <task_id>/ist_install under report/<session>/<module>/, one directory per case.
        bases = sorted(path for path in (cfg.apv_src / 'report').glob('*/*/' + relative.as_posix()) if path.is_dir())
    elif len(relative.parts) != 3 or not relative.parts[0].startswith('cex_'):
        return {'base': None, 'reason': 'legacy_layout'}
    else:
        bases = sorted((cfg.apv_src / 'report').glob('*/*/' + relative.as_posix() + '/test_xlsx/case.xlsx'))
    if not bases:
        return {'base': None, 'reason': 'no_report'}
    if len(bases) != 1:
        return {'base': None, 'reason': 'ambiguous_reports'}
    base = bases[0]
    if not base.resolve().is_relative_to((cfg.apv_src / 'report').resolve()):
        return {'base': None, 'reason': 'outside_report_root'}
    return {'base': base, 'reason': None}


def delivery_report_base(cfg: GatewayConfig, staging: str) -> Path | None:
    return delivery_report_lookup(cfg, staging)['base']


def delivery_logs(base: Path, max_chars: int | None = None):
    out = {}
    for case_dir in sorted(base.iterdir()):
        log = case_dir / (case_dir.name + '.txt')
        if case_dir.is_dir() and log.is_file():
            try:
                raw = read_verbatim(log)
            except OSError as exc:
                out[case_dir.name] = {'stale': False, 'log': '', 'log_error': f'{type(exc).__name__}: {exc}'}
                continue
            entry: dict[str, Any] = {'stale': False, 'log': tail_lines(raw, max_chars)}
            if max_chars is not None and len(raw) > max_chars:
                entry['log_truncated'] = True
            out[case_dir.name] = entry
    return out


def report_run_dir(cfg: GatewayConfig, module: str, autoid: str, min_epoch: float,
                   max_epoch: float | None = None) -> str | None:
    """Framework report directory name (report/<name>/...) for this task's run; excludes runs before delivery or after completion."""
    for base in _report_bases(cfg, module, autoid):
        mtime = base.stat().st_mtime
        if max_epoch is not None and mtime > max_epoch:
            continue
        if mtime < min_epoch:
            return None
        return base.relative_to(cfg.apv_src / "report").parts[0]
    return None


def run_report_base(cfg: GatewayConfig, module: str, autoid: str, run_dir: str) -> Path | None:
    """case.xlsx directory (one subdirectory per test case) under this run's report directory; None if absent."""
    root = cfg.apv_src / "report"
    for base in _report_bases(cfg, module, autoid):
        if base.relative_to(root).parts[0] == run_dir:
            return base
    return None


# The framework writes one structured marker with Python repr fields on a read deadline.
_REPR_STRING = r"""(?:'(?:[^'\\\r\n]|\\.)*'|"(?:[^"\\\r\n]|\\.)*")"""
_READ_TIMEOUT = re.compile(
    rf"\[IST_READ_UNTIL_TIMEOUT\] expected=(?P<expected>{_REPR_STRING}) "
    rf"timeout=(?P<seconds>\d+(?:\.\d+)?) cmd=(?P<command>{_REPR_STRING}|None)")


def install_read_timeouts(sessions: dict[str, str]) -> list[dict[str, Any]]:
    """Structured observations from the task's own session dumps (sessions stay verbatim). Never verdicts."""
    events = []
    for text in sessions.values():
        for line in text.splitlines():
            match = _READ_TIMEOUT.fullmatch(line)
            if not match:
                continue
            events.append({
                "seconds": float(match["seconds"]),
                "reboot_confirmation": match["expected"] == "'Rebooting'",
                "version_read": match["command"] == "'show version'",
            })
    return events


def case_sessions(base: Path, case_id: str, max_files: int | None = None,
                  max_chars: int | None = None) -> dict[str, str]:
    """The session dumps of this case in this run, verbatim, keeping the line endings the device sent."""
    case_dir = base / safe(case_id, "case_id")
    out: dict[str, str] = {}
    if not case_dir.is_dir():
        return out
    names = sorted(p.name for p in case_dir.iterdir()
                   if p.is_file() and p.suffix == ".txt" and p.name != f"{case_id}.txt"
                   and _SAFE.match(p.name))
    for name in names if max_files is None else names[:max_files]:
        out[name] = tail_lines(read_verbatim(case_dir / name), max_chars)
    return out


def batch_logs(cfg: GatewayConfig, module: str, autoid: str, min_epoch: float,
               max_chars: int | None = None, run_dir: str | None = None) -> dict[str, dict[str, Any]]:
    """Framework logs per test case; mtime earlier than min_epoch is marked stale (left from a prior run).

    When run_dir is given, read only that run's report directory; returns full raw text by default."""
    bases = _report_bases(cfg, module, autoid)
    if run_dir is not None:
        root = cfg.apv_src / "report"
        bases = [b for b in bases if b.relative_to(root).parts[0] == run_dir]
    out: dict[str, dict[str, Any]] = {}
    if not bases:
        return out
    for case_dir in sorted(p for p in bases[0].iterdir() if p.is_dir()):
        log = case_dir / f"{case_dir.name}.txt"
        if not log.is_file():
            continue
        mtime = log.stat().st_mtime
        stale = min_epoch > 0 and 0 < mtime < min_epoch
        text = "" if stale else tail_lines(read_verbatim(log), max_chars)
        out[case_dir.name] = {"mtime": int(mtime), "stale": stale, "log": text}
    return out


def read_who() -> dict[str, Any]:
    """Read the jumphost's `who` output verbatim before staging or probing. Never raises."""
    try:
        proc = subprocess.run(
            ["who"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if proc.returncode != 0:
        return {
            "ok": False,
            "returncode": proc.returncode,
            "output": proc.stdout,
            "stderr": proc.stderr,
            "error": proc.stderr.strip() or f"who exited with status {proc.returncode}",
        }
    return {"ok": True, "output": proc.stdout, **({"stderr": proc.stderr} if proc.stderr else {})}


_SERIAL_RE = re.compile(r"^\s*serial(?:\s+(?:number|no\.?|#))?\s*[:=]\s*([A-Za-z0-9._-]+)\s*$", re.I | re.M)
_SHOW_VERSION_RE = re.compile(r"^(?:show|get)\s+version\b", re.I)


def extract_serial(text: str) -> str | None:
    """Extract a device chassis serial from show version output, or None if unreadable."""
    match = _SERIAL_RE.search(text or "")
    if not match:
        return None
    value = match.group(1).strip()
    return value or None


def _strip_ip(value: str) -> str | None:
    import ipaddress

    text = str(value or "").strip()
    if not text:
        return None
    raw_ip = text.split("/", 1)[0].strip()
    try:
        parsed = ipaddress.ip_address(raw_ip)
    except ValueError:
        return None
    if parsed.is_loopback or parsed.is_link_local:
        return None
    return str(parsed)


def _device_entry_ips(entry: dict[str, Any]) -> list[str]:
    ips: list[str] = []
    for key in ("ipv4", "ipv6"):
        vals = entry.get(key)
        if isinstance(vals, list):
            for val in vals:
                addr = _strip_ip(str(val))
                if addr and addr not in ips:
                    ips.append(addr)
    ifaces = entry.get("interfaces")
    if isinstance(ifaces, dict):
        for iface in ifaces.values():
            if isinstance(iface, dict):
                for val in iface.values():
                    addr = _strip_ip(str(val))
                    if addr and addr not in ips:
                        ips.append(addr)
    return ips


def _match_topology_device(
    devices: Any, device_index: int, primary_ip: str, conf_names: list[str] | tuple[str, ...] | None = None
) -> dict[str, Any] | None:
    if not isinstance(devices, list):
        return None
    want_name = conf_names[device_index].lower() if (conf_names and 0 <= device_index < len(conf_names)) else None
    primary_norm = _strip_ip(primary_ip) or primary_ip.strip()
    for entry in devices:
        if isinstance(entry, dict) and primary_norm in _device_entry_ips(entry):
            return entry
    if want_name:
        for entry in devices:
            if isinstance(entry, dict) and str(entry.get("name") or "").strip().lower() == want_name:
                return entry
    return None


def _topology_devices(raw: dict[str, Any], path_name: str) -> list[Any]:
    if "topology" in raw:
        topo = raw["topology"]
        if not isinstance(topo, dict):
            raise FrameworkError(f"state file {path_name} field 'topology' must be a JSON object")
    else:
        topo = raw
    devices = topo.get("devices")
    if devices is None:
        return []
    if not isinstance(devices, list):
        raise FrameworkError(f"state file {path_name} field 'devices' must be a JSON array")
    return devices


def device_candidate_ips(
    cfg: GatewayConfig,
    device_index: int,
    primary_ip: str,
    conf_names: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Return all registered interface addresses for this seat: primary first, then backup ports from bed_topology.json."""
    out = [primary_ip]
    raw = _read_json_required_if_present(cfg.state_dir / "bed_topology.json")
    if not raw:
        return out
    entry = _match_topology_device(_topology_devices(raw, "bed_topology.json"), device_index, primary_ip, conf_names)
    if entry is None:
        return out
    for addr in _device_entry_ips(entry):
        if addr not in out:
            out.append(addr)
    return out


def read_device_serial(
    cfg: GatewayConfig,
    device_index: int,
    primary_ip: str,
    conf_names: list[str] | tuple[str, ...] | None = None,
) -> str | None:
    """Read this seat's known serial from device-serials.json, bed_topology.json, or hub-contract.json."""
    idx_key = str(device_index)
    seat_key = f"APV_{device_index}"
    serials = _read_json_required_if_present(cfg.state_dir / "device-serials.json")
    if serials is not None:
        by_ip = serials.get("by_ip")
        if by_ip is not None and not isinstance(by_ip, dict):
            raise FrameworkError("state file device-serials.json field 'by_ip' must be a JSON object")
        if isinstance(by_ip, dict) and isinstance(by_ip.get(primary_ip), str) and by_ip[primary_ip].strip():
            return by_ip[primary_ip].strip()
        by_index = serials.get("by_index")
        if by_index is not None and not isinstance(by_index, dict):
            raise FrameworkError("state file device-serials.json field 'by_index' must be a JSON object")
        if isinstance(by_index, dict) and isinstance(by_index.get(idx_key), str) and by_index[idx_key].strip():
            return by_index[idx_key].strip()
        for key in (primary_ip, seat_key, idx_key):
            val = serials.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
            if isinstance(val, dict) and isinstance(val.get("serial"), str) and val["serial"].strip():
                return val["serial"].strip()
    topo_raw = _read_json_required_if_present(cfg.state_dir / "bed_topology.json")
    if topo_raw is not None:
        entry = _match_topology_device(
            _topology_devices(topo_raw, "bed_topology.json"), device_index, primary_ip, conf_names
        )
        if entry and isinstance(entry.get("serial"), str) and entry["serial"].strip():
            return entry["serial"].strip()
    contract = _read_json_optional(cfg.state_dir / "hub-contract.json")
    if contract:
        runtime = contract.get("runtime") if isinstance(contract.get("runtime"), dict) else {}
        block = runtime.get("block_model") if isinstance(runtime.get("block_model"), dict) else {}
        for mapping in (block.get("device_serials"), contract.get("device_serials")):
            if isinstance(mapping, dict):
                for key in (primary_ip, seat_key, idx_key):
                    val = mapping.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
    return None


def save_device_serial(cfg: GatewayConfig, device_index: int, primary_ip: str, serial: str) -> None:
    """Persist a seat's verified serial number read from its primary address, preserving existing schema keys."""
    clean = str(serial or "").strip()
    if not clean:
        return
    path = cfg.state_dir / "device-serials.json"
    lock_path = cfg.state_dir / ".device-serials.lock"
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        lock_fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        msg = f"failed to lock {lock_path.name} before saving device serial: {type(exc).__name__}: {exc}"
        print(msg, file=sys.stderr)
        raise FrameworkError(msg) from None
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        existing = _read_json_required_if_present(path)
        merged: dict[str, Any] = dict(existing) if existing is not None else {}
        raw_by_ip = merged.get("by_ip")
        if raw_by_ip is not None and not isinstance(raw_by_ip, dict):
            raise FrameworkError(f"state file {path.name} field 'by_ip' must be a JSON object")
        raw_by_index = merged.get("by_index")
        if raw_by_index is not None and not isinstance(raw_by_index, dict):
            raise FrameworkError(f"state file {path.name} field 'by_index' must be a JSON object")
        by_ip = dict(raw_by_ip) if isinstance(raw_by_ip, dict) else {}
        by_index = dict(raw_by_index) if isinstance(raw_by_index, dict) else {}
        by_ip[primary_ip] = clean
        by_index[str(device_index)] = clean
        merged["by_ip"] = by_ip
        merged["by_index"] = by_index
        merged[f"APV_{device_index}"] = clean
        _write_json(path, merged)
    except FrameworkError as exc:
        print(f"refusing to overwrite {path.name}: {exc}", file=sys.stderr)
        raise
    except OSError as exc:
        msg = f"failed to write {path.name}: {type(exc).__name__}: {exc}"
        print(msg, file=sys.stderr)
        raise FrameworkError(msg) from None
    finally:
        os.close(lock_fd)


# ── py38 agent ───────────────────────────────────────────────────────────────
def agent_call(cfg: GatewayConfig, request: dict[str, Any], timeout: float | None = 120) -> dict[str, Any]:
    """Run jumphost_agent in the framework's py38; request (with credentials) goes on stdin and result is the last JSON line."""
    try:
        proc = subprocess.run(
            [str(cfg.py38), str(AGENT)], input=json.dumps(request), capture_output=True,
            text=True, timeout=timeout, cwd=str(cfg.apv_src),
            env={**os.environ, "IST_APV_SRC": str(cfg.apv_src)})
    except subprocess.TimeoutExpired:
        return {"error": f"agent timed out after {timeout}s"}
    except OSError as exc:
        return {"error": f"agent could not start: {type(exc).__name__}"}
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                break
    return {"error": "agent returned no JSON", "stderr": proc.stderr}


def query_results(cfg: GatewayConfig, build: str, case_ids: list[str], *,
                  run_dir: str, report_path: str | None = None) -> dict[str, Any]:
    """The result database stores rows by (build table, case_id), so a case may have multiple rows (other environments or prior runs); keep only rows under this run's report directory."""
    parser = read_conf(cfg)
    request: dict[str, Any] = {"op": "results", "mysql_ip": mysql_ip(parser), "build": build,
                               "case_ids": list(case_ids), "apv_src": str(cfg.apv_src),
                               "run_dir": run_dir, "report_path": report_path}
    if cfg.mysql_password_file:
        request.update({"mysql_password": cfg.mysql_password_file.read_text(encoding="utf-8").strip(),
                        "mysql_user": cfg.mysql_user, "mysql_db": cfg.mysql_db})
    return agent_call(cfg, request)


def bed_hosts(cfg: GatewayConfig, hosts: dict[str, str]) -> dict[str, Any]:
    """Have the agent log into each conf [env] host to read interface addresses; host keys are pinned in the gateway state directory."""
    out = agent_call(cfg, {"op": "hosts", "hosts": dict(hosts), "apv_src": str(cfg.apv_src),
                           "pins": str(cfg.state_dir / "bed_host_key_pins.json")}, timeout=240)
    if "error" in out:
        raise FrameworkError(f"host probe failed: {out['error']}")
    return out.get("hosts") or {}


def _file_frame(command: str, reply: dict[str, Any]) -> dict[str, Any] | None:
    """Accept a complete byte frame only. Terminal text is not a file digest."""
    import base64
    import hashlib
    match = re.fullmatch(r'curl "file://(/[A-Za-z0-9_./-]+)"', command)
    if (not match or reply.get("command") != command or not reply.get("reached_device") or
            any(reply.get(k) for k in ("error", "truncated", "syntax_error", "authentication_failed"))):
        return None
    try:
        raw = base64.b64decode(reply["raw_output_base64"], validate=True)
    except (KeyError, TypeError, ValueError):
        return None
    # Only a payload with an unambiguous boundary can be compared. Discard terminal
    # translations instead of reconstructing missing bytes or trimming whitespace.
    frame = re.fullmatch(re.escape(command.encode("ascii")) + rb"\r?\n([^\x00\r\x1b]+?)\r\n[A-Za-z0-9_.-]+#[ \t]*", raw)
    if not frame or frame[1].startswith(b"curl: ("):
        return None
    return {"path": match[1], "bytes": len(frame[1]), "sha256": hashlib.sha256(frame[1]).hexdigest()}


# The bed hosts that have a device_index, in the order their indexes follow the devices: the first host's index is
# the number of devices, so a device never changes its index (two devices: hosts 2-9; three devices: hosts 3-10).
# The names are the keys of the framework conf's [env] section. A host the conf declares beyond these has a name and
# no index.
BED_HOST_ORDER: tuple[str, ...] = (
    "clientc", "clientd", "cliente", "routera", "routerb", "server213", "server231", "server232",
)


def host_seats(device_count: int) -> dict[int, str]:
    """The device_index of each host of BED_HOST_ORDER on a bed with this many devices."""
    return {device_count + position: name for position, name in enumerate(BED_HOST_ORDER)}


def declared_hosts(parser: configparser.ConfigParser) -> list[str]:
    """The hosts the framework conf's [env] section declares with an address: those of BED_HOST_ORDER in its order,
    then the others in conf order. [env] is also where bed_topology finds the hosts it logs into."""
    if not parser.has_section("env"):
        return []
    named = [name for name, value in parser.items("env") if value.strip()]
    return [name for name in BED_HOST_ORDER if name in named] + [name for name in named if name not in BED_HOST_ORDER]


def host_listing(parser: configparser.ConfigParser, device_count: int) -> list[dict[str, Any]]:
    """The declared hosts as env_prepare reports them: the name, and the device_index it has on this bed unless it is
    outside BED_HOST_ORDER."""
    seat_of = {name: index for index, name in host_seats(device_count).items()}
    return [{"device_index": seat_of[name], "name": name} if name in seat_of else {"name": name}
            for name in declared_hosts(parser)]


def host_probe(cfg: GatewayConfig, command: str, host_key: str, device_index: int | None = None) -> dict[str, Any]:
    """Run one read-only Linux line on a bed host through the agent, with the host key pinned.

    Returns verbatim output without truncation or redaction. The caller has already checked the line against
    its read-only allow-list and resolved the host; the agent logs in with the framework's own host credentials."""
    parser = read_conf(cfg)
    declared = declared_hosts(parser)
    if host_key not in declared:
        seat = "" if device_index is None else f" (device_index {device_index})"
        raise FrameworkError(f"host {host_key!r}{seat} is not in framework conf [env]; "
                             f"the conf declares: {', '.join(declared) if declared else 'no hosts'}")
    ip = parser.get("env", host_key).strip()
    reply = agent_call(cfg, {"op": "host_probe", "host": host_key, "ip": ip, "command": command,
                             "apv_src": str(cfg.apv_src),
                             "pins": str(cfg.state_dir / "bed_host_key_pins.json")}, timeout=None)
    text_fields = ("command", "host", "output", "stdout", "note", "error", "stderr")
    flag_fields = ("reached_device", "truncated")
    valid = isinstance(reply, dict) and ('output' in reply or 'error' in reply) and all(
        key not in reply or isinstance(reply[key], str) for key in text_fields
    ) and all(key not in reply or isinstance(reply[key], bool) for key in flag_fields) and (
        "exit_code" not in reply
        or reply["exit_code"] is None
        or (isinstance(reply["exit_code"], int) and not isinstance(reply["exit_code"], bool))
    )
    if not valid:
        return {"error": "agent returned malformed host probe fields", "reached_device": False}
    result = {key: reply[key] for key in text_fields if key in reply}
    result.update({key: reply[key] for key in flag_fields if key in reply})
    if "exit_code" in reply:
        result["exit_code"] = reply["exit_code"]
    result["reached_device"] = result.get("reached_device") is True
    return result


def _probe_single_address(
    cfg: GatewayConfig,
    ip: str,
    command: str,
    creds: dict[str, str],
    device_index: int,
    *,
    expected_serial: str | None = None,
) -> dict[str, Any]:
    import uuid

    # Preserve the device fact even if the proxy loses its JSON reply after login.
    marker = cfg.state_dir / ('probe-' + uuid.uuid4().hex + '.login')
    apv_src = getattr(cfg, "apv_src", None)
    trust = ({"device_key": str(cfg.state_dir / ("seat-%d.known_hosts" % device_index))}
             if getattr(cfg, "pin_device_keys", False) else {})
    request: dict[str, Any] = {"op": "probe", "ip": ip, "user": creds["user"],
                               "passwd": creds["passwd"], "command": command,
                               "login_marker": str(marker), **trust}
    if apv_src:
        request["apv_src"] = str(apv_src)
    if expected_serial is not None:
        request["expected_serial"] = expected_serial
    try:
        reply = agent_call(cfg, request, timeout=None)
        text_fields = ("command", "output", "raw_output", "raw_output_encoding",
                       "raw_output_base64", "note", "error", "stderr",
                       "observed_serial", "expected_serial", "serial_check")
        flag_fields = ("reached_device", "syntax_error", "truncated", "authentication_failed", "serial_verified")
        valid = isinstance(reply, dict) and ('output' in reply or 'error' in reply) and all(
            key not in reply or isinstance(reply[key], str) for key in text_fields
        ) and all(key not in reply or isinstance(reply[key], bool) for key in flag_fields)
        if not valid:
            result: dict[str, Any] = {"error": "agent returned malformed probe fields"}
        else:
            result = {key: reply[key] for key in text_fields if key in reply}
            result.update({key: reply[key] for key in flag_fields if key in reply})
            checksum = reply.get("response_sha256")
            if isinstance(checksum, str) and re.fullmatch("[0-9a-f]{64}", checksum):
                result["response_sha256"] = checksum
                lines = reply.get("response_lines")
                if (isinstance(lines, list) and lines and
                        all(isinstance(x, str) and re.fullmatch("[0-9a-f]{64}", x) for x in lines)):
                    result["response_lines"] = lines
            frame_fn = globals().get("_file_frame")
            observation = frame_fn(command, reply) if callable(frame_fn) else None
            if observation:
                result["file_observation"] = observation
        result['reached_device'] = result.get('reached_device') is True or marker.exists()
    finally:
        marker.unlink(missing_ok=True)
    return result


def probe(cfg: GatewayConfig, command: str, build: str, device_index: int) -> dict[str, Any]:
    parser = read_conf(cfg)
    ips = device_ips(parser)
    if not 0 <= device_index < len(ips):
        raise FrameworkError(f"device_index {device_index} is not in the framework conf")
    explicit_section = getattr(cfg, "device_section", "")
    creds = device_credentials(parser, build, explicit_section)
    conf_names = device_names(parser)
    primary_ip = ips[device_index]
    result = _probe_single_address(cfg, primary_ip, command, creds, device_index)
    if "error" not in result:
        if (not result.get("truncated") and not result.get("syntax_error")
                and result.get("reached_device") is not False):
            serial = result.get("observed_serial") or (
                extract_serial(result.get("output") or "") if _SHOW_VERSION_RE.match(command.strip()) else None
            )
            if serial:
                result.setdefault("observed_serial", serial)
                try:
                    save_device_serial(cfg, device_index, primary_ip, serial)
                except FrameworkError as exc:
                    result["reached_device"] = result.get("reached_device") is True
                    result["error"] = f"device serial state error: {exc}"
                    return result
        return result
    if result.get("authentication_failed") is True or result.get("error") == "agent returned malformed probe fields":
        return result
    try:
        candidates = device_candidate_ips(cfg, device_index, primary_ip, conf_names)
    except FrameworkError as exc:
        result["reached_device"] = result.get("reached_device") is True
        result["error"] = f"{result['error']}; backup topology state error: {exc}"
        return result
    backups = candidates[1:]
    if not backups:
        return result
    tried: list[dict[str, Any]] = [{"ip": primary_ip, "role": "primary", **result}]
    try:
        known_serial = read_device_serial(cfg, device_index, primary_ip, conf_names)
    except FrameworkError as exc:
        result["tried_addresses"] = tried
        result["reached_device"] = result.get("reached_device") is True
        result["error"] = f"{result['error']}; device serial state error: {exc}"
        return result
    if not known_serial:
        for bip in backups:
            tried.append({
                "ip": bip,
                "role": "backup",
                "status": "skipped",
                "reason": "no known serial number; backup address not tried",
            })
        result["tried_addresses"] = tried
        return result
    extra_notes: list[str] = []
    for bip in backups:
        attempt = _probe_single_address(cfg, bip, command, creds, device_index, expected_serial=known_serial)
        tried.append({"ip": bip, "role": "backup", **attempt})
        if "error" not in attempt:
            attempt["address_used"] = bip
            attempt["tried_addresses"] = tried
            return attempt
        if attempt.get("authentication_failed") is True:
            attempt["tried_addresses"] = tried
            return attempt
        if attempt.get("serial_check") in ("mismatch", "unreadable") and attempt.get("error"):
            extra_notes.append(f"{bip}: {attempt['error']}")
    result["tried_addresses"] = tried
    result["reached_device"] = any(bool(entry.get("reached_device")) for entry in tried)
    if extra_notes:
        existing_note = result.get("note") or ""
        result["note"] = "; ".join([existing_note, *extra_notes] if existing_note else extra_notes)
    return result


def device_reachable(ip: str, port: int = 22, timeout: float = 3.0) -> bool:
    import socket

    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False
