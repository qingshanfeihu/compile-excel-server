"""与跳板机上测试框架打交道：读 conf、落位用例、起 pytest、读状态/日志、经 py38 代理取结果与探测。

合并自 InfoTest device_mcp_server/tools.py 与 device_mcp_client.py 客户端脚本（两份几乎逐行重复）。
改动：
- conf 名只来自 gateway.toml；
- runner 由网关直接起（bash，不再套 setsid），床锁 fd 继承给它，pytest 结束内核自动放锁；
- 状态文件先写临时文件再改名；runner 不碰锁文件；
- runner 进程组另继承一把本任务的 .alive 锁：状态还写着 running 而这把锁已经没人拿着，
  就是 runner 没写完成状态就死了（网关重启连带杀掉、OOM、人工 kill），报 lost 而不是永远 running；
- case.xlsx 落位后设为只读，远端 sha 必须等于冻结时的 sha；
- 凭据经 stdin 交给 py38 代理，不进命令行参数；
- 回给客户端的文字除了按模式脱敏（scrub_text 只认 password=... 这类形态），
  还把网关知道的口令字面值（conf 口令项、结果库口令、框架源码凭据字面量）逐字换成 ***
  （redact，由 tools.Gateway.call 统一做）。
"""

from __future__ import annotations

import configparser
import fcntl
import json
import os
import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

from .config import GatewayConfig
from .vendor.cex_core.security_scrub import scrub_text

AGENT = Path(__file__).resolve().parent / "agent" / "jumphost_agent.py"
_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SECRET_OPTION = re.compile(r"(?:^|_)(?:passwd|password|pass|pwd|secret)\d*(?:_|$)", re.I)
MIN_SECRET_LEN = 4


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
    lines = [line for line in text.splitlines()
             if not line.strip().startswith(("<<<<<<", "======", ">>>>>>"))]
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.read_string("\n".join(lines))
    return parser


def device_ips(parser: configparser.ConfigParser) -> list[str]:
    if not parser.has_option("comm", "ssh_ips"):
        return []
    return [ip.strip() for ip in parser.get("comm", "ssh_ips").split(",") if ip.strip()]


def device_names(parser: configparser.ConfigParser) -> list[str]:
    """conf [comm] marks 里的设备名，与 ssh_ips 同序（与 cex_core parse_conf 同一规则：取 %% 之后）。

    conf 没带 marks 时是空表：调用方据此省略字段，不拿空表冒充设备名。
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


def conf_secrets(cfg: GatewayConfig) -> set[str]:
    """框架 conf 各段口令项（passwd/password/…）的值；conf 读不了就是空集。"""
    try:
        parser = read_conf(cfg)
    except FrameworkError:
        return set()
    return {value.strip() for section in parser.sections()
            for option, value in parser.items(section)
            if _SECRET_OPTION.search(option) and value and value.strip()}


def mysql_password(cfg: GatewayConfig) -> str:
    if not cfg.mysql_password_file:
        return ""
    try:
        return cfg.mysql_password_file.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


# A line ends at LF, CRLF or a lone CR: the endings a terminal capture can carry.
_LINE_END = re.compile(r"\r\n|\r|\n")


def read_verbatim(path: Path) -> str:
    """The text of a device or framework file exactly as it was written.

    Text mode folds CRLF and a lone CR into LF before the reader sees them, and the verifier matches its
    patterns against the device's own text. Decode the bytes instead and leave every line ending alone.
    """
    return path.read_bytes().decode("utf-8", errors="replace")


def tail_lines(text: str, max_chars: int) -> str:
    """The last max_chars characters, starting on a whole line.

    The cut first line is dropped so a password is never sliced into a fragment no pattern recognises. Every
    kind of line end counts for that (LF, CRLF, a lone CR); the lines that stay keep the endings they had.
    """
    if len(text) <= max_chars:
        return text
    cut = text[-max_chars:]
    end = _LINE_END.search(cut)
    return cut[end.end():] if end else cut


def redact(value: Any, secrets: tuple[str, ...]) -> Any:
    """把 secrets 里每个字面值换成 ***（长的先换）；dict/list 逐层处理，键不动。"""
    if isinstance(value, str):
        for secret in secrets:
            if secret in value:
                value = value.replace(secret, "***")
        return value
    if isinstance(value, dict):
        return {key: redact(item, secrets) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(item, secrets) for item in value]
    return value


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


# ── 用例落位与运行 ──────────────────────────────────────────────────────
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


# ── 装构建：InfoTest 的升级用例 ─────────────────────────────────────────────
# InfoTest 升级就是普通用例 smoke_test/system/upgrade/99999999{0,1,2}.py，一台设备一个（conf 里第 0 台是 999999990，
# 依次类推）：镜像名取环境变量 test_build，show version 已是目标就跳过，server231 上没有镜像先下载，再 system update、
# 等重启、升级后 show version 核对。网关不改这些用例：把框架自己的文件逐字节复制进本任务的暂存目录再跑，报告目录
# 因此带任务号、归属唯一；结果和工作簿那一路一样从结果库和报告目录读。
INSTALL_DIR = "ist_install"
INSTALL_REQUEST = "install.json"
# The case's cleanup step removes old *.click and *.array images, so those are the image files it handles.
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.(?:click|array)$")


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


# 每个任务在 <state>/tasks/ 下的文件（cexg gc 按同一张表认领）
TASK_FILES = (("runner", ".sh"), ("log", ".log"), ("status", ".status.json"), ("junit", ".xml"),
              ("start", ".started"), ("alive", ".alive"), ("process", ".runner.json"), ("stage", ".stage.json"))


def task_paths(cfg: GatewayConfig, task_id: str) -> dict[str, Path]:
    root = cfg.state_dir / "tasks"
    root.mkdir(parents=True, exist_ok=True)
    return {name: root / f"{task_id}{suffix}" for name, suffix in TASK_FILES}


def launch_run(cfg: GatewayConfig, task_id: str, module: str, autoid: str, build: str,
               bed_lock_fd: int) -> None:
    """起 runner。床锁 fd 继承给 runner 进程组；本函数返回后调用方关闭自己的那份 fd。"""
    stg = staging_dir(cfg, module, autoid, task_id)
    node = stg / "test_xlsx.py"
    if not node.exists():
        node = stg
    _launch(cfg, task_id, [node], build, bed_lock_fd)


def stage_request(cfg: GatewayConfig, image: str) -> dict[str, Any] | None:
    """The agent request that puts the image on the bed's file server before the upgrade cases look for it, or None when
    the gateway declares no build repository (the cases then download from InfoTest's own image mirror only)."""
    expected = cfg.upgrade_image_sha256.get(image)
    if cfg.upgrade_image_sha256 and not expected:
        raise FrameworkError("the selected image has no registered SHA-256")
    if not cfg.upgrade_image_source:
        return None
    ip = read_conf(cfg).get("env", cfg.upgrade_stage_host, fallback="").split(",")[0].strip()
    if not re.match(r"^[0-9a-fA-F.:]{3,45}$", ip):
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
        request = task_paths(cfg, task_id)["stage"]
        _write_json(request, stage)
        q = shlex.quote
        # A pinned build must pass staging before pytest can run. Preserve the task's final status on failure.
        digest = stage.get("expected_sha256")
        verify = f" --image-sha256 {q(digest)}" if digest else ""
        gate = "&&" if digest else "|| true"
        before = [f"IST_APV_SRC={q(str(cfg.apv_src))} {q(str(cfg.py38))} {q(str(AGENT))}{verify} < {q(str(request))} "
                  f">> {q(str(task_paths(cfg, task_id)['log']))} 2>&1 {gate}"]
    _launch(cfg, task_id, [stg / source.name for _, source in cases], build, bed_lock_fd, {"test_build": image}, before)


def _launch(cfg: GatewayConfig, task_id: str, nodes: list[Path], build: str, bed_lock_fd: int,
            env: dict[str, str] | None = None, before: list[str] | None = None) -> None:
    paths = task_paths(cfg, task_id)
    q = shlex.quote
    status_tmp = str(paths["status"]) + ".tmp"
    done_json = ('{"task_id": "%s", "state": "done", "rc": %%d, "finished_at": %%d}' % task_id)
    exports = [f"export {name}={q(value)}" for name, value in (env or {}).items()]
    script = "\n".join([
        "#!/bin/bash",
        f"printf started > {q(str(paths['start']))} || exit 98",
        f"cd {q(str(cfg.apv_src))} || exit 97",
        *exports,
        *(before or []),
        f"timeout --kill-after=30 {int(cfg.run_max_s)} {q(str(cfg.py38))} -m pytest -s "
        f"{' '.join(q(str(node)) for node in nodes)} --build {q(build)} --junitxml {q(str(paths['junit']))} "
        f">> {q(str(paths['log']))} 2>&1",
        "RC=$?",
        f"printf {q(done_json)} \"$RC\" \"$(date +%s)\" > {q(status_tmp)} && "
        f"mv -f {q(status_tmp)} {q(str(paths['status']))}",
        "",
    ])
    paths["runner"].write_text(script, encoding="utf-8")
    os.chmod(paths["runner"], 0o700)
    # 本任务的存活锁：与床锁一样继承给 runner 进程组，它们全退出了内核才放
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
    # 新会话的首进程：pgid 就是 pid；运维要停这一轮就 kill -TERM -<pgid>。
    # 只是给人看的记录，写不成也不能让已经起跑的这一轮变成没人认领的孤儿
    try:
        _write_json(paths["process"], {"pid": proc.pid, "pgid": proc.pid,
                                        "started_at": running["started_at"]})
    except OSError:
        pass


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
    """runner 进程组是否都已退出：.alive 锁拿得到就是没人再拿着它。
    升级前起的任务没有 .alive，判断不了，按还在跑算。"""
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
    """状态文件；写着 running 而 runner 进程组已经全退出了，就是 lost（rc 为 None）。"""
    paths = task_paths(cfg, task_id)
    status = _load_status(paths["status"])
    if status.get("state") == "running" and runner_gone(cfg, task_id):
        # runner 先写 done 再退出：确认进程都没了之后再读一次，刚写完的 done 不会被判成 lost
        status = _load_status(paths["status"])
        if status.get("state") == "running":
            status.update(state="lost", rc=None)
    return status


def read_status(cfg: GatewayConfig, task_id: str) -> dict[str, Any]:
    paths = task_paths(cfg, task_id)
    status = task_state(cfg, task_id)
    tail = ""
    try:
        with open(paths["log"], "r", encoding="utf-8", errors="replace") as stream:
            tail = "".join(stream.readlines()[-25:])
    except OSError:
        pass
    status["log_tail"] = scrub_text(tail)
    return status


def _report_bases(cfg: GatewayConfig, module: str, autoid: str) -> list[Path]:
    """这个落位目录历次运行的报告目录，新的在前。"""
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


def delivery_logs(base: Path, max_chars: int = 20000):
    out = {}
    for case_dir in sorted(base.iterdir()):
        log = case_dir / (case_dir.name + '.txt')
        if case_dir.is_dir() and log.is_file():
            out[case_dir.name] = {'stale':False,'log':scrub_text(tail_lines(
                read_verbatim(log),max_chars))}
    return out


def report_run_dir(cfg: GatewayConfig, module: str, autoid: str, min_epoch: float,
                   max_epoch: float | None = None) -> str | None:
    """本次任务那一次框架运行的报告目录名（report/<名>/…），投递前或任务结束后的都不算。"""
    for base in _report_bases(cfg, module, autoid):
        mtime = base.stat().st_mtime
        if max_epoch is not None and mtime > max_epoch:
            continue
        if mtime < min_epoch:
            return None
        return base.relative_to(cfg.apv_src / "report").parts[0]
    return None


def run_report_base(cfg: GatewayConfig, module: str, autoid: str, run_dir: str) -> Path | None:
    """本次运行那一份报告目录下的 case.xlsx 目录（每个案一个子目录）；没有就是 None。"""
    root = cfg.apv_src / "report"
    for base in _report_bases(cfg, module, autoid):
        if base.relative_to(root).parts[0] == run_dir:
            return base
    return None


# 每案目录里除 <autoid>.txt 之外的会话转储：设备 CLI 会话（apv_<ip>.txt，ttyS 串口的是
# apv_ttyS<n>.txt）、触发机会话（RouterA.txt 等，框架 lib/ssh_server.py 按主机名落）
SESSION_MAX_FILES = 8
SESSION_MAX_CHARS = 12000


# The framework writes one structured marker with Python repr fields on a read deadline.
# Do not export the command or prompt. Either may carry private data.
_REPR_STRING = r"""(?:'(?:[^'\\\r\n]|\\.)*'|"(?:[^"\\\r\n]|\\.)*")"""
_READ_TIMEOUT = re.compile(
    rf"\[IST_READ_UNTIL_TIMEOUT\] expected=(?P<expected>{_REPR_STRING}) "
    rf"timeout=(?P<seconds>\d+(?:\.\d+)?) cmd=(?P<command>{_REPR_STRING}|None)")


def install_read_timeouts(sessions: dict[str, str]) -> list[dict[str, Any]]:
    """Observations from the task's own session tails. They are never installation verdicts."""
    events = []
    for text in sessions.values():
        for line in text.splitlines():
            match = _READ_TIMEOUT.fullmatch(line)
            if not match:
                continue
            events.append({
                "seconds": float(match["seconds"]),
                # The enable-mode transport records an empty cmd. The expected prompt identifies this wait.
                "reboot_confirmation": match["expected"] == "'Rebooting'",
                "version_read": match["command"] == "'show version'",
            })
    return events


def case_sessions(base: Path, case_id: str, max_files: int = SESSION_MAX_FILES,
                  max_chars: int = SESSION_MAX_CHARS) -> dict[str, str]:
    """The session dumps of this case in this run: name -> its last max_chars characters.

    The tail starts on a whole line, is redacted, and keeps the line endings the device sent.
    """
    case_dir = base / safe(case_id, "case_id")
    out: dict[str, str] = {}
    if not case_dir.is_dir():
        return out
    names = sorted(p.name for p in case_dir.iterdir()
                   if p.is_file() and p.suffix == ".txt" and p.name != f"{case_id}.txt"
                   and _SAFE.match(p.name))
    for name in names[:max_files]:
        text = read_verbatim(case_dir / name)
        out[name] = scrub_text(tail_lines(text, max_chars))
    return out


def batch_logs(cfg: GatewayConfig, module: str, autoid: str, min_epoch: float,
               max_chars: int = 20000, run_dir: str | None = None) -> dict[str, dict[str, Any]]:
    """每个用例的框架日志；mtime 早于 min_epoch 的判为 stale（上一轮留下的）。

    给了 run_dir 就只读本次运行那一份报告目录——同一落位目录后来又跑过一轮时，最新目录是
    别的任务的，拿它当本任务的证据就是张冠李戴。max_chars 按每案日志尾部截取，要装得下失败断言
    连同它的回显（断言在中段，后面还有拆除）。"""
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
        out[case_dir.name] = {"mtime": int(mtime), "stale": stale, "log": scrub_text(text)}
    return out


# ── py38 代理 ──────────────────────────────────────────────────────────
def agent_call(cfg: GatewayConfig, request: dict[str, Any], timeout: float = 120) -> dict[str, Any]:
    """在框架的 py38 里跑 jumphost_agent；请求（含凭据）走 stdin，结果是最后一行 JSON。"""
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
    return {"error": "agent returned no JSON", "stderr": scrub_text(tail_lines(proc.stderr, 800))}


def query_results(cfg: GatewayConfig, build: str, case_ids: list[str], *,
                  run_dir: str, report_path: str | None = None) -> dict[str, Any]:
    """结果库按"构建表 + case_id"存，一案可能有多行（别的床、上一轮）；只取本次运行报告目录下那行。"""
    parser = read_conf(cfg)
    request: dict[str, Any] = {"op": "results", "mysql_ip": mysql_ip(parser), "build": build,
                               "case_ids": list(case_ids), "apv_src": str(cfg.apv_src),
                               "run_dir": run_dir, "report_path": report_path}
    if cfg.mysql_password_file:
        request.update({"mysql_password": cfg.mysql_password_file.read_text(encoding="utf-8").strip(),
                        "mysql_user": cfg.mysql_user, "mysql_db": cfg.mysql_db})
    return agent_call(cfg, request)


def bed_hosts(cfg: GatewayConfig, hosts: dict[str, str]) -> dict[str, Any]:
    """代理逐台登 conf [env] 主机取接口地址；主机密钥钉在网关状态目录里。"""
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

    The caller has already checked the line against its read-only allow-list and resolved the host; the agent logs
    in with the framework's own host credentials and never sends them anywhere else."""
    parser = read_conf(cfg)
    declared = declared_hosts(parser)
    if host_key not in declared:
        seat = "" if device_index is None else f" (device_index {device_index})"
        raise FrameworkError(f"host {host_key!r}{seat} is not in framework conf [env]; "
                             f"the conf declares: {', '.join(declared) if declared else 'no hosts'}")
    ip = parser.get("env", host_key).strip()
    reply = agent_call(cfg, {"op": "host_probe", "host": host_key, "ip": ip, "command": command,
                             "apv_src": str(cfg.apv_src),
                             "pins": str(cfg.state_dir / "bed_host_key_pins.json")}, timeout=60)
    text_fields = ("command", "host", "output", "note", "error", "stderr")
    flag_fields = ("reached_device", "truncated")
    valid = isinstance(reply, dict) and ('output' in reply or 'error' in reply) and all(
        key not in reply or isinstance(reply[key], str) for key in text_fields
    ) and all(key not in reply or isinstance(reply[key], bool) for key in flag_fields)
    if not valid:
        return {"error": "agent returned malformed host probe fields", "reached_device": False}
    result = {key: scrub_text(reply[key]) for key in text_fields if key in reply}
    result.update({key: reply[key] for key in flag_fields if key in reply})
    result["reached_device"] = result.get("reached_device") is True
    return result


def probe(cfg: GatewayConfig, command: str, build: str, device_index: int) -> dict[str, Any]:
    parser = read_conf(cfg)
    ips = device_ips(parser)
    if not 0 <= device_index < len(ips):
        raise FrameworkError(f"device_index {device_index} is not in the framework conf")
    creds = device_credentials(parser, build, cfg.device_section)
    # Preserve the device fact even if the proxy loses its JSON reply after login.
    import uuid
    marker = cfg.state_dir / ('probe-' + uuid.uuid4().hex + '.login')
    trust = ({"device_key":str(cfg.state_dir / ("seat-%d.known_hosts" % device_index))}
             if getattr(cfg, 'pin_device_keys', False) else {})
    try:
        reply = agent_call(cfg, {"op": "probe", "ip": ips[device_index], "user": creds["user"],
                                 "passwd": creds["passwd"], "command": command,
                                 "apv_src": str(cfg.apv_src),
                                 "login_marker": str(marker), **trust}, timeout=90)
        # Raw terminal captures are internal: an opaque encoding bypasses text scrubbing.
        text_fields = ("command", "output", "note", "error", "stderr")
        flag_fields = ("reached_device", "syntax_error", "truncated", "authentication_failed")
        valid = isinstance(reply, dict) and ('output' in reply or 'error' in reply) and all(
            key not in reply or isinstance(reply[key], str) for key in text_fields
        ) and all(key not in reply or isinstance(reply[key], bool) for key in flag_fields)
        if not valid:
            result = {"error": "agent returned malformed probe fields"}
        else:
            result = {key: scrub_text(reply[key]) for key in text_fields if key in reply}
            result.update({key: reply[key] for key in flag_fields if key in reply})
            if command.startswith('curl "file://'):
                result.pop("output", None)
                checksum = reply.get("response_sha256")
                if (reply.get("command") == command and isinstance(checksum, str) and
                        re.fullmatch("[0-9a-f]{64}", checksum)):
                    result["response_sha256"] = checksum
                    lines = reply.get("response_lines")
                    if (isinstance(lines, list) and lines and
                            all(isinstance(x, str) and re.fullmatch("[0-9a-f]{64}", x) for x in lines)):
                        result["response_lines"] = lines
                observation = _file_frame(command, reply)
                if observation:
                    result["file_observation"] = observation
        result['reached_device'] = result.get('reached_device') is True or marker.exists()
    finally:
        marker.unlink(missing_ok=True)
    return result


def device_reachable(ip: str, port: int = 22, timeout: float = 3.0) -> bool:
    import socket

    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False
