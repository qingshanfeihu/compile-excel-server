"""Gateway configuration (gateway.toml). Holds the jumphost-local paths; reads no environment file.

Refuses to start when required fields are missing instead of guessing: conf name is not derived from NIC addresses and framework paths have no defaults.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
SERVICE_PROTOS = ("http", "https", "tcp", "udp", "dns", "telnet", "scp", "sftp", "file", "ftp", "tftp", "ftps")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class InstallRecovery:
    image: str
    builds: tuple[str, ...]
    scripts: tuple[str, ...]
    request_sha256: str


@dataclass(frozen=True)
class GatewayConfig:
    # Execution build name for this test environment (env_prepare checks the device's reported version against it)
    build: str
    # Sole caller is the circle-hub worker: checks static secret SHA-256 locally with no server callback
    hub_secret_file: Path
    hub_previous_secret_file: Path | None = None
    hub_admin_secret_file: Path | None = None
    hub_subject: str = "circle-hub"
    # Destructive-command grammar file local to the jumphost, updated with hub rule assets; defaults to <state.dir>/domain_grammar.json
    grammar_file: Path = Path()
    # Listen
    host: str = "127.0.0.1"
    port: int = 8910
    tls_cert: Path | None = None
    tls_key: Path | None = None
    insecure_lan: bool = False
    # Framework
    apv_src: Path = Path()
    py38: Path = Path()
    conf_name: str = ""
    device_section: str = ""
    pin_device_keys: bool = False
    staging_parent: Path = Path()
    default_module: str = ""
    # State
    state_dir: Path = Path()
    lease_ttl_s: int = 1800
    # Result database: connect directly to MySQL if a password file is given; otherwise use the framework's Result_DB
    mysql_password_file: Path | None = None
    mysql_user: str = "root"
    mysql_db: str = "smoke_test"
    # Device initialization (serial console); all device commands live in config, never in code
    console_command: tuple[str, ...] = ("cu", "-s", "9600", "-l", "{tty}")
    tty_name: str = "ttyS{idx}"
    init_commands: tuple[str, ...] = ()
    init_long_commands: dict[str, int] = field(default_factory=dict)
    init_step_timeout_s: int = 5
    login_timeout_s: int = 10
    # Standing services of this test environment (operator-maintained list passed through by bed_topology): {host, ip, proto, port, note}
    bed_services: tuple[dict[str, Any], ...] = ()
    # build_install: framework upgrade case directory (under smoke_test) and upgrade case for device i in conf; defaults to InfoTest's
    # smoke_test/system/upgrade/99999999{0,1,2}.py
    upgrade_dir: str = "system/upgrade"
    upgrade_cases: tuple[str, ...] = ("999999990", "999999991", "999999992")
    # Upgrade cases fetch images from the local file server (conf [env] stage_host, stage_dir), falling back to InfoTest's image mirror;
    # when image_source (HTTP directory URL of the build repo) is set, the executor stages the image there first like InfoTest's scheduler
    upgrade_image_source: str = ""
    upgrade_image_sha256: dict[str, str] = field(default_factory=dict)
    recovery: InstallRecovery | None = None
    upgrade_stage_host: str = "server231"
    upgrade_stage_dir: str = "/var/www/html"
    sample_directory: Path | None = None

    @property
    def conf_path(self) -> Path:
        return self.apv_src / "conf" / self.conf_name

    @property
    def is_loopback(self) -> bool:
        if self.host == "localhost":
            return True
        try:
            return ipaddress.ip_address(self.host).is_loopback
        except ValueError:
            return False


def _path(value: Any, what: str, *, required: bool = True) -> Path | None:
    if value in (None, ""):
        if required:
            raise ConfigError(f"缺少 {what}")
        return None
    path = Path(str(value)).expanduser()
    if not path.is_absolute():
        raise ConfigError(f"{what} 必须是绝对路径：{value}")
    return path


def _safe(value: Any, what: str) -> str:
    text = str(value or "")
    if not _SAFE.match(text) or ".." in text:
        raise ConfigError(f"{what} 只能含字母数字与 . _ -：{text!r}")
    return text


def _services(raw: Any) -> tuple[dict[str, Any], ...]:
    """Named services are configured on the gateway. The caller supplies only registered names."""
    if raw in (None, []):
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, dict) for item in raw):
        raise ConfigError("bed.services 必须是 [[bed.services]] 表数组")
    out = []
    for index, item in enumerate(raw):
        where = f"bed.services[{index}]"
        unknown = set(item) - {"host", "ip", "proto", "port", "note", "name", "file", "auth_ref", "device_index", "probe_path",
                               "tls_ca_sha256", "clear_data", "provisioned_in_task", "upstream"}
        if unknown:
            raise ConfigError(f"{where} 有未知字段：{', '.join(sorted(unknown))}")
        host = _safe(item.get("host"), f"{where}.host")
        try:
            ip = str(ipaddress.ip_address(str(item.get("ip") or "")))
        except ValueError:
            raise ConfigError(f"{where}.ip 不是 IP 地址：{item.get('ip')!r}") from None
        proto = str(item.get("proto") or "").lower()
        if proto not in SERVICE_PROTOS:
            raise ConfigError(f"{where}.proto 只能是 {'/'.join(SERVICE_PROTOS)}：{proto!r}")
        port = item.get("port")
        if proto == "file":
            if type(port) is not int or port != 0 or "file" not in item:
                raise ConfigError(f"{where} 本机文件须登记文件信息，端口填 0")
        elif isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
            raise ConfigError(f"{where}.port 必须是 1–65535 的整数：{port!r}")
        note = item.get("note", "")
        if not isinstance(note, str):
            raise ConfigError(f"{where}.note 必须是字符串")
        service: dict[str, Any] = {"host": host, "ip": ip, "proto": proto, "port": port, "note": note}
        if "name" in item:
            name = _safe(item["name"], f"{where}.name")
            if not re.fullmatch(r"[a-z][a-z0-9_.-]*", name) or any(s.get("name") == name for s in out):
                raise ConfigError(f"{where}.name 必须是唯一的服务名")
            service["name"] = name
        if "device_index" in item:
            if proto != "file" or type(item["device_index"]) is not int or item["device_index"] < 0:
                raise ConfigError(f"{where}.device_index 只可用于设备本机文件，须为非负整数")
            service["device_index"] = item["device_index"]
        if "tls_ca_sha256" in item:
            pin = item["tls_ca_sha256"]
            if (proto not in ("https", "ftps") or "name" not in service or "file" not in item
                    or not isinstance(pin, str) or not re.fullmatch("[a-f0-9]{64}", pin)):
                raise ConfigError(f"{where}.tls_ca_sha256 仅用于已登记文件的 HTTPS 和 FTPS 服务，须为 64 位小写十六进制摘要")
            service["tls_ca_sha256"] = pin
        if "clear_data" in item:
            if proto != "ftps" or type(item["clear_data"]) is not bool:
                raise ConfigError(f"{where}.clear_data 只适用于 FTPS，允许 true 或 false")
            service["clear_data"] = item["clear_data"]
        if "probe_path" in item:
            path = item["probe_path"]
            if (proto not in ("https", "http") or "name" not in service or "file" in item or
                    not isinstance(path, str) or not re.fullmatch(r"/[a-zA-Z0-9._/-]+", path) or
                    any(p in (".", "..", "") for p in path[1:].split("/"))):
                raise ConfigError(f"{where}.probe_path 须为命名 HTTP 服务的检查路径，不能同时指定文件")
            service["probe_path"] = path
        if proto == "tftp" and "file" not in item:
            raise ConfigError(f"{where}.proto={proto!r} 需要登记 file")
        if proto in ("scp", "sftp", "ftp", "ftps") and not ("auth_ref" in item and "file" in item):
            raise ConfigError(f"{where}.proto={proto!r} 需要文件 file 和本地认证引用 auth_ref")
        if "auth_ref" in item:
            if ("name" not in service or proto not in ("https", "scp", "sftp", "ftp", "ftps") or
                    not re.fullmatch(r"vault:[a-zA-Z0-9_.-]+", str(item["auth_ref"]))):
                raise ConfigError(f"{where}.auth_ref 只接受已命名的 HTTPS、SCP、SFTP、FTP 或 FTPS 服务的本地凭据引用")
            service["auth_ref"] = item["auth_ref"]
        if "file" in item:
            file = item["file"]
            if ("name" not in service or proto not in ("http", "https", "file", "scp", "sftp", "tftp", "ftp", "ftps") or not isinstance(file, dict)
                    or set(file) != {"path", "bytes", "sha256"} or not isinstance(file["path"], str)
                    or not re.fullmatch(r"/[A-Za-z0-9_./~-]+", file["path"])
                    or ".." in file["path"].split("/") or file["path"].startswith("//")
                    or type(file["bytes"]) is not int or not 0 <= file["bytes"] <= 2**53 - 1
                    or not re.fullmatch("[a-f0-9]{64}", str(file["sha256"]))):
                raise ConfigError(f"{where}.file 需要命名服务、文件路径、字节数和 SHA-256")
            service["file"] = dict(file)
        if "provisioned_in_task" in item:
            if type(item["provisioned_in_task"]) is not bool:
                raise ConfigError(f"{where}.provisioned_in_task 只接受 true 或 false")
            if item["provisioned_in_task"] and "name" not in service:
                raise ConfigError(f"{where}.provisioned_in_task 仅可用于已命名的服务")
            service["provisioned_in_task"] = item["provisioned_in_task"]
        if "upstream" in item:
            upstream = item["upstream"]
            if not isinstance(upstream, str):
                raise ConfigError(f"{where}.upstream 必须是字符串")
            if not service.get("provisioned_in_task"):
                raise ConfigError(f"{where}.upstream 仅可用于 provisioned_in_task = true 的服务")
            if not re.fullmatch(r"[a-z][a-z0-9_.-]*", upstream):
                raise ConfigError(f"{where}.upstream 必须是非空的已登记服务名")
            service["upstream"] = upstream
        if service.get("provisioned_in_task") and "upstream" not in service:
            raise ConfigError(f"{where}.provisioned_in_task = true 须指定非空的 upstream")
        out.append(service)
    by_name = {s["name"]: s for s in out if "name" in s}
    for index, service in enumerate(out):
        if not service.get("provisioned_in_task"):
            continue
        where = f"bed.services[{index}]"
        upstream_name = service["upstream"]
        if upstream_name == service["name"]:
            raise ConfigError(f"{where}.upstream 不能指向服务自身：{upstream_name!r}")
        target = by_name.get(upstream_name)
        if target is None:
            raise ConfigError(f"{where}.upstream 指向未登记的服务：{upstream_name!r}")
        if target.get("provisioned_in_task"):
            raise ConfigError(f"{where}.upstream 不能指向另一个 provisioned_in_task 服务：{upstream_name!r}")
        if "file" in service:
            upstream_file = target.get("file")
            if (not isinstance(upstream_file, dict)
                    or upstream_file["bytes"] != service["file"]["bytes"]
                    or upstream_file["sha256"] != service["file"]["sha256"]):
                raise ConfigError(f"{where}.upstream 须登记与本服务字节数和 SHA-256 一致的 file")
    return tuple(out)


def load(path: Path) -> GatewayConfig:
    try:
        raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"读不了配置 {path}：{exc}") from None
    if raw.get("server"):
        raise ConfigError("[server] 已废弃：网关不再回调服务端（不内省令牌、不取数据包）。改用 [hub]："
                          "secret_sha256_file 与 build 必填；样例见 cexg sample-config")
    hub = raw.get("hub") or {}
    listen = raw.get("listen") or {}
    fw = raw.get("framework") or {}
    if type(fw.get("pin_device_keys", False)) is not bool:
        raise ConfigError("framework.pin_device_keys 只接受 true 或 false")
    state = raw.get("state") or {}
    results = raw.get("results") or {}
    device = raw.get("device") or {}
    init = raw.get("init_device") or {}
    bed = raw.get("bed") or {}
    upgrade = raw.get("upgrade") or {}
    def _opt(section: dict[str, Any], key: str, default: Any) -> Any:
        val = section.get(key)
        return default if val is None else val

    upgrade_dir = str(_opt(upgrade, "dir", "system/upgrade"))
    if not all(_SAFE.match(part) and part != ".." for part in upgrade_dir.split("/")):
        raise ConfigError(f"upgrade.dir 只能是 smoke_test 下由字母数字与 . _ - 组成的相对路径：{upgrade_dir!r}")
    upgrade_cases = _opt(upgrade, "cases", ["999999990", "999999991", "999999992"])
    if not isinstance(upgrade_cases, list) or not upgrade_cases:
        raise ConfigError("upgrade.cases 必须是非空的用例编号列表（第 i 个是 conf 里第 i 台设备的升级用例）")
    image_source = str(_opt(upgrade, "image_source", ""))
    if image_source and not re.match(r"^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~%/-]*)?\Z", image_source):
        raise ConfigError(f"upgrade.image_source 只能是构建库里镜像所在目录的 http(s) 地址：{image_source!r}")
    image_sha256 = upgrade.get("image_sha256", {})
    if "image_sha256" in upgrade and (
        not image_source or not isinstance(image_sha256, dict) or not image_sha256 or
        any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.(click|array)", name) or ".." in name
            or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            for name, digest in image_sha256.items())
    ):
        raise ConfigError("upgrade.image_sha256 需要 image_source 和非空的镜像文件名到 64 位小写 SHA-256 的映射")
    recovery = None
    if "recovery" in upgrade:
        spec = upgrade["recovery"]
        if (not isinstance(spec, dict) or set(spec) != {"image", "builds", "scripts", "request_sha256"}
                or not isinstance(spec["image"], str) or spec["image"] not in image_sha256
                or not isinstance(spec["builds"], list) or not isinstance(spec["scripts"], list)
                or len(spec["builds"]) != len(spec["scripts"]) or not spec["builds"]
                or any(not isinstance(b, str) or not re.fullmatch(r"[a-zA-Z0-9_]+", b) for b in spec["builds"])
                or any(not isinstance(pin, str) or not re.fullmatch(r"[a-f0-9]{64}", pin)
                       for pin in [*spec["scripts"], spec["request_sha256"]])):
            raise ConfigError("upgrade.recovery 需要已登记摘要的镜像、逐台构建、同序脚本摘要和请求摘要")
        recovery = InstallRecovery(spec["image"], tuple(spec["builds"]), tuple(spec["scripts"]), spec["request_sha256"])
    stage_dir = str(_opt(upgrade, "stage_dir", "/var/www/html"))
    if not re.match(r"^/[A-Za-z0-9._/-]*\Z", stage_dir) or ".." in stage_dir:
        raise ConfigError(f"upgrade.stage_dir 必须是绝对路径：{stage_dir!r}")

    conf_name = str(_opt(fw, "conf_name", ""))
    if not conf_name:
        raise ConfigError("framework.conf_name 必填（不再按网卡地址推导）")
    if not conf_name.endswith(".conf"):
        conf_name += ".conf"
    tls_cert = _path(listen.get("tls_cert"), "listen.tls_cert", required=False)
    tls_key = _path(listen.get("tls_key"), "listen.tls_key", required=False)
    if bool(tls_cert) != bool(tls_key):
        raise ConfigError("listen.tls_cert 与 listen.tls_key 要么都给，要么都不给")
    state_dir = _path(state.get("dir"), "state.dir")
    grammar_file = (_path(hub.get("grammar_file"), "hub.grammar_file", required=False)
                    or state_dir / "domain_grammar.json")
    commands = _opt(init, "commands", [])
    if not isinstance(commands, list) or not all(isinstance(c, str) for c in commands):
        raise ConfigError("init_device.commands 必须是字符串列表")
    long_commands = _opt(init, "long_commands", {})
    if not isinstance(long_commands, dict):
        raise ConfigError("init_device.long_commands 必须是 {命令: 秒数}")
    console = _opt(device, "console_command", ["cu", "-s", "9600", "-l", "{tty}"])
    cfg = GatewayConfig(
        build=_safe(hub.get("build"), "hub.build"),
        hub_secret_file=_path(hub.get("secret_sha256_file"), "hub.secret_sha256_file"),
        hub_previous_secret_file=_path(hub.get("previous_secret_sha256_file"),
                                       "hub.previous_secret_sha256_file", required=False),
        hub_admin_secret_file=_path(hub.get("admin_secret_sha256_file"),
                                    "hub.admin_secret_sha256_file", required=False),
        hub_subject=_safe(_opt(hub, "subject", "circle-hub"), "hub.subject"),
        grammar_file=grammar_file,
        host=str(_opt(listen, "host", "127.0.0.1")),
        port=int(_opt(listen, "port", 8910)),
        tls_cert=tls_cert,
        tls_key=tls_key,
        insecure_lan=bool(listen.get("insecure_lan")),
        apv_src=_path(fw.get("apv_src"), "framework.apv_src"),
        py38=_path(fw.get("py38"), "framework.py38"),
        conf_name=_safe(conf_name, "framework.conf_name"),
        device_section=_safe(fw["device_section"], "framework.device_section") if "device_section" in fw else "",
        pin_device_keys=fw.get("pin_device_keys", False),
        staging_parent=_path(fw.get("staging_parent"), "framework.staging_parent"),
        default_module=_safe(fw.get("default_module"), "framework.default_module"),
        state_dir=state_dir,
        lease_ttl_s=int(_opt(state, "lease_ttl_s", 1800)),
        mysql_password_file=_path(results.get("mysql_password_file"),
                                  "results.mysql_password_file", required=False),
        mysql_user=str(_opt(results, "mysql_user", "root")),
        mysql_db=str(_opt(results, "mysql_db", "smoke_test")),
        console_command=tuple(str(part) for part in console),
        tty_name=str(_opt(device, "tty_name", "ttyS{idx}")),
        init_commands=tuple(commands),
        init_long_commands={str(k): int(v) for k, v in long_commands.items()},
        init_step_timeout_s=int(_opt(init, "step_timeout_s", 5)),
        login_timeout_s=int(_opt(init, "login_timeout_s", 10)),
        bed_services=_services(bed.get("services")),
        upgrade_dir=upgrade_dir,
        upgrade_cases=tuple(_safe(case, "upgrade.cases") for case in upgrade_cases),
        upgrade_image_source=image_source,
        upgrade_image_sha256=image_sha256,
        recovery=recovery,
        upgrade_stage_host=_safe(_opt(upgrade, "stage_host", "server231"), "upgrade.stage_host"),
        upgrade_stage_dir=stage_dir,
        sample_directory=_path(bed.get("sample_directory"), "bed.sample_directory", required=False),
    )
    if not cfg.is_loopback and not cfg.tls_cert and not cfg.insecure_lan:
        raise ConfigError("监听非回环地址必须配 TLS（listen.tls_cert/tls_key），"
                          "或在受信任的实验网里显式设 listen.insecure_lan = true")
    return cfg
