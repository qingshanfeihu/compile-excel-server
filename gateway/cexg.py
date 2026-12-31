#!/usr/bin/env python3
"""cexg: jumphost gateway CLI entrypoint.

  cexg serve  --config gateway.toml          Run in foreground (for systemd)
  cexg check  --config gateway.toml          Check config and framework (no device access)
  cexg sample-config                         Print the sample config
  cexg audit-verify --config gateway.toml    Verify the audit log hash chain
  cexg gc --config gateway.toml [--days 30] [--apply]
                                             List (delete only with --apply) records, staging
                                             directories, and gateway-staged framework reports
                                             (report/*/*/ist_staging_*) for finished tasks older than N days

All paths and credential files in the config are local to the jumphost; the gateway reads no environment file.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "gateway"

import gateway  # noqa: E402
from gateway.config import ConfigError, load  # noqa: E402
from gateway.state import JournalError  # noqa: E402

# Locate the sample relative to the package: works from source and from PyInstaller (_internal/gateway/).
SAMPLE = Path(gateway.__file__).resolve().parent / "gateway.example.toml"


def cmd_check(config: Path, *, upgrade: bool = False) -> int:
    from gateway import framework
    from gateway.tools import Gateway

    try:
        cfg = load(config)
    except ConfigError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    if upgrade:
        try:
            cases, checks = framework.upgrade_inventory(cfg)
        except framework.FrameworkError as exc:
            checks = [{"check": "conf", "ok": False, "error": str(exc)}]
            cases = []
        ok = all(check["ok"] for check in checks)
        print(json.dumps({"ok": ok, "checks": checks, "case_count": len(cases)}, ensure_ascii=False))
        return 0 if ok else 2
    from gateway.auth import check_secret_file

    try:
        gateway = Gateway(cfg)
    except JournalError as exc:
        journal = cfg.state_dir.with_name(cfg.state_dir.name + '.request-journal') / 'requests.db'
        print(json.dumps({"ok": False, "error": str(exc), "checks": [
            {"check": "request_journal", "ok": False, "path": str(journal), "error": str(exc)}
        ]}, ensure_ascii=False))
        return 2
    checks = [{"check": "request_journal", "ok": True, "path": str(gateway.state.request_db_path)}]
    checks.append({"check": "hub_secret", **check_secret_file(cfg.hub_secret_file)})
    if cfg.hub_previous_secret_file:
        checks.append({"check": "hub_previous_secret", **(
            check_secret_file(cfg.hub_previous_secret_file) if cfg.hub_previous_secret_file.exists()
            else {"ok": True, "active": False})})
    if cfg.hub_admin_secret_file:
        checks.append({"check": "hub_admin_secret", **check_secret_file(cfg.hub_admin_secret_file)})
    checks.append({"check": "py38", "ok": cfg.py38.is_file()})
    checks.append({"check": "test_xlsx", "ok": (cfg.apv_src / "lib" / "test_xlsx.py").is_file()})
    try:
        parser = framework.read_conf(cfg)
        framework.device_credentials(parser, cfg.build, cfg.device_section)
        ips = framework.device_ips(parser)
        checks.append({"check": "conf", "ok": bool(ips), "devices": len(ips)})
    except framework.FrameworkError as exc:
        checks.append({"check": "conf", "ok": False, "error": str(exc)})
    try:
        gateway.grammar()
        checks.append({"check": "grammar_file", "ok": True, "path": str(cfg.grammar_file)})
    except Exception as exc:  # noqa: BLE001
        checks.append({"check": "grammar_file", "ok": False, "error": str(exc)})
    ok = all(c["ok"] for c in checks)
    print(json.dumps({"ok": ok, "checks": checks}, ensure_ascii=False, indent=1))
    return 0 if ok else 1


def cmd_serve(config: Path) -> int:
    from gateway.service import build_server
    from gateway.tools import Gateway

    try:
        cfg = load(config)
        gateway = Gateway(cfg)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2
    except JournalError as exc:
        print(f"请求日志错误：{exc}", file=sys.stderr)
        return 2
    gateway.flush_request_audit()
    httpd = build_server(gateway)
    scheme = "https" if cfg.tls_cert else "http"
    print(f"cexg 监听 {scheme}://{cfg.host}:{cfg.port}/mcp", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def cmd_audit_verify(config: Path) -> int:
    from gateway.audit_chain import verify

    try:
        cfg = load(config)
    except ConfigError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    result = verify(cfg.state_dir / "audit.log")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


def cmd_gc(config: Path, days: float, apply: bool) -> int:
    from gateway import prune

    try:
        plan = prune.run(load(config), days, apply=apply)
    except (ConfigError, JournalError, prune.PruneError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    print(json.dumps(prune.report(plan, applied=apply), ensure_ascii=False, indent=1))
    return 0


def cmd_journal_reset(config: Path, reason: str) -> int:
    from gateway.state import StateStore, JournalError
    try:
        cfg = load(config)
        identity = StateStore(cfg.state_dir).reset_journal_identity(reason)
    except (ConfigError, JournalError, OSError) as exc:
        print(json.dumps({'ok': False, 'error': str(exc)}))
        return 2
    print(json.dumps({'ok': True, **identity}))
    return 0


def cmd_journal_gc(config: Path, holder: str, scope: str, through: int, apply: bool) -> int:
    from gateway.state import StateStore, JournalError
    try:
        cfg = load(config)
        store = StateStore(cfg.state_dir, cfg.lease_ttl_s)
        with store.bed_lock() as idle:
            if not idle:
                raise JournalError('bed busy; reconcile before sequence collection')
            count = store.gc_requests(through, holder, scope) if apply else store.count_gc_requests(through, holder, scope)
        print(json.dumps({'ok':True,'requests':count,'through_sequence':through,'applied':apply}))
        return 0
    except (ConfigError, JournalError, OSError) as exc:
        print(json.dumps({'ok':False,'error':str(exc)}))
        return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cexg", description="compile-excel 跳板机网关")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("serve", "check", "audit-verify", "gc", "journal-reset", "journal-gc"):
        p = sub.add_parser(name)
        p.add_argument("--config", required=True)
        if name == "check":
            p.add_argument("--upgrade", action="store_true", help="只核对升级设备、用例和脚本文件，不连接设备")
        if name == "journal-reset":
            p.add_argument("--reason", required=True)
        if name == 'journal-gc':
            p.add_argument('--holder', required=True)
            p.add_argument('--sequence-scope', required=True)
            p.add_argument('--through-sequence', required=True, type=int)
            p.add_argument('--apply', action='store_true')
        if name == "gc":
            p.add_argument("--days", type=float, default=30,
                           help="只清最近一次写入早于这么多天前的（默认 30）")
            p.add_argument("--apply", action="store_true", help="真删；不给只列出")
    sub.add_parser("sample-config")
    args = parser.parse_args(argv)
    if args.command == "sample-config":
        print(SAMPLE.read_text(encoding="utf-8"))
        return 0
    config = Path(args.config).expanduser()
    if args.command == 'journal-gc':
        return cmd_journal_gc(config,args.holder,args.sequence_scope,args.through_sequence,args.apply)
    if args.command == "journal-reset":
        return cmd_journal_reset(config, args.reason)
    if args.command == "audit-verify":
        return cmd_audit_verify(config)
    if args.command == "gc":
        return cmd_gc(config, args.days, args.apply)
    return cmd_serve(config) if args.command == "serve" else cmd_check(config, upgrade=args.upgrade)


if __name__ == "__main__":
    sys.exit(main())
