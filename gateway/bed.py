"""Topology facts for this test environment (network_topology.json): the gateway runs on the jumphost,
collects local facts, and synthesizes them with the same pure functions as the InfoTest generator.

Authoring checks (reachability, VIP choice, trigger-host/target subnet match, real server address)
read this file (engine env_facts). InfoTest collects over one SSH hop from a workstation through
the jumphost; this gateway collects directly:
- Local jumphost: ``ip -o addr show`` (L2 domains) and ``arp -an`` (observation only);
- Hosts in conf ``[env]``: the agent logs in with the framework's literal credentials and runs
  ``ip -o addr show``;
- Devices under test (CLI without ``ip``): read-only probe ``show ip address``, passed to the
  synthesizer as an overlay bound to this test environment's ``ssh_ips``. Unreachable devices
  go to observations only; addresses from another test environment are never substituted.
Synthesis functions come from cex_core (extracted from InfoTest scripts/gen_network_topology.py),
without rewriting them.
"""

from __future__ import annotations

import hashlib
import importlib
import ipaddress
import json
import re
import subprocess
import sys
from typing import Any, Callable

from . import framework
from .config import GatewayConfig

_ADDR_LINE = re.compile(r'^ip address "(?P<port>[^"]+)"\s+(?P<ip>\S+)\s+(?P<mask>\S+)\s*$')


def _generator():
    """The extracted engine imports itself as top-level ``cex_core``; in the gateway it lives at ``gateway.vendor.cex_core``."""
    if "cex_core" not in sys.modules:
        sys.modules["cex_core"] = importlib.import_module("gateway.vendor.cex_core")
    return importlib.import_module("cex_core.engine.scripts.gen_network_topology")


def _local(argv: list[str]) -> dict[str, Any]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raw_out, raw_err = getattr(exc, "stdout", None), getattr(exc, "stderr", None)
        return {
            "error": f"{type(exc).__name__}: {exc}",
            "stdout": raw_out.decode("utf-8", "replace") if isinstance(raw_out, bytes) else (raw_out or ""),
            "stderr": raw_err.decode("utf-8", "replace") if isinstance(raw_err, bytes) else (raw_err or ""),
        }
    return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


def parse_show_ip_address(text: str) -> dict[str, dict[str, str]]:
    """``show ip address`` -> {port: {"ipv4": cidr, "ipv6": cidr}} (APV CLI output format)."""
    ports: dict[str, dict[str, str]] = {}
    for line in text.splitlines():
        m = _ADDR_LINE.match(line.strip())
        if not m:
            continue
        ip, mask = m.group("ip"), m.group("mask")
        try:
            if ":" in ip:
                cidr = str(ipaddress.ip_interface(f"{ip}/{int(mask)}"))
                ports.setdefault(m.group("port"), {})["ipv6"] = cidr
            else:
                cidr = str(ipaddress.ip_interface(f"{ip}/{mask}"))
                ports.setdefault(m.group("port"), {})["ipv4"] = cidr
        except ValueError:
            continue
    return ports


def apv_overlay(gen: Any, conf: Any, show_ip: dict[int, str]) -> dict[str, Any]:
    """Build an overlay of probed device interfaces bound to this test environment's conf ssh_ips (the only form synthesis accepts)."""
    devices = []
    for index, ip in enumerate(conf.device_ips):
        text = show_ip.get(index)
        if not text:
            continue
        ports = parse_show_ip_address(text)
        if not ports:
            continue
        name = conf.device_names[index] if index < len(conf.device_names) else f"APV{index}"
        devices.append({
            "name": name, "type": gen.device_type(name),
            "ipv4": sorted(p["ipv4"] for p in ports.values() if p.get("ipv4")),
            "ipv6": sorted(p["ipv6"] for p in ports.values() if p.get("ipv6")),
            "interfaces": {port: dict(sorted(v.items())) for port, v in sorted(ports.items())},
        })
    return {"applies_to": {"device_ssh_ips": list(conf.device_ips)}, "devices": devices}


def interface_fingerprint(gen: Any, conf: Any, hosts: dict[str, Any],
                          live: dict[str, Any], verified: set[str]) -> str | None:
    """Bind the live interfaces, including the management network omitted from authoring."""
    rows: dict[str, list[str]] = {}
    for key, endpoint in conf.hosts.items():
        name = gen.canonical_device_name(key).lower()
        addresses = [a.cidr for a in hosts.get(key, ()) if not a.cidr.lower().startswith("fe80:")]
        if name in rows or endpoint.split("/")[0] not in [c.split("/")[0] for c in addresses]:
            return None
        rows[name] = sorted(addresses)
    if not verified or len(verified) != len(conf.device_ips):
        return None
    for item in live["devices"]:
        name = item["name"].lower()
        if name in rows or item["name"] not in verified:
            return None
        rows[name] = sorted(item["ipv4"] + item["ipv6"])
    data = json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def collect(cfg: GatewayConfig, *, hosts: Callable[[dict[str, str]], dict[str, Any]],
            probe_show_ip: Callable[[int], str | dict[str, Any]],
            reachable: Callable[[str], bool]) -> dict[str, Any]:
    gen = _generator()
    raw = cfg.conf_path.read_text(encoding="utf-8", errors="replace")
    conflicts = [n for n, ln in enumerate(raw.splitlines(), 1)
                 if ln.strip().startswith(("<<<<<<", "======", ">>>>>>"))]
    if conflicts:
        raise ValueError(f"framework conf has git conflict marker(s) at line(s) {conflicts}: {cfg.conf_path.name}")
    conf = gen.parse_conf(raw)
    host_errors: dict[str, Any] = {}

    def read_local(key: str, argv: list[str]) -> str:
        res = _local(argv)
        if isinstance(res, str):
            return res
        rc = res.get("returncode")
        stderr = res.get("stderr") if isinstance(res.get("stderr"), str) else ""
        if res.get("error") or (rc is not None and rc != 0) or stderr.strip():
            host_errors[key] = {k: res[k] for k in ("error", "returncode", "stderr", "stdout") if k in res}
            return ""
        return res.get("stdout") or ""

    addresses = gen.parse_ip_addr(read_local("jumphost_ip", ["ip", "-o", "addr", "show"]))
    neighbors = gen.parse_arp(read_local("jumphost_arp", ["arp", "-an"]))
    domains = gen.group_l2_domains(addresses, neighbors)

    probed = hosts(dict(conf.hosts))
    host_addresses: dict[str, Any] = {}
    for name, v in sorted(probed.items()):
        exit_code = v.get("exit_code")
        stderr = v.get("stderr") if isinstance(v.get("stderr"), str) else ""
        has_bad_exit = exit_code is not None and exit_code != 0
        has_stderr = bool(stderr.strip())
        if v.get("error") or v.get("truncated") or has_bad_exit or has_stderr:
            if v.get("error") and not (has_bad_exit or has_stderr or v.get("truncated")):
                host_errors[name] = v["error"]
            else:
                host_errors[name] = {
                    k: v[k] for k in ("error", "exit_code", "stderr", "truncated", "note", "stdout", "output")
                    if k in v
                }
            continue
        if v.get("output"):
            host_addresses[name] = gen.parse_ip_addr(v["output"])
    show_ip: dict[int, str] = {}
    unreachable_apv: list[str] = []
    device_probe_errors: dict[str, dict[str, Any]] = {}
    device_probe_notes: dict[str, str] = {}
    device_probe_meta: dict[int, dict[str, Any]] = {}
    probe_keys = ("error", "truncated", "note", "syntax_error", "reached_device", "output",
                  "raw_output", "raw_output_encoding", "raw_output_base64",
                  "tried_addresses", "address_used", "observed_serial", "expected_serial",
                  "serial_check", "serial_verified")
    meta_keys = ("address_used", "tried_addresses", "serial_verified")
    for index, ip in enumerate(conf.device_ips):
        name = conf.device_names[index] if index < len(conf.device_names) else f"APV{index}"
        candidates = framework.device_candidate_ips(cfg, index, ip, conf.device_names)
        if any(reachable(cand) for cand in candidates):
            probed_apv = probe_show_ip(index)
            if isinstance(probed_apv, dict):
                if (probed_apv.get("error") or probed_apv.get("truncated")
                        or probed_apv.get("syntax_error") or probed_apv.get("reached_device") is False):
                    device_probe_errors[name] = {
                        "ip": ip, **{k: probed_apv[k] for k in probe_keys if k in probed_apv},
                    }
                else:
                    if probed_apv.get("note"):
                        device_probe_notes[name] = probed_apv["note"]
                    meta = {k: probed_apv[k] for k in meta_keys if k in probed_apv}
                    if meta:
                        device_probe_meta[index] = meta
                    show_ip[index] = probed_apv.get("output") or ""
            else:
                show_ip[index] = probed_apv
        else:
            unreachable_apv.append(ip)
            device_probe_errors[name] = {
                "ip": ip,
                "error": "all candidate addresses unreachable",
                "reached_device": False,
                "tried_addresses": [
                    {"ip": cand, "role": "primary" if pos == 0 else "backup", "reachable": False}
                    for pos, cand in enumerate(candidates)
                ],
            }

    live = apv_overlay(gen, conf, show_ip)
    topology = gen.build_topology(conf=conf, jumphost_addresses=addresses, domains=domains,
                                  host_addresses=host_addresses,
                                  overlay=live, previous=None)
    gen.assign_domain_members(domains, topology["devices"])
    for record, domain in zip(topology["_l2_domains"], domains, strict=True):
        record["members"] = list(domain.members)
    # The shared generator treats every overlay as historical. Only this gateway knows
    # which complete, address-bound CLI readings produced the exact entries it kept.
    verified: set[str] = set()
    probes = []
    for index, ip in enumerate(conf.device_ips):
        name = conf.device_names[index] if index < len(conf.device_names) else f"APV{index}"
        readings = [d for d in live["devices"] if d["name"] == name]
        entries = [d for d in topology["devices"] if d["name"] == name]
        bound = (len(readings) == 1 and conf.device_ips.count(ip) == 1
                 and gen.entry_covers_management_ip(readings[0], ip))
        matched = bound and entries == readings
        probes.append({"device_index": index, "name": name, "output": bool(show_ip.get(index)),
                       "interfaces": len(readings[0]["interfaces"]) if len(readings) == 1 else 0,
                       "management_ip_matched": bound, "topology_matched": matched,
                       **device_probe_meta.get(index, {})})
        if matched:
            verified.add(name)
    observation = {
        "interfaces_sha256": interface_fingerprint(gen, conf, host_addresses, live, verified),
        "device_probes": probes,
        "unprobed_devices": [name for name in topology.pop("_unprobed_this_run", []) if name not in verified],
        "host_key_mismatch_devices": sorted(gen.canonical_device_name(k)
                                            for k, v in probed.items()
                                            if v.get("error") == "host_key_mismatch"),
        "host_errors": host_errors,
        "unreachable_devices": unreachable_apv,
        "unregistered_neighbours": gen.unregistered_neighbours(domains, neighbors,
                                                               topology["devices"]),
        **({"device_probe_errors": device_probe_errors} if device_probe_errors else {}),
        **({"device_probe_notes": device_probe_notes} if device_probe_notes else {}),
    }
    topology["_bed"] = {"conf": cfg.conf_name, "build": cfg.build}
    text = json.dumps(topology, ensure_ascii=False, indent=2) + "\n"
    return {"topology": topology, "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "rag_md": gen.render_rag_md(topology), "observation": observation}
