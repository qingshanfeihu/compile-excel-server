"""Generic precheck-readiness rules for provisioned_in_task services and verified protocol rejections."""
from __future__ import annotations

from dataclasses import replace
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import ssl
from threading import Thread
from types import SimpleNamespace

import pytest

from conftest import BUILD
from deploy.certs import ca_paths, issue
from deploy.sample_downloads import initialize as init_downloads, servers as download_servers
from gateway import bed, framework
from gateway.config import ConfigError, _services, load
from gateway.requirements import read_service
from gateway.tools import Gateway, _service_ready_for_dispatch
from test_gateway import ALICE, _lease


SAMPLE_DATA = b"synthetic precheck sample\r\n"
SAMPLE_FILE = {
    "path": "/sample.bin",
    "bytes": len(SAMPLE_DATA),
    "sha256": hashlib.sha256(SAMPLE_DATA).hexdigest(),
}


def _unused_loopback_port(sock_type: int = socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, sock_type) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _start_http_server(payload: bytes, *, status_by_path: dict[str, int] | None = None):
    requests: list[str] = []
    status_map = status_by_path or {"/sample.bin": 200}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            code = status_map.get(self.path, 404)
            self.send_response(code)
            body = payload if code == 200 else b"missing"
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, requests


def _start_https_auth_server(tmp_path, *, status: int = 401):
    cert, key = tmp_path / "cert.pem", tmp_path / "server.key"
    issue(tmp_path, ["127.0.0.1"], cert, key)
    ca = ca_paths(tmp_path)[0].read_bytes()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    requests: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(status)
            body = SAMPLE_DATA if status == 200 else b"denied"
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, requests, ca


def _binding(service: dict) -> str:
    raw = [
        service["host"],
        service["ip"],
        service["port"],
        service["proto"],
        service.get("auth_ref"),
        service.get("file", {}).get("path"),
    ]
    return hashlib.sha256(json.dumps(raw, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def test_provisioned_in_task_config_validation(fake_env, tmp_path, monkeypatch):
    base_http = {
        "name": "http-base",
        "host": "backend",
        "ip": "192.0.2.10",
        "proto": "http",
        "port": 8080,
        "file": dict(SAMPLE_FILE),
    }
    virt_https = {
        "name": "https-virtual",
        "host": "proxy",
        "ip": "192.0.2.20",
        "proto": "https",
        "port": 8443,
        "file": {**SAMPLE_FILE, "path": "/virtual/sample.bin"},
        "provisioned_in_task": True,
        "upstream": "http-base",
    }

    # Backwards compatibility: omitting both fields leaves them absent.
    plain = _services([base_http])[0]
    assert "provisioned_in_task" not in plain and "upstream" not in plain

    # Explicit provisioned_in_task=False without upstream is accepted.
    explicit_false = _services([{**base_http, "provisioned_in_task": False}])[0]
    assert explicit_false["provisioned_in_task"] is False and "upstream" not in explicit_false

    # Forward reference (virtual service listed before its upstream) and different file path with same bytes/sha256.
    parsed = _services([virt_https, base_http])
    assert parsed[0]["provisioned_in_task"] is True and parsed[0]["upstream"] == "http-base"

    # Non-file services with provisioned_in_task=True + upstream are also valid.
    tcp_base = {"name": "tcp-base", "host": "backend", "ip": "192.0.2.11", "proto": "tcp", "port": 9000}
    tcp_virt = {
        "name": "tcp-virtual",
        "host": "proxy",
        "ip": "192.0.2.21",
        "proto": "tcp",
        "port": 9443,
        "provisioned_in_task": True,
        "upstream": "tcp-base",
    }
    assert _services([tcp_base, tcp_virt])[1]["upstream"] == "tcp-base"

    # Invalid configurations must raise ConfigError.
    invalid_sets = [
        # Non-boolean provisioned_in_task
        [base_http, {**virt_https, "provisioned_in_task": 1}],
        [base_http, {**virt_https, "provisioned_in_task": "true"}],
        [base_http, {**virt_https, "provisioned_in_task": None}],
        # provisioned_in_task without name
        [base_http, {k: v for k, v in tcp_virt.items() if k != "name"}],
        # provisioned_in_task=True without upstream, empty upstream, non-string upstream, bad name
        [base_http, {k: v for k, v in virt_https.items() if k != "upstream"}],
        [base_http, {**virt_https, "upstream": ""}],
        [base_http, {**virt_https, "upstream": 123}],
        [base_http, {**virt_https, "upstream": "BAD_NAME"}],
        # upstream set without provisioned_in_task or with provisioned_in_task=False
        [base_http, {**tcp_virt, "provisioned_in_task": False}],
        [base_http, {k: v for k, v in tcp_virt.items() if k != "provisioned_in_task"}],
        [base_http, {**tcp_base, "upstream": ""}],
        # Self-reference
        [{**virt_https, "upstream": "https-virtual"}],
        # Missing upstream
        [{**virt_https, "upstream": "does-not-exist"}],
        # Chained provisioned_in_task upstream
        [
            base_http,
            virt_https,
            {
                "name": "https-chained",
                "host": "proxy",
                "ip": "192.0.2.22",
                "proto": "https",
                "port": 8444,
                "file": dict(SAMPLE_FILE),
                "provisioned_in_task": True,
                "upstream": "https-virtual",
            },
        ],
        # File declared on virtual service but absent on upstream
        [tcp_base, {**virt_https, "upstream": "tcp-base"}],
        # File bytes mismatch
        [{**base_http, "file": {**SAMPLE_FILE, "bytes": SAMPLE_FILE["bytes"] + 1}}, virt_https],
        # File sha256 mismatch
        [{**base_http, "file": {**SAMPLE_FILE, "sha256": "0" * 64}}, virt_https],
    ]
    for bad in invalid_sets:
        with pytest.raises(ConfigError):
            _services(bad)

    # Full TOML load + bed_topology hides internal provisioned_in_task/upstream fields.
    toml_extra = f"""
[[bed.services]]
name = "http-base"
host = "backend"
ip = "192.0.2.10"
proto = "http"
port = 8080
[bed.services.file]
path = "/sample.bin"
bytes = {SAMPLE_FILE['bytes']}
sha256 = "{SAMPLE_FILE['sha256']}"

[[bed.services]]
name = "https-virtual"
host = "proxy"
ip = "192.0.2.20"
proto = "https"
port = 8443
provisioned_in_task = true
upstream = "http-base"
[bed.services.file]
path = "/virtual/sample.bin"
bytes = {SAMPLE_FILE['bytes']}
sha256 = "{SAMPLE_FILE['sha256']}"
"""
    cfg_path = tmp_path / "provisioned.toml"
    cfg_path.write_text(fake_env["config"].read_text(encoding="utf-8") + toml_extra, encoding="utf-8")
    cfg = load(cfg_path)
    assert cfg.bed_services[1]["provisioned_in_task"] is True
    assert cfg.bed_services[1]["upstream"] == "http-base"
    monkeypatch.setattr(bed, "collect", lambda c, **_kw: {
        "topology": {"devices": []}, "sha256": "a" * 64, "rag_md": "", "observation": {}})
    gw = Gateway(cfg)
    topo = gw.call(ALICE, "bed_topology", {**_lease(gw), "refresh": True})
    assert topo["ok"] is True
    for item in topo["services"]:
        assert "provisioned_in_task" not in item and "upstream" not in item


def test_read_service_provisioned_in_task_keeps_baseline_honest_and_reads_upstream():
    server, thread, requests = _start_http_server(SAMPLE_DATA)
    closed_port = _unused_loopback_port()
    try:
        upstream_spec = {
            "name": "http-base",
            "host": "backend",
            "ip": "127.0.0.1",
            "proto": "http",
            "port": server.server_port,
            "file": dict(SAMPLE_FILE),
        }
        virtual_spec = {
            "name": "https-virtual",
            "host": "proxy",
            "ip": "127.0.0.1",
            "proto": "https",
            "port": closed_port,
            "file": {**SAMPLE_FILE, "path": "/virtual/sample.bin"},
            "provisioned_in_task": True,
            "upstream": "http-base",
        }
        services = _services([upstream_spec, virtual_spec])
        cfg = SimpleNamespace(bed_services=services, sample_directory=None)

        reading = read_service(services[1], cfg=cfg)
        assert reading["name"] == "https-virtual"
        assert reading["ok"] is None and reading["available"] is None
        assert "authenticated" not in reading and "file" not in reading
        assert reading["binding_sha256"] == _binding(services[1])
        assert reading["provisioned_in_task"] is True
        assert reading["upstream"]["name"] == "http-base"
        assert reading["upstream"]["ok"] is True and reading["upstream"]["available"] is True
        assert reading["upstream"]["binding_sha256"] == _binding(services[0])
        assert reading["upstream"]["file"] == {"bytes": SAMPLE_FILE["bytes"], "sha256": SAMPLE_FILE["sha256"]}
        assert requests == ["/sample.bin"]

        # Without cfg.bed_services, upstream cannot be resolved and stays absent.
        detached = read_service(services[1])
        assert detached["ok"] is None and detached["available"] is None
        assert detached["provisioned_in_task"] is True and "upstream" not in detached
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_env_prepare_provisioned_in_task_dispatch_readiness_and_auth_block_guard(fake_env, tmp_path, monkeypatch):
    gw = fake_env["gateway"]
    monkeypatch.setattr(framework, "device_reachable", lambda ip, **_: True)
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
        "output": f"Software Version : {BUILD}\n"})
    lease = _lease(gw)

    server, thread, requests = _start_http_server(SAMPLE_DATA)
    closed_port = _unused_loopback_port()
    try:
        upstream_spec = {
            "name": "http-base",
            "host": "backend",
            "ip": "127.0.0.1",
            "proto": "http",
            "port": server.server_port,
            "file": dict(SAMPLE_FILE),
        }
        virtual_spec = {
            "name": "https-virtual",
            "host": "proxy",
            "ip": "127.0.0.1",
            "proto": "https",
            "port": closed_port,
            "file": {**SAMPLE_FILE, "path": "/virtual/sample.bin"},
            "provisioned_in_task": True,
            "upstream": "http-base",
        }
        gw.cfg = replace(gw.cfg, bed_services=_services([upstream_spec, virtual_spec]))

        # Dispatch env_prepare: ready=True while provisioned_in_task reading stays ok=None/available=None.
        prepared = gw.call(ALICE, "env_prepare", {**lease, "device_build": BUILD, "services": ["https-virtual"]})
        assert prepared["ok"] is True and prepared["ready"] is True, prepared
        svc_check = [c for c in prepared["checks"] if c["check"] == "service"]
        assert svc_check == [{"check": "service", "ok": True, "detail": "https-virtual"}]
        row = prepared["services"][0]
        assert row["ok"] is None and row["available"] is None and row["provisioned_in_task"] is True
        assert row["upstream"]["ok"] is True and row["upstream"]["available"] is True
        assert requests == ["/sample.bin"]

        # Raw services_only=True stays completely untouched (no ready flag, ok=None).
        raw_only = gw.call(ALICE, "env_prepare", {**lease, "services": ["https-virtual"], "services_only": True})
        assert raw_only["ok"] is True and "ready" not in raw_only
        assert raw_only["services"][0]["ok"] is None and raw_only["services"][0]["available"] is None
        assert raw_only["services"][0]["provisioned_in_task"] is True
        assert raw_only["services"][0]["upstream"]["ok"] is True
        assert requests == ["/sample.bin", "/sample.bin"]

        # Requesting both upstream and virtual in one call probes the upstream only once.
        both = gw.call(ALICE, "env_prepare", {**lease, "device_build": BUILD, "services": ["http-base", "https-virtual"]})
        assert both["ok"] is True and both["ready"] is True
        assert requests == ["/sample.bin", "/sample.bin", "/sample.bin"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()

    # Upstream down (connection refused) -> ready=False while virtual reading keeps ok=None.
    down = gw.call(ALICE, "env_prepare", {**lease, "device_build": BUILD, "services": ["https-virtual"]})
    assert down["ok"] is True and down["ready"] is False, down
    assert down["services"][0]["ok"] is None and down["services"][0]["available"] is None
    assert down["services"][0]["upstream"]["ok"] is False and down["services"][0]["upstream"]["available"] is False

    # Upstream auth failure activates _blocked_service_auth and prevents login retries on subsequent reads.
    auth_server, auth_thread, auth_requests, ca = _start_https_auth_server(tmp_path, status=401)
    try:
        sample_root = tmp_path / "samples"
        sample_root.mkdir(mode=0o700)
        up_auth = {
            "name": "https-auth-base",
            "host": "backend",
            "ip": "127.0.0.1",
            "proto": "https",
            "port": auth_server.server_port,
            "auth_ref": "vault:upstream-auth",
            "tls_ca_sha256": hashlib.sha256(ca).hexdigest(),
            "file": dict(SAMPLE_FILE),
        }
        virt_auth = {
            "name": "https-auth-virtual",
            "host": "proxy",
            "ip": "127.0.0.1",
            "proto": "https",
            "port": closed_port,
            "file": dict(SAMPLE_FILE),
            "provisioned_in_task": True,
            "upstream": "https-auth-base",
        }
        parsed = _services([up_auth, virt_auth])
        pin = _binding(parsed[0])
        tls_dir = sample_root / "tls" / pin
        (sample_root / "tls").mkdir(mode=0o700)
        tls_dir.mkdir(mode=0o700)
        (tls_dir / "ca.pem").write_bytes(ca)
        (tls_dir / "ca.pem").chmod(0o600)

        gw.cfg = replace(gw.cfg, bed_services=parsed, sample_directory=sample_root)
        gw._service_authorization = lambda ref: "Bearer synthetic-token"

        first = gw.call(ALICE, "env_prepare", {**lease, "device_build": BUILD, "services": ["https-auth-virtual"]})
        assert first["ok"] is True and first["ready"] is False, first
        assert first["services"][0]["ok"] is None and first["services"][0]["available"] is None
        assert first["services"][0]["upstream"]["authenticated"] is False
        assert first["services"][0]["upstream"]["ok"] is False
        assert auth_requests == ["/sample.bin"]

        second = gw.call(ALICE, "env_prepare", {**lease, "device_build": BUILD, "services": ["https-auth-virtual"]})
        assert second["ok"] is True and second["ready"] is False, second
        assert second["services"][0]["upstream"] == {"name": "https-auth-base", "available": None, "ok": None}
        assert auth_requests == ["/sample.bin"], "blocked upstream auth_ref must never be retried"

        direct = gw.call(ALICE, "env_prepare", {**lease, "services": ["https-auth-base"], "services_only": True})
        assert direct["ok"] is True and direct["services"] == [{"name": "https-auth-base", "available": None, "ok": None}]
        assert auth_requests == ["/sample.bin"]
    finally:
        auth_server.shutdown()
        auth_server.server_close()
        auth_thread.join()


def test_env_prepare_verified_client_rejection_ready_for_dispatch_and_raw_services_only(fake_env, tmp_path, monkeypatch):
    gw = fake_env["gateway"]
    sample_root = tmp_path / "samples"
    sample_root.mkdir(mode=0o700)

    refusal_text = "Protocol file not supported or disabled"
    refusal_sha = hashlib.sha256(refusal_text.encode("utf-8")).hexdigest()
    declaration = {
        "response_sha256": refusal_sha,
        "source": "src:" + "d" * 64,
        "applications": ["file"],
    }
    local_spec = {
        "name": "local-asset",
        "host": "APV0",
        "ip": "127.0.0.1",
        "proto": "file",
        "port": 0,
        "device_index": 0,
        "file": dict(SAMPLE_FILE),
    }
    (sample_root / "fixture.json").write_text(json.dumps({
        "device_files": [{k: local_spec[k] for k in ("device_index", "host", "ip", "file")}],
        "file_rejections": [declaration],
    }), encoding="utf-8")

    server, thread, _ = _start_http_server(SAMPLE_DATA)
    closed_port = _unused_loopback_port()
    try:
        http_base = {
            "name": "http-base",
            "host": "backend",
            "ip": "127.0.0.1",
            "proto": "http",
            "port": server.server_port,
            "file": dict(SAMPLE_FILE),
        }
        https_virt = {
            "name": "https-virtual",
            "host": "proxy",
            "ip": "127.0.0.1",
            "proto": "https",
            "port": closed_port,
            "file": dict(SAMPLE_FILE),
            "provisioned_in_task": True,
            "upstream": "http-base",
        }
        gw.cfg = replace(gw.cfg, bed_services=_services([local_spec, http_base, https_virt]), sample_directory=sample_root)

        def fake_probe(cfg, cmd, build, idx):
            if cmd == 'curl "--version"':
                return {"reached_device": True, "output": "curl 8.4.0 (synthetic)\nProtocols: file http https\n"}
            if cmd == 'curl "file:///sample.bin"':
                return {
                    "reached_device": True,
                    "response_sha256": refusal_sha,
                    "response_lines": [refusal_text],
                }
            return {"reached_device": True, "output": f"Software Version : {BUILD}\n"}

        monkeypatch.setattr(framework, "device_reachable", lambda ip, **_: True)
        monkeypatch.setattr(framework, "probe", fake_probe)
        lease = _lease(gw)

        # Full env_prepare: verified client_rejection, healthy normal service, and provisioned_in_task with healthy upstream all pass.
        prepared = gw.call(ALICE, "env_prepare", {
            **lease,
            "device_build": BUILD,
            "services": ["local-asset", "http-base", "https-virtual"],
        })
        assert prepared["ok"] is True and prepared["ready"] is True, prepared
        service_checks = {c["detail"]: c["ok"] for c in prepared["checks"] if c["check"] == "service"}
        assert service_checks == {"local-asset": True, "http-base": True, "https-virtual": True}
        by_name = {s["name"]: s for s in prepared["services"]}
        assert by_name["local-asset"]["ok"] is False and by_name["local-asset"]["available"] is False
        assert by_name["local-asset"]["client_rejection"] == declaration
        assert by_name["https-virtual"]["ok"] is None and by_name["https-virtual"]["available"] is None
        assert by_name["http-base"]["ok"] is True and by_name["http-base"]["available"] is True

        # services_only=True preserves raw readings (no ready flag, local-asset ok=False, https-virtual ok=None).
        raw_only = gw.call(ALICE, "env_prepare", {
            **lease,
            "services": ["local-asset", "https-virtual"],
            "services_only": True,
        })
        assert raw_only["ok"] is True and "ready" not in raw_only
        raw_by_name = {s["name"]: s for s in raw_only["services"]}
        assert raw_by_name["local-asset"]["ok"] is False and raw_by_name["local-asset"]["available"] is False
        assert raw_by_name["local-asset"]["client_rejection"] == declaration
        assert raw_by_name["https-virtual"]["ok"] is None and raw_by_name["https-virtual"]["available"] is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_negative_controls_unverified_failures_and_malformed_readings_stay_not_ready(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    monkeypatch.setattr(framework, "device_reachable", lambda ip, **_: True)
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
        "output": f"Software Version : {BUILD}\n"})
    lease = _lease(gw)

    # End-to-end: connection refused on HTTP produces ok=False, available=False without client_rejection -> ready=False.
    closed_port = _unused_loopback_port()
    dead_http = {
        "name": "dead-http",
        "host": "backend",
        "ip": "127.0.0.1",
        "proto": "http",
        "port": closed_port,
        "file": dict(SAMPLE_FILE),
    }
    unread_file = {
        "name": "unread-file",
        "host": "client",
        "ip": "192.0.2.30",
        "proto": "file",
        "port": 0,
        "file": dict(SAMPLE_FILE),
    }
    gw.cfg = replace(gw.cfg, bed_services=_services([dead_http, unread_file]))

    refused = gw.call(ALICE, "env_prepare", {**lease, "device_build": BUILD, "services": ["dead-http"]})
    assert refused["ok"] is True and refused["ready"] is False, refused
    assert refused["services"][0]["ok"] is False and refused["services"][0]["available"] is False
    assert "client_rejection" not in refused["services"][0]

    unread = gw.call(ALICE, "env_prepare", {**lease, "device_build": BUILD, "services": ["unread-file"]})
    assert unread["ok"] is True and unread["ready"] is False, unread
    assert unread["services"][0]["ok"] is None and unread["services"][0]["available"] is None

    unregistered = gw.call(ALICE, "env_prepare", {**lease, "device_build": BUILD, "services": ["missing-svc"]})
    assert unregistered["ok"] is True and unregistered["ready"] is False, unregistered
    assert unregistered["services"][0]["registered"] is False

    # Pure unit checks for _service_ready_for_dispatch.
    valid_hex = "a" * 64
    valid_up_hex = "b" * 64
    valid_rejection = {
        "response_sha256": "c" * 64,
        "source": "src:" + "d" * 64,
        "applications": ["file"],
    }
    valid_upstream = {
        "name": "base",
        "available": True,
        "ok": True,
        "binding_sha256": valid_up_hex,
    }

    assert _service_ready_for_dispatch({
        "name": "ok-svc", "available": True, "ok": True, "binding_sha256": valid_hex,
    }) is True
    assert _service_ready_for_dispatch({
        "name": "rej-svc", "available": False, "ok": False, "binding_sha256": valid_hex,
        "response_sha256": "c" * 64, "client_rejection": valid_rejection,
    }) is True
    assert _service_ready_for_dispatch({
        "name": "virt-svc", "available": None, "ok": None, "binding_sha256": valid_hex,
        "provisioned_in_task": True, "upstream": valid_upstream,
    }) is True

    negatives = [
        # Missing / invalid binding_sha256 or registered=False
        {"name": "x", "registered": False, "available": True, "ok": True, "binding_sha256": valid_hex},
        {"name": "x", "available": True, "ok": True},
        {"name": "x", "available": True, "ok": True, "binding_sha256": "A" * 64},
        {"name": "x", "available": True, "ok": True, "binding_sha256": "abc"},
        # ok=True without available=True
        {"name": "x", "available": None, "ok": True, "binding_sha256": valid_hex},
        {"name": "x", "available": False, "ok": True, "binding_sha256": valid_hex},
        # Unverified ok=False
        {"name": "x", "available": False, "ok": False, "binding_sha256": valid_hex},
        {"name": "x", "available": True, "ok": False, "binding_sha256": valid_hex, "client_rejection": valid_rejection},
        # Malformed client_rejection
        {"name": "x", "available": False, "ok": False, "binding_sha256": valid_hex, "client_rejection": "bad"},
        {"name": "x", "available": False, "ok": False, "binding_sha256": valid_hex,
         "client_rejection": {**valid_rejection, "response_sha256": "short"}},
        {"name": "x", "available": False, "ok": False, "binding_sha256": valid_hex,
         "response_sha256": "e" * 64, "client_rejection": valid_rejection},
        {"name": "x", "available": False, "ok": False, "binding_sha256": valid_hex,
         "client_rejection": {**valid_rejection, "source": "doc:" + "d" * 64}},
        {"name": "x", "available": False, "ok": False, "binding_sha256": valid_hex,
         "client_rejection": {**valid_rejection, "applications": []}},
        {"name": "x", "available": False, "ok": False, "binding_sha256": valid_hex,
         "client_rejection": {**valid_rejection, "applications": ["file", "file"]}},
        # Unread without provisioned_in_task
        {"name": "x", "available": None, "ok": None, "binding_sha256": valid_hex, "upstream": valid_upstream},
        # provisioned_in_task with non-None baseline or invalid upstream
        {"name": "x", "available": True, "ok": True, "binding_sha256": valid_hex,
         "provisioned_in_task": True, "upstream": valid_upstream},
        {"name": "x", "available": False, "ok": False, "binding_sha256": valid_hex,
         "provisioned_in_task": True, "upstream": valid_upstream},
        {"name": "x", "available": None, "ok": None, "binding_sha256": valid_hex,
         "provisioned_in_task": True},
        {"name": "x", "available": None, "ok": None, "binding_sha256": valid_hex,
         "provisioned_in_task": True, "upstream": {**valid_upstream, "ok": False}},
        {"name": "x", "available": None, "ok": None, "binding_sha256": valid_hex,
         "provisioned_in_task": True, "upstream": {**valid_upstream, "ok": None}},
        {"name": "x", "available": None, "ok": None, "binding_sha256": valid_hex,
         "provisioned_in_task": True, "upstream": {**valid_upstream, "available": False}},
        {"name": "x", "available": None, "ok": None, "binding_sha256": valid_hex,
         "provisioned_in_task": True, "upstream": {**valid_upstream, "registered": False}},
        {"name": "x", "available": None, "ok": None, "binding_sha256": valid_hex,
         "provisioned_in_task": True, "upstream": {**valid_upstream, "binding_sha256": "bad"}},
        {"name": "x", "available": None, "ok": None, "binding_sha256": valid_hex,
         "provisioned_in_task": True, "upstream": {**valid_upstream, "provisioned_in_task": True}},
        {"name": "base", "available": None, "ok": None, "binding_sha256": valid_hex,
         "provisioned_in_task": True, "upstream": valid_upstream},
    ]
    for bad in negatives:
        assert _service_ready_for_dispatch(bad) is False, bad


def test_ftps_provisioned_in_task_uses_authenticated_ftp_upstream(fake_env, tmp_path, monkeypatch):
    base = tmp_path / "downloads"
    base.mkdir(mode=0o700)
    data = b"ftps-upstream-sample\r\n"
    spec = {"path": "/sample.txt", "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    ftp_port = _unused_loopback_port(socket.SOCK_STREAM)
    tftp_port = _unused_loopback_port(socket.SOCK_DGRAM)
    (base / "sample.txt").write_bytes(data)
    (base / "sample.txt").chmod(0o600)
    (base / "tftp.txt").write_bytes(data)
    (base / "tftp.txt").chmod(0o600)
    values = {
        "bind": "127.0.0.1",
        "clients": ["127.0.0.1"],
        "host": "backend",
        "ftp": {**spec, "port": ftp_port, "auth_ref": "vault:ftp-base"},
        "tftp": {**spec, "path": "/tftp.txt", "port": tftp_port},
    }
    (base / "downloads.json").write_text(json.dumps(values), encoding="utf-8")
    (base / "downloads.json").chmod(0o600)
    mask = os.umask(0o077)
    try:
        init_downloads(base)
    finally:
        os.umask(mask)
    running = download_servers(base)
    threads = [Thread(target=srv.serve_forever, daemon=True) for srv in running]
    for thread in threads:
        thread.start()

    try:
        ftp_base = {
            "name": "ftp-base",
            "host": "backend",
            "ip": "127.0.0.1",
            "proto": "ftp",
            "port": ftp_port,
            "auth_ref": "vault:ftp-base",
            "file": dict(spec),
        }
        ftps_virt = {
            "name": "ftps-virtual",
            "host": "proxy",
            "ip": "127.0.0.1",
            "proto": "ftps",
            "port": _unused_loopback_port(),
            "auth_ref": "vault:ftp-base",
            "file": dict(spec),
            "provisioned_in_task": True,
            "upstream": "ftp-base",
        }
        gw = fake_env["gateway"]
        gw.cfg = replace(gw.cfg, bed_services=_services([ftp_base, ftps_virt]), sample_directory=tmp_path)
        monkeypatch.setattr(framework, "device_reachable", lambda ip, **_: True)
        monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
            "output": f"Software Version : {BUILD}\n"})
        lease = _lease(gw)

        prepared = gw.call(ALICE, "env_prepare", {**lease, "device_build": BUILD, "services": ["ftps-virtual"]})
        assert prepared["ok"] is True and prepared["ready"] is True, prepared
        row = prepared["services"][0]
        assert row["name"] == "ftps-virtual"
        assert row["ok"] is None and row["available"] is None
        assert "authenticated" not in row and "file" not in row
        assert row["provisioned_in_task"] is True
        assert row["upstream"]["name"] == "ftp-base"
        assert row["upstream"]["ok"] is True and row["upstream"]["available"] is True
        assert row["upstream"]["authenticated"] is True
        assert row["upstream"]["file"] == {"bytes": spec["bytes"], "sha256": spec["sha256"]}
    finally:
        for srv in running:
            srv.shutdown()
            srv.server_close()
        for thread in threads:
            thread.join()
