"""Regression tests for porting e058379..42da1e4 gateway fixes onto 76700c4 without truncation, redaction or bed.py changes.

Every test here must fail (RED) on 76700c4 and pass (GREEN) after the patch:
1. Bed host read-only probing (71a21e3, 67f6bd8, 1ee483c, 87b1016, 59029d1, 39e9954, 806398b), with NO 256 KiB cap and NO redaction.
2. APV engineer/config level retry on caret-only replies (ff1186d, f05ecfc, 553cbdf), explicitly WITHOUT sending 'config ter force'.
3. Rules file identity in tools/list and env_prepare (e5bafba).
4. Deterministic upgrade_inventory and cexg check --upgrade (f3a4978).
5. Workbook and request body self-imposed limits removed; SERVER_INFO['version'] == '0.6.14'.
6. Linear SSH prompt scan window without truncating output (758d091, 03cd286, 1309275).
7. cexg.service.example Restart=always (beb37e9).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import socket
import sys
import time
import types
import urllib.request
import zipfile
from pathlib import Path

import pytest

from conftest import BUILD, GRAMMAR, RUN_TOKEN, make_workbook
from gateway import framework, gates, service
from gateway.agent import jumphost_agent
from gateway.tools import TOOL_SPECS, ToolError
from test_gateway import ALICE, BOB, _lease

ALLOWED_LINUX = [
    "sed --quiet --expression='1,5p' /etc/hosts",
    "sed --silent --expression '1p' /etc/hosts",
    "sed -ne'1p' /etc/hosts",
    "sed -n -- '1p' /etc/hosts",
    "awk --field-separator=: --source='{print $1}' /etc/passwd",
    "awk -F: '{print $1}' /etc/passwd",
    "date --date=now +%s",
    "sort --key=1 /etc/hosts",
    "uniq --skip-fields=1 /etc/hosts",
    "grep --regexp='--output' /etc/hosts",
    "cat -- --output",
    "ls --color=never /etc/hosts",
    "file --magic-file=/usr/share/misc/magic /bin/sh",
    "ss --tcp --numeric",
    "df --no-sync --total",
    "arp --numeric",
    "openssl x509 -in /etc/ssl/cert.pem -noout -subject -nameopt RFC2253",
    "uname -s",
    "ip -o -4 addr show",
    "uname -sr; which curl nghttp h2load openssl tcpdump; ss -tlnp",
    "ss -tlnp 2>&1 | grep -E ':80|:443' | head -n 20",
    "ls /etc/nginx && cat /etc/nginx/nginx.conf | wc -l",
    "which nghttp || which curl",
    "echo ok",
    "echo --literal-arg",
    "ip route get 192.0.2.1",
    "awk '/a|b/' /etc/hosts",
    "awk '{print ($1 > 5)}' /etc/hosts",
    "sed -n '1,5p' /etc/hosts",
]

FORBIDDEN_LINUX = [
    'awk \'@include "/tmp/example"\'',
    'awk \'@load "example"\'',
    'awk \'!/"/{system("touch MADE")}\' /etc/hosts',
    'awk \'/[/]"/{system("touch MADE")}#"/\' /etc/hosts',
    'awk \'BEGIN{f="system";@f("touch MADE")}\'',
    'awk \'BEGIN{print /;/ > "MADE"}\'',
    'awk \'{1e1getline < "x"; print}\' /etc/hosts',
    "sed -n ':a e touch MADE' /etc/hosts",
    "sed -n 'ba' /etc/hosts",
    "sed -n '{p}' /etc/hosts",
    "sed -n 'y/a/b/' /etc/hosts",
    "sed -n '1,5' /etc/hosts",
    "sed -n '1,p' /etc/hosts",
    "sed -n '1w /tmp/example' -e p /etc/hosts",
    "sed -n --in=.bak p /etc/hosts",
    "sed -n --in-place=.bak p /etc/hosts",
    "sed --qui -n p /etc/hosts",
    "sed -n --ex p /etc/hosts",
    "sed -n 's/a/b/e' /etc/hosts",
    "sed -n '/x/e id' /etc/hosts",
    "sed -n '1r /etc/passwd' /etc/hosts",
    "sort --out=/tmp/example /etc/hosts",
    "sort -no/tmp/example /etc/hosts",
    "sort --ke=1 /etc/hosts",
    "date --s=now",
    "date --set now",
    "awk --fil=/tmp/example",
    'awk \'BEGIN{system("id")}\'',
    'awk \'{print $1 > "/tmp/x"}\' /etc/hosts',
    "arp --set=192.0.2.1",
    "ss -K",
    "ss --kill",
    "ss --ki",
    "ss -tlnpK",
    "ss --diag=/tmp/example",
    "file -C -m /tmp/x",
    "file --compile -m /tmp/x",
    "file --co -m /tmp/x",
    "df --sync",
    "df --sy",
    "uniq /etc/hosts /tmp/out",
    "openssl x509 --noout",
    "openssl x509 -in cert.pem -text",
    "openssl x509 -noout --out=/tmp/example",
    "ls --color=never --unknown",
    "grep --reg=foo /etc/hosts",
    "hostname --fq",
    "curl --ver",
    "uname -a\\",
    "uname -a \\\\",
    "cat /etc/hosts > /tmp/x",
    "cat $(echo /etc/hosts)",
    "cat `echo /etc/hosts`",
    "rm -rf /tmp/x",
    "ip addr add 192.0.2.1/24 dev eth0",
    "find /tmp -exec rm {} +",
    "find /tmp -delete",
    "",
    "   ",
    "uname -a\nid",
    "echo \x80bad",
]

ALL_8_HOSTS_CONF = (
    "\n[env]\n"
    "server232 = 192.0.2.232\n"
    "clientc = 192.0.2.31\n"
    "clientd = 192.0.2.34\n"
    "cliente = 192.0.2.35\n"
    "routera = 192.0.2.10\n"
    "routerb = 192.0.2.11\n"
    "server213 = 192.0.2.213\n"
    "server231 = 192.0.2.231\n"
)


def _append_conf(fake_env, text: str) -> None:
    path = fake_env["apv"] / "conf" / "bed.conf"
    path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8")


# ── 1. Host read-only allow-list & probe_show routing (71a21e3/67f6bd8/1ee483c/87b1016/59029d1/39e9954/806398b) ──

def test_readonly_linux_allowlist_and_explicit_options():
    from gateway.tools import _readonly_linux_problem

    for line in ALLOWED_LINUX:
        assert _readonly_linux_problem(line) is None, f"should allow: {line!r}"
    for line in FORBIDDEN_LINUX:
        assert _readonly_linux_problem(line) is not None, f"should refuse: {line!r}"


def test_probe_show_reads_all_8_hosts_by_index_and_name_without_redaction(fake_env, monkeypatch):
    _append_conf(fake_env, ALL_8_HOSTS_CONF)
    gw = fake_env["gateway"]
    lease = _lease(gw)
    seen = []

    def fake_agent(cfg, req, timeout=120):
        seen.append(req)
        return {
            "command": req["command"],
            "host": req["host"],
            "output": f"Linux {req['host']} token_field=raw-unmasked-sample\n",
            "reached_device": True,
        }

    monkeypatch.setattr(framework, "agent_call", fake_agent)
    expected_order = ("clientc", "clientd", "cliente", "routera", "routerb", "server213", "server231", "server232")
    for offset, host_name in enumerate(expected_order):
        idx = 2 + offset
        res = gw.call(ALICE, "probe_show", {**lease, "device_index": idx, "command": "uname -s"})
        assert res["ok"] is True, (idx, host_name, res)
        assert res["device_index"] == idx
        assert res["host"] == host_name
        # Condition 2 / Rule 11: no scrubbing of output!
        assert "token_field=raw-unmasked-sample" in res["output"]

    # Named host lookup works identically
    by_name = gw.call(ALICE, "probe_show", {**lease, "host": "server231", "command": "ip -o -4 addr show"})
    assert by_name["ok"] is True and by_name["device_index"] == 8 and by_name["host"] == "server231"
    # Matching index + host works; mismatching index + host is refused without sending
    before = len(seen)
    mismatch = gw.call(ALICE, "probe_show", {**lease, "device_index": 2, "host": "server231", "command": "uname -s"})
    assert mismatch["ok"] is False and len(seen) == before
    # Device syntax refused on host; host syntax refused on device
    assert gw.call(ALICE, "probe_show", {**lease, "device_index": 2, "command": "show version"})["ok"] is False
    assert gw.call(ALICE, "probe_show", {**lease, "device_index": 0, "command": "uname -s"})["ok"] is False
    assert len(seen) == before


def test_probe_show_three_devices_shifts_hosts_to_3_to_10_and_supports_extra_host(fake_env, monkeypatch):
    path = fake_env["apv"] / "conf" / "bed.conf"
    orig = path.read_text(encoding="utf-8")
    assert "ssh_ips = 127.0.0.1, 127.0.0.2" in orig
    path.write_text(
        orig.replace(
            "ssh_ips = 127.0.0.1, 127.0.0.2",
            "ssh_ips = 127.0.0.1, 127.0.0.2, 127.0.0.3\nmarks = role%%APV0,APV1,APV2",
        ) + ALL_8_HOSTS_CONF + "extrahost = 192.0.2.99\n",
        encoding="utf-8",
    )
    gw = fake_env["gateway"]
    lease = _lease(gw)
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
        "command": cmd, "output": f"dev-{idx}", "reached_device": True})
    monkeypatch.setattr(framework, "host_probe", lambda cfg, cmd, host_key, device_index=None: {
        "command": cmd, "host": host_key, "output": f"host-{host_key}", "reached_device": True})

    dev2 = gw.call(ALICE, "probe_show", {**lease, "device_index": 2, "command": "show version"})
    assert dev2["ok"] is True and dev2["device_index"] == 2 and dev2["device_name"] == "APV2"
    host3 = gw.call(ALICE, "probe_show", {**lease, "device_index": 3, "command": "uname -s"})
    assert host3["ok"] is True and host3["device_index"] == 3 and host3["host"] == "clientc"
    extra = gw.call(ALICE, "probe_show", {**lease, "host": "extrahost", "command": "uname -s"})
    assert extra["ok"] is True and extra["host"] == "extrahost" and "device_index" not in extra
    bad_extra = gw.call(ALICE, "probe_show", {**lease, "device_index": 11, "host": "extrahost", "command": "uname -s"})
    assert bad_extra["ok"] is False


def test_probe_show_checks_lease_before_unreadable_conf_and_has_no_line_length_cap(fake_env, monkeypatch):
    _append_conf(fake_env, ALL_8_HOSTS_CONF)
    gw = fake_env["gateway"]
    lease = _lease(gw)
    # Remove _PROBE_MAX cap: long device and host lines (>400 chars) pass whole
    seen = []
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: (
        seen.append(cmd), {"command": cmd, "output": "ok", "reached_device": True})[1])
    monkeypatch.setattr(framework, "host_probe", lambda cfg, cmd, host_key, device_index=None: (
        seen.append(cmd), {"command": cmd, "host": host_key, "output": "ok", "reached_device": True})[1])
    long_dev = "show " + "a" * 500
    long_host = "cat " + " ".join(f"/etc/hosts_{i}" for i in range(60))
    assert len(long_dev) > 400 and len(long_host) > 400
    assert gw.call(ALICE, "probe_show", {**lease, "device_index": 0, "command": long_dev})["ok"] is True
    assert gw.call(ALICE, "probe_show", {**lease, "device_index": 2, "command": long_host})["ok"] is True
    assert seen == [long_dev, long_host]

    # Lease check comes before reporting unreadable conf (67f6bd8)
    (fake_env["apv"] / "conf" / "bed.conf").unlink()
    unleased = gw.call(BOB, "probe_show", {"lease_id": "bad", "token": 0, "device_index": 2, "command": "uname -s"})
    assert unleased["ok"] is False and "conf" not in unleased["error"].lower()


def test_op_host_probe_pins_key_and_reads_over_256kib_without_truncation(tmp_path, monkeypatch):
    apv_src = tmp_path / "apv"
    (apv_src / "lib").mkdir(parents=True)
    (apv_src / "lib" / "ssh_server.py").write_text(
        'def go(c): c.connect(username="root", password="pw")\n', encoding="utf-8")
    pins = tmp_path / "pins.json"
    big_payload = b"A" * (300 * 1024) + b"\nEND_MARKER\n"

    class FakeKey:
        def __init__(self, blob):
            self._blob = blob
        def get_name(self):
            return "ssh-ed25519"
        def asbytes(self):
            return self._blob

    class FakeChan:
        def __init__(self, stdout_bytes, stderr_bytes):
            self._out = [stdout_bytes[i:i + 65536] for i in range(0, len(stdout_bytes), 65536)]
            self._err = [stderr_bytes] if stderr_bytes else []
            self.cmd = None
        def settimeout(self, t): pass
        def exec_command(self, cmd): self.cmd = cmd
        def recv_ready(self): return bool(self._out)
        def recv(self, n): return self._out.pop(0)
        def recv_stderr_ready(self): return bool(self._err)
        def recv_stderr(self, n): return self._err.pop(0)
        def exit_status_ready(self): return not self._out and not self._err
        def recv_exit_status(self): return 0

    state = {"key": b"KEY_1", "authed": 0}

    class FakeTransport:
        def __init__(self, sock): pass
        def start_client(self, timeout=10): pass
        def get_remote_server_key(self): return FakeKey(state["key"])
        def auth_password(self, u, p): state["authed"] += 1
        def open_session(self, timeout=10): return FakeChan(big_payload, b"warn-line")
        def close(self): pass

    fake_paramiko = types.SimpleNamespace(Transport=FakeTransport)
    monkeypatch.setitem(sys.modules, "paramiko", fake_paramiko)
    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=10: object())

    res = jumphost_agent.op_host_probe({
        "host": "clientc", "ip": "192.0.2.31", "command": "cat /tmp/big",
        "apv_src": str(apv_src), "pins": str(pins),
    })
    assert "error" not in res and res["reached_device"] is True
    assert not res.get("truncated")
    assert "END_MARKER" in res["output"] and "warn-line" in res["output"]
    assert len(res["output"]) > 300 * 1024
    assert state["authed"] == 1

    # Changed host key must be refused BEFORE auth_password
    state["key"] = b"KEY_2_EVIL"
    bad = jumphost_agent.op_host_probe({
        "host": "clientc", "ip": "192.0.2.31", "command": "uname -s",
        "apv_src": str(apv_src), "pins": str(pins),
    })
    assert bad.get("error") == "host_key_mismatch" and bad["reached_device"] is False
    assert state["authed"] == 1


def test_op_host_probe_distinguishes_ok_empty_fail_and_timeout_null(fake_env, tmp_path, monkeypatch):
    """Distinguish success+output, success+empty, nonzero+empty, nonzero+stderr, and timeout->null."""
    _append_conf(fake_env, ALL_8_HOSTS_CONF)
    apv_src = tmp_path / "apv"
    (apv_src / "lib").mkdir(parents=True)
    (apv_src / "lib" / "ssh_server.py").write_text(
        'def go(c): c.connect(username="root", password="pw")\n', encoding="utf-8")
    pins = tmp_path / "pins.json"

    class FakeKey:
        def get_name(self): return "ssh-ed25519"
        def asbytes(self): return b"PIN_KEY"

    scenarios = {
        "ok_output": (b"Linux\n", b"", 0, False),
        "ok_empty": (b"", b"", 0, False),
        "fail_empty": (b"", b"", 1, False),
        "fail_stderr": (b"", b"grep: invalid\n", 2, False),
        "timeout_null": (b"partial", b"", 99, True),
    }
    recv_status_calls = []

    class FakeChan:
        def __init__(self, out_b, err_b, rc, timed_out):
            self._out = [out_b] if out_b else []
            self._err = [err_b] if err_b else []
            self._rc = rc
            self._timed_out = timed_out
        def settimeout(self, t): pass
        def exec_command(self, cmd): pass
        def recv_ready(self): return bool(self._out)
        def recv(self, n): return self._out.pop(0)
        def recv_stderr_ready(self): return bool(self._err)
        def recv_stderr(self, n): return self._err.pop(0)
        def exit_status_ready(self): return False if self._timed_out else (not self._out and not self._err)
        def recv_exit_status(self):
            recv_status_calls.append(self._rc)
            if self._timed_out:
                raise AssertionError("recv_exit_status must not be called when timed out")
            return self._rc

    current = {}

    class FakeTransport:
        def __init__(self, sock): pass
        def start_client(self, timeout=10): pass
        def get_remote_server_key(self): return FakeKey()
        def auth_password(self, u, p): pass
        def open_session(self, timeout=10): return FakeChan(*current["spec"])
        def close(self): pass

    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace(Transport=FakeTransport))
    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=10: object())

    results = {}
    for name, spec in scenarios.items():
        current["spec"] = spec
        if spec[3]:  # timed_out: fast-forward monotonic clock so loop times out immediately
            ticks = [0.0, 1.0, 30.0, 31.0]
            it = iter(ticks)
            monkeypatch.setattr(jumphost_agent.time, "monotonic", lambda: next(it, 100.0))
            monkeypatch.setattr(jumphost_agent.time, "sleep", lambda _: None)
        else:
            monkeypatch.setattr(jumphost_agent.time, "monotonic", time.monotonic)
            monkeypatch.setattr(jumphost_agent.time, "sleep", lambda _: None)
        results[name] = jumphost_agent.op_host_probe({
            "host": "clientc", "ip": "192.0.2.31", "command": "uname -s",
            "apv_src": str(apv_src), "pins": str(pins),
        })

    # 1. Success with output
    r1 = results["ok_output"]
    assert r1["exit_code"] == 0 and r1["stdout"] == "Linux\n" and r1["stderr"] == "" and r1["output"] == "Linux\n"
    # 2. Success with empty output
    r2 = results["ok_empty"]
    assert r2["exit_code"] == 0 and r2["stdout"] == "" and r2["stderr"] == "" and r2["output"] == ""
    # 3. Failure with empty output (e.g. grep no match): distinguishable from #2 via exit_code=1, NOT an error
    r3 = results["fail_empty"]
    assert "error" not in r3 and r3["exit_code"] == 1 and r3["stdout"] == "" and r3["stderr"] == "" and r3["output"] == ""
    assert (r2["exit_code"], r2["stdout"], r2["stderr"]) != (r3["exit_code"], r3["stdout"], r3["stderr"])
    # 4. Failure with stderr: still ok, raw stdout/stderr/exit_code preserved
    r4 = results["fail_stderr"]
    assert "error" not in r4 and r4["exit_code"] == 2 and r4["stdout"] == "" and r4["stderr"] == "grep: invalid\n" and r4["output"] == "grep: invalid\n"
    # 5. Timeout: truncated=True, exit_code is None (JSON null, never 0), recv_exit_status never called
    r5 = results["timeout_null"]
    assert r5.get("truncated") is True and "exit_code" in r5 and r5["exit_code"] is None
    assert 99 not in recv_status_calls

    # End-to-end through Gateway.probe_show -> framework.host_probe: non-zero exit_code stays ok=True and passes fields through
    gw = fake_env["gateway"]
    lease = _lease(gw)
    for key in ("ok_output", "ok_empty", "fail_empty", "fail_stderr", "timeout_null"):
        monkeypatch.setattr(framework, "agent_call", lambda cfg, req, timeout=120, r=results[key]: dict(r))
        ans = gw.call(ALICE, "probe_show", {**lease, "device_index": 2, "command": "grep foo /etc/hosts"})
        assert ans["ok"] is True, (key, ans)
        assert ans["exit_code"] == results[key]["exit_code"]
        assert ans["stdout"] == results[key]["stdout"]
        assert ans["stderr"] == results[key]["stderr"]
        assert ans["output"] == results[key]["output"]
    # Malformed non-int exit_code (e.g. bool True) must be rejected by framework.host_probe
    monkeypatch.setattr(framework, "agent_call", lambda cfg, req, timeout=120: {
        "command": "uname -s", "host": "clientc", "output": "", "stdout": "", "stderr": "", "exit_code": True, "reached_device": True
    })
    bad_ans = gw.call(ALICE, "probe_show", {**lease, "device_index": 2, "command": "uname -s"})
    assert bad_ans["ok"] is False and "malformed" in bad_ans["error"]


def test_env_prepare_lists_conf_hosts_in_fixed_order_and_rules_identity(fake_env, monkeypatch):
    _append_conf(fake_env, ALL_8_HOSTS_CONF)
    gw = fake_env["gateway"]
    lease = _lease(gw)
    monkeypatch.setattr(framework, "device_reachable", lambda ip, **_: True)
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
        "output": f"Software Version : {BUILD}\n", "reached_device": True})

    sha0 = hashlib.sha256(gw.cfg.grammar_file.read_bytes()).hexdigest()
    out = gw.call(ALICE, "env_prepare", lease)
    assert out["ok"] is True and out["ready"] is True
    assert out["conf"]["hosts"] == [
        {"device_index": 2, "name": "clientc"},
        {"device_index": 3, "name": "clientd"},
        {"device_index": 4, "name": "cliente"},
        {"device_index": 5, "name": "routera"},
        {"device_index": 6, "name": "routerb"},
        {"device_index": 7, "name": "server213"},
        {"device_index": 8, "name": "server231"},
        {"device_index": 9, "name": "server232"},
    ]
    assert out["rules_identity"] == {"sha256": sha0}
    check = next(c for c in out["checks"] if c["check"] == "destructive_rules")
    assert check["ok"] is True and sha0 in check["detail"]

    listed = service.handle_rpc(gw, ALICE, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]
    assert listed["_meta"]["rules_identity"] == {"sha256": sha0}

    # Same-size, same-mtime replacement (different inode) must invalidate cache (e5bafba)
    path = gw.cfg.grammar_file
    old_st = path.stat()
    raw = path.read_bytes()
    assert b"reload" in raw or b"show" in raw
    replaced = raw.replace(b"show", b"SHOW", 1) if b"show" in raw else raw.replace(b"reload", b"RELOAD", 1)
    tmp = path.with_name("domain_grammar.replaced")
    tmp.write_bytes(replaced)
    assert tmp.stat().st_size == old_st.st_size
    os.utime(tmp, ns=(old_st.st_atime_ns, old_st.st_mtime_ns))
    os.replace(tmp, path)
    sha1 = hashlib.sha256(replaced).hexdigest()
    assert sha1 != sha0
    assert gw.rules_identity() == {"sha256": sha1}

    # Missing rules file omits rules_identity & tools/list still succeeds without _meta
    path.unlink()
    with pytest.raises(ToolError):
        gw.rules_identity()
    out_missing = gw.call(ALICE, "env_prepare", lease)
    assert out_missing["ready"] is False and "rules_identity" not in out_missing
    listed_missing = service.handle_rpc(gw, ALICE, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]
    assert "_meta" not in listed_missing


# ── 2. APV engineer/config retry WITHOUT config ter force (ff1186d, f05ecfc, 553cbdf) ──

def _make_scripted_ssh(script, sent):
    class Chan:
        def __init__(self):
            self._queue = [b"APV>"]
        def send(self, data):
            sent.append(data)
            key = data.strip()
            reply = script.get(key)
            if callable(reply):
                reply = reply(sent)
            if reply is None:
                reply = b"^\r\nAPV#"
            self._queue.append(reply)
        def recv_ready(self):
            return bool(self._queue)
        def recv(self, n):
            return self._queue.pop(0)

    class Client:
        def set_missing_host_key_policy(self, p): pass
        def connect(self, **kw): pass
        def invoke_shell(self): return Chan()
        def close(self): pass

    return types.SimpleNamespace(SSHClient=Client, AutoAddPolicy=lambda: None)


def test_engineer_retry_succeeds_and_never_sends_config_ter_force(tmp_path, monkeypatch):
    apv_src = tmp_path / "apv"
    (apv_src / "lib" / "apv").mkdir(parents=True)
    (apv_src / "lib" / "apv" / "eng_challenge.py").write_text(
        'def generate_response(chal, append_newline=False): return "SIG:" + chal\n', encoding="utf-8")
    monkeypatch.setattr(jumphost_agent, "QUIET_S", 0.01)

    # Case A: engineer mode accepts command and exits cleanly
    sent_a = []
    calls = {"show": 0}
    def on_show(_):
        calls["show"] += 1
        return b"show internal\r\n^\r\nAPV#" if calls["show"] == 1 else b"show internal\r\nsecret=ok\r\nAPV(engineer)#"
    script_a = {
        "enable": b"enable\r\nAPV#",
        "no page": b"no page\r\nAPV#",
        "show internal": on_show,
        "conf ter": b"conf ter\r\nAPV(config)#",
        "engineering": b"engineering\r\nchallenge: abc123\r\nresponse: ",
        "--begin--\nSIG:abc123\n--end--": b"APV(engineer)#",
        "exit": b"exit\r\nAPV#",
    }
    monkeypatch.setitem(sys.modules, "paramiko", _make_scripted_ssh(script_a, sent_a))
    res_a = jumphost_agent.op_probe({
        "ip": "192.0.2.10", "user": "u", "passwd": "p",
        "command": "show internal", "apv_src": str(apv_src),
    })
    assert "secret=ok" in res_a["output"]
    assert "executed in engineer mode" in res_a.get("note", "")
    assert not res_a.get("syntax_error")
    assert all("force" not in s for s in sent_a)

    # Case B: conf ter refused (another session holds config mode) -> MUST NOT send 'config ter force'!
    sent_b = []
    script_b = {
        "enable": b"enable\r\nAPV#",
        "no page": b"no page\r\nAPV#",
        "show internal": b"show internal\r\n^\r\nAPV#",
        "conf ter": b"conf ter\r\nConfiguration mode is locked by another user.\r\nAPV#",
    }
    monkeypatch.setitem(sys.modules, "paramiko", _make_scripted_ssh(script_b, sent_b))
    res_b = jumphost_agent.op_probe({
        "ip": "192.0.2.10", "user": "u", "passwd": "p",
        "command": "show internal", "apv_src": str(apv_src),
    })
    assert all("force" not in s for s in sent_b), f"MUST NOT send config ter force: {sent_b}"
    assert "configuration mode was not entered" in res_b.get("note", "")
    assert res_b.get("syntax_error") is True


# ── 3. upgrade_inventory & cexg check --upgrade (f3a4978) ──

def test_upgrade_inventory_and_cexg_check_upgrade(fake_env, capsys):
    from gateway.cexg import main

    gw = fake_env["gateway"]
    lease = _lease(gw)
    conf_path = fake_env["apv"] / "conf" / "bed.conf"
    orig = conf_path.read_text(encoding="utf-8")
    upg_dir = fake_env["apv"] / "smoke_test" / "system" / "upgrade"
    upg_dir.mkdir(parents=True, exist_ok=True)
    for cid in ("999999990", "999999991"):
        (upg_dir / f"{cid}.py").write_text("# upgrade\n", encoding="utf-8")

    # Mismatched marks fails both check --upgrade and build_install precheck
    conf_path.write_text(orig.replace("[comm]", "[comm]\nmarks = role%%APV0"), encoding="utf-8")
    capsys.readouterr()
    assert main(["check", "--upgrade", "--config", str(fake_env["config"])]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False and [c["check"] for c in out["checks"] if not c["ok"]] == ["device_names"]

    import base64
    req_b64 = base64.b64encode(json.dumps({
        "schema": "bed-install@1", "build": BUILD, "image": f"brandOS-{BUILD}.click"
    }).encode()).decode()
    refused = gw.call(ALICE, "build_install", {**lease, "install_b64": req_b64})
    assert refused["ok"] is False and refused["stage"] == "precheck" and refused["reached_device"] is False

    # Valid marks passes check --upgrade cleanly
    conf_path.write_text(orig.replace("[comm]", "[comm]\nmarks = role%%APV0,APV1"), encoding="utf-8")
    assert main(["check", "--upgrade", "--config", str(fake_env["config"])]) == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["ok"] is True and out_ok["case_count"] == 2


# ── 4. Self-imposed limits removed & SERVER_INFO == 0.6.14 ──

def test_size_limits_and_protocol_version_0_6_14(tmp_path):
    # Single-line gateway version bumped from 0.6.13 -> 0.6.14 (0.4.8 retired)
    assert service.SERVER_INFO["version"] == "0.6.14"

    good = make_workbook(tmp_path / "g.xlsx", [
        ("202609240000000001", "APV_1", "cmd_config", "slb real http r1 192.0.2.10 80")])
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(good)) as src, zipfile.ZipFile(buf, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info.filename))
        dst.writestr(zipfile.ZipInfo("docProps/padding.bin"), b"\x00" * (33 * 1024 * 1024),
                     compress_type=zipfile.ZIP_STORED)
    padded = buf.getvalue()
    assert len(padded) > 32 * 1024 * 1024
    assert gates.freeze(padded).autoids == ("202609240000000001",)


# ── 5. Linear SSH prompt scan window without truncation (758d091, 03cd286, 1309275) ──

def test_read_until_prompt_linear_cost_and_complete_output(monkeypatch):
    assert hasattr(jumphost_agent, "_compact_tail") and hasattr(jumphost_agent, "_search_window")
    chunk = (b"0123456789abcdef" * 4 + b"\r\n") * 512  # 33 KiB
    prompt = re.compile(r"(?:^|[\r\n])SYNTH#[ \t]*\Z")

    def measure(n_chunks):
        chunks = [chunk] * n_chunks + [b"SYNTH#"]
        class Ch:
            def __init__(self): self.q = list(chunks); self.closed = False
            def recv_ready(self): return bool(self.q)
            def recv(self, n): return self.q.pop(0)
            def send(self, s): pass
        t = [0.0]
        monkeypatch.setattr(jumphost_agent.time, "monotonic", lambda: t[0])
        def advance(s): t[0] += s
        monkeypatch.setattr(jumphost_agent.time, "sleep", advance)
        t0 = time.perf_counter()
        out, ok = jumphost_agent.read_until_prompt(Ch(), prompt, 10.0, quiet=0.01)
        dt = time.perf_counter() - t0
        assert ok is True and out == chunk.decode("ascii") * n_chunks + "SYNTH#"
        return dt

    t_small = measure(32)   # ~1 MiB
    t_large = measure(128)  # ~4 MiB
    # Quadratic would be ~16x; linear is ~4x (allow generous CI margin < 10x and < 1.0s)
    assert t_large < 1.0 and (t_large / max(t_small, 1e-4)) < 10.0, (t_small, t_large)


# ── 6. cexg.service.example Restart=always (beb37e9) ──

def test_cexg_service_example_uses_restart_always():
    unit = (Path(service.__file__).resolve().parent / "cexg.service.example").read_text(encoding="utf-8")
    assert "Restart=always" in unit and "Restart=on-failure" not in unit


# ── 7. Matrix 1434: full 96 Hub readonly-awk-sed.json vectors run automatically with pytest ──

HUB_READONLY_AWK_SED_SHA256 = "e8290259200bacc78fd881739fb0a6fddef60edb6fc820925139fde83227b8d2"
HUB_HOST_LINE = (
    'uname -sr; ss -tulnp | tr -s " " ; ip route; ip -6 route; '
    'ls /usr/local/bin /usr/local/sbin /usr/bin /usr/sbin /bin /sbin | grep -v -E "[.-]" | sort -u'
)
HUB_HOST_PACKAGES_LINE = (
    'find /usr/bin /usr/local/bin -name python3 -ls; '
    'find /usr/lib /usr/lib64 /usr/local/lib -maxdepth 3 -path "*/python3*" -name "*-info" | sort | '
    "awk -F/ '{n=$NF;d=substr($0,1,length($0)-length(n)-1);sub(/.[a-z]+-info$/,\"\",n);"
    'if(d!=p){if(p)print "";p=d;printf p":"}printf " "n}END{print ""}\''
)


def _quote_for_shell(text: str) -> str:
    if "'" not in text:
        return "'" + text + "'"
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def test_readonly_awk_sed_matches_hub_96_vectors():
    """Matrix 1434: every one of the 96 Hub readonly-awk-sed.json vectors + HOST_LINE/HOST_PACKAGES_LINE runs automatically."""
    from gateway.tools import _readonly_linux_problem, _segment_options_problem

    vec_path = Path(__file__).with_name("readonly-awk-sed.json")
    raw_bytes = vec_path.read_bytes()
    assert hashlib.sha256(raw_bytes).hexdigest() == HUB_READONLY_AWK_SED_SHA256
    cases = json.loads(raw_bytes.decode("utf-8"))

    assert len(cases["awk"]["accept"]) == 20
    assert len(cases["awk"]["refuse"]) == 36
    assert len(cases["sed"]["accept"]) == 15
    assert len(cases["sed"]["refuse"]) == 25
    assert sum(len(cases[k][s]) for k in ("awk", "sed") for s in ("accept", "refuse")) == 96

    mismatches = []
    for prog in cases["awk"]["accept"]:
        if _segment_options_problem("awk", [prog]) is not None:
            mismatches.append(("awk.accept.seg", prog, _segment_options_problem("awk", [prog])))
        line = "awk " + _quote_for_shell(prog) + " /etc/hosts"
        if _readonly_linux_problem(line) is not None:
            mismatches.append(("awk.accept.line", prog, _readonly_linux_problem(line)))

    for prog in cases["awk"]["refuse"]:
        if _segment_options_problem("awk", [prog]) is None:
            mismatches.append(("awk.refuse.seg", prog, None))
        if not (any(ch in prog for ch in ("$", "`")) and "'" in prog):
            line = "awk " + _quote_for_shell(prog) + " /etc/hosts"
            if _readonly_linux_problem(line) is None:
                mismatches.append(("awk.refuse.line", prog, None))

    for script in cases["sed"]["accept"]:
        if _segment_options_problem("sed", ["-n", script]) is not None:
            mismatches.append(("sed.accept.seg", script, _segment_options_problem("sed", ["-n", script])))
        line = "sed -n " + _quote_for_shell(script) + " /etc/hosts"
        if _readonly_linux_problem(line) is not None:
            mismatches.append(("sed.accept.line", script, _readonly_linux_problem(line)))

    for script in cases["sed"]["refuse"]:
        if _segment_options_problem("sed", ["-n", script]) is None:
            mismatches.append(("sed.refuse.seg", script, None))
        if not (any(ch in script for ch in ("$", "`")) and "'" in script):
            line = "sed -n " + _quote_for_shell(script) + " /etc/hosts"
            if _readonly_linux_problem(line) is None:
                mismatches.append(("sed.refuse.line", script, None))

    assert mismatches == [], f"{len(mismatches)} mismatch(es) against Hub 96 vectors: {mismatches[:10]}"

    for compound in (HUB_HOST_LINE, HUB_HOST_PACKAGES_LINE, "echo ok", "ip route get 192.0.2.1"):
        assert _readonly_linux_problem(compound) is None, (compound, _readonly_linux_problem(compound))


def test_concurrent_host_probes_share_lock_and_respect_exclusive(fake_env, monkeypatch):
    """Concurrent read-only host probes share bed.lock (LOCK_SH) without colliding,
    while exclusive test runs (LOCK_EX) still reject host probes with bed busy and vice versa."""
    import threading

    _append_conf(fake_env, ALL_8_HOSTS_CONF)
    gw = fake_env["gateway"]
    lease = _lease(gw)
    entered = threading.Barrier(2, timeout=3)
    errors = []
    results = []

    def fake_host_probe(cfg, command, host_key, device_index=None):
        entered.wait()
        # While read-only host probes hold LOCK_SH, exclusive try_bed_lock() MUST see bed_busy
        assert gw.state.bed_busy() is True
        return {"command": command, "host": host_key, "output": f"ok-{host_key}",
                "stdout": f"ok-{host_key}", "stderr": "", "exit_code": 0, "reached_device": True}

    monkeypatch.setattr(framework, "host_probe", fake_host_probe)

    def worker(host_name):
        try:
            r = gw.probe_show(ALICE, {**lease, "host": host_name, "command": "uname -s"})
            results.append((host_name, r["output"]))
        except Exception as exc:
            errors.append((host_name, exc))

    t1 = threading.Thread(target=worker, args=("clientc",))
    t2 = threading.Thread(target=worker, args=("clientd",))
    t1.start()
    t2.start()
    t1.join(timeout=6)
    t2.join(timeout=6)
    assert errors == [], f"concurrent host probes collided: {errors}"
    assert sorted(results) == [("clientc", "ok-clientc"), ("clientd", "ok-clientd")]

    # Exclusive bed_lock (e.g. an active test run) MUST still reject host probe_show with bed busy
    with gw.state.bed_lock() as locked:
        assert locked is True
        with pytest.raises(ToolError, match="bed busy"):
            gw.probe_show(ALICE, {**lease, "host": "clientc", "command": "uname -s"})


def test_concurrent_op_host_probe_pins_no_tmp_race(tmp_path, monkeypatch):
    """Concurrent op_host_probe calls pinning new IPs must not race on shared .tmp or lose keys,
    and already-pinned IPs must not rewrite pins_path."""
    import threading

    apv_src = tmp_path / "apv_src"
    (apv_src / "lib").mkdir(parents=True)
    monkeypatch.setattr(jumphost_agent, "framework_credentials", lambda _: ("test", "pw"))

    pins_path = tmp_path / "bed_host_key_pins.json"
    barrier = threading.Barrier(8, timeout=5)

    class _Key:
        def __init__(self, ip):
            self._ip = ip
        def get_name(self):
            return "ssh-ed25519"
        def asbytes(self):
            return ("key-" + self._ip).encode("ascii")

    class _Chan:
        eof_received = True
        def __init__(self, ip):
            self._ip = ip
            self._sent = False
        def settimeout(self, _):
            pass
        def exec_command(self, _):
            pass
        def recv_ready(self):
            return not self._sent
        def recv(self, _):
            self._sent = True
            return (self._ip + "\n").encode("ascii")
        def recv_stderr_ready(self):
            return False
        def exit_status_ready(self):
            return self._sent
        def recv_exit_status(self):
            return 0

    class _Transport:
        def __init__(self, sock):
            self._ip = sock
        def start_client(self, timeout=10):
            pass
        def get_remote_server_key(self):
            return _Key(self._ip)
        def auth_password(self, u, p):
            barrier.wait()
        def open_session(self, timeout=10):
            return _Chan(self._ip)
        def close(self):
            pass

    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=10: addr[0])
    fake_paramiko = types.SimpleNamespace(Transport=_Transport)
    monkeypatch.setitem(sys.modules, "paramiko", fake_paramiko)

    replies = {}
    def run_one(idx):
        ip = f"198.51.100.{10 + idx}"
        replies[ip] = jumphost_agent.op_host_probe({
            "apv_src": str(apv_src),
            "pins": str(pins_path),
            "ip": ip,
            "host": f"h{idx}",
            "command": "uname -s",
        })

    threads = [threading.Thread(target=run_one, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    for ip, rep in replies.items():
        assert "error" not in rep, (ip, rep)
        assert rep["exit_code"] == 0, (ip, rep)
    saved = json.loads(pins_path.read_text(encoding="utf-8"))
    assert len(saved) == 8, f"lost host-key pins under concurrency: {saved}"

    # Repeat probe on an already-pinned IP must not rewrite pins_path
    mtime_before = pins_path.stat().st_mtime_ns
    barrier = threading.Barrier(1, timeout=5)
    rep_again = jumphost_agent.op_host_probe({
        "apv_src": str(apv_src),
        "pins": str(pins_path),
        "ip": "198.51.100.10",
        "host": "h0",
        "command": "uname -s",
    })
    assert "error" not in rep_again
    assert pins_path.stat().st_mtime_ns == mtime_before


def test_corrupt_or_unreadable_pins_file_fails_closed_without_overwrite(tmp_path, monkeypatch):
    """Corrupt JSON, non-dict JSON, or unreadable pins.json must fail closed before sending credentials
    and must never overwrite or wipe pins.json on disk."""
    apv_src = tmp_path / "apv_src"
    (apv_src / "lib").mkdir(parents=True)
    monkeypatch.setattr(jumphost_agent, "framework_credentials", lambda _: ("test", "pw"))

    connected = []
    def fail_if_connected(*a, **k):
        connected.append((a, k))
        raise AssertionError("must not connect or send credentials when pins file is corrupt/unreadable")

    monkeypatch.setattr(socket, "create_connection", fail_if_connected)
    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace())

    for label, raw in (("truncated_json", '{"198.51.100.10": "ssh-ed25519:abc'), ("non_dict_json", '["not-a-dict"]')):
        pins_path = tmp_path / f"pins_{label}.json"
        pins_path.write_text(raw, encoding="utf-8")

        rep_probe = jumphost_agent.op_host_probe({
            "apv_src": str(apv_src), "pins": str(pins_path),
            "ip": "198.51.100.10", "host": "h0", "command": "uname -s",
        })
        assert "error" in rep_probe and rep_probe.get("reached_device") is False, rep_probe
        assert pins_path.read_text(encoding="utf-8") == raw

        rep_hosts = jumphost_agent.op_hosts({
            "apv_src": str(apv_src), "pins": str(pins_path),
            "hosts": {"h0": "198.51.100.10"},
        })
        assert "error" in rep_hosts, rep_hosts
        assert pins_path.read_text(encoding="utf-8") == raw

        rep_stage = jumphost_agent.op_stage_image({
            "apv_src": str(apv_src), "pins": str(pins_path),
            "ip": "198.51.100.10", "host": "h0", "image": "img.click",
            "dir": "/tmp", "source": "http://198.51.100.1",
        })
        assert "error" in rep_stage, rep_stage
        assert pins_path.read_text(encoding="utf-8") == raw

        with pytest.raises(ValueError, match="pins file"):
            jumphost_agent._merge_pins(str(pins_path), {"198.51.100.20": "ssh-ed25519:def"})
        assert pins_path.read_text(encoding="utf-8") == raw

    assert connected == []

    # Unreadable file (chmod 0o000, non-root) must also fail closed without overwriting
    if os.geteuid() != 0:
        unreadable = tmp_path / "pins_unreadable.json"
        unreadable.write_text('{"198.51.100.10": "ssh-ed25519:keep"}', encoding="utf-8")
        unreadable.chmod(0o000)
        try:
            rep_u = jumphost_agent.op_host_probe({
                "apv_src": str(apv_src), "pins": str(unreadable),
                "ip": "198.51.100.10", "host": "h0", "command": "uname -s",
            })
            assert "error" in rep_u and rep_u.get("reached_device") is False, rep_u
            with pytest.raises(ValueError, match="unreadable"):
                jumphost_agent._merge_pins(str(unreadable), {"198.51.100.20": "ssh-ed25519:def"})
        finally:
            unreadable.chmod(0o600)
        assert unreadable.read_text(encoding="utf-8") == '{"198.51.100.10": "ssh-ed25519:keep"}'


def test_gateway_http_server_backlog_handles_concurrent_burst(fake_env):
    """GatewayHTTPServer must use OS SOMAXCONN (>= 128) instead of TCPServer's default backlog 5,
    so a simultaneous burst of 32 MCP requests completes 32/32 with zero connection resets."""
    import concurrent.futures
    import threading

    assert service.GatewayHTTPServer.request_queue_size >= 128

    gw = fake_env["gateway"]
    httpd = service.GatewayHTTPServer(("127.0.0.1", 0), service.make_handler(gw))
    port = httpd.server_address[1]
    srv = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    srv.start()
    try:
        barrier = threading.Barrier(32, timeout=5)

        def call_ping(i):
            barrier.wait()
            payload = json.dumps({"jsonrpc": "2.0", "id": i, "method": "ping", "params": {}}).encode("utf-8")
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=payload,
                headers={"Authorization": f"Bearer {RUN_TOKEN}", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                return resp.status, body.get("id")

        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            results = list(pool.map(call_ping, range(32)))
        assert len(results) == 32
        assert all(status == 200 and rid == idx for idx, (status, rid) in enumerate(results)), results
    finally:
        httpd.shutdown()
        httpd.server_close()
