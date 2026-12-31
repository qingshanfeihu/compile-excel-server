"""Block 8 disclosure and truthfulness regression checks (synthetic fixtures only)."""

from __future__ import annotations

import base64
import json
import sys
import types
from pathlib import Path

import pytest
from openpyxl import load_workbook

from conftest import CRED_LITERAL, GRAMMAR, TEMPLATE, make_workbook

from gateway import auth, bed, config, console, framework, gates, service
from gateway.agent import jumphost_agent
from gateway.vendor.cex_core.ist_emit.excel_contract import resolve_execution_sheet

from test_gateway import ALICE, _lease

A1 = "202612300000000001"


def _write_fake_framework_parser(root: Path) -> Path:
    lib = root / "lib"
    lib.mkdir(parents=True, exist_ok=True)
    log_path = root / "parser_calls.log"
    (lib / "test_xlsx.py").write_text(f"""
import re
from pathlib import Path

_LOG = Path({str(log_path)!r})

def _record(name, text):
    with _LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"{{name}}:{{text}}\\n")

def _split_parameter_parts(text):
    _record("split", text)
    parts, cur, quote, esc = [], [], None, False
    for ch in text:
        if esc:
            cur.append(ch); esc = False
        elif ch == "\\\\":
            cur.append(ch); esc = True
        elif quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            cur.append(ch); quote = ch
        elif ch == ",":
            part = "".join(cur).strip()
            if part:
                parts.append(part)
            cur = []
        else:
            cur.append(ch)
    if quote is not None:
        raise ValueError("unclosed quote")
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts

def _unquote_parameter(value):
    _record("unquote", value)
    s = value.strip()
    if len(s) >= 2 and s[0] in ('"', "'") and s[-1] == s[0]:
        return s[1:-1].strip()
    return s

def _kw(part):
    quote, esc = None, False
    for i, ch in enumerate(part):
        if esc:
            esc = False
        elif ch == "\\\\":
            esc = True
        elif quote is not None:
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == "=":
            k = part[:i].strip()
            if re.match(r"^[A-Za-z_]\\w*\\Z", k):
                return k, part[i + 1:].strip()
            return None
    return None

def get_parameter(data):
    _record("get_parameter", data)
    args, kwargs = [], {{}}
    for part in _split_parameter_parts(data):
        kw = _kw(part)
        if kw is None:
            args.append(_unquote_parameter(part))
        else:
            v = _unquote_parameter(kw[1])
            kwargs[kw[0]] = int(v) if v.isdigit() else v
    return args, kwargs

def _raw_call_arguments(data, method):
    _record("raw_call_arguments", f"{{method}}:{{data}}")
    args, kwargs = [], {{}}
    for part in _split_parameter_parts(data):
        kw = _kw(part)
        if kw is None:
            args.append(_unquote_parameter(part))
        else:
            kwargs[kw[0]] = _unquote_parameter(kw[1])
    return args, kwargs
""", encoding="utf-8")
    return log_path


def _exec_row() -> int:
    wb = load_workbook(TEMPLATE)
    try:
        ws, _ = resolve_execution_sheet(wb, allow_legacy=False)
        return ws.max_row + 1
    finally:
        wb.close()


def test_freeze_calls_framework_test_xlsx_parser_and_checks_readback(tmp_path):
    fw = tmp_path / "fw"
    call_log = _write_fake_framework_parser(fw)
    row = _exec_row()

    valid = make_workbook(tmp_path / "valid.xlsx", [
        (A1, "APV_0", "repeat_read", 'repeat_read("show x", "UP", by=cmd_enable, times=5)'),
        ("", "APV_0", "table_cell", '"where 1=a", separator=":", columns=2, column=2, format="key_value", row=1'),
        ("", "test_env", "run_python", '"clientc", "a.py", "arg", timeout=30'),
        ("", "APV_0", "cmd_config", '"show a, b"'),
        ("", "APV_0", "cmd_config", '"show x", timeout=15'),
        ("", "test_env", "clientc", '"FOO=1 env"'),
        ("", "test_env", "cmd", '"if [ "$v" = "3" ]; then echo "ok"; fi", timeout=20'),
        ("", "check_point", "found", 'synconfig[ \\t]+challenge[ \\t]+"'),
    ])
    frozen = gates.freeze(valid, framework_root=fw)
    assert frozen.autoids == (A1,)
    recorded = call_log.read_text(encoding="utf-8")
    assert "get_parameter:" in recorded and "raw_call_arguments:" in recorded

    bad_cases = [
        ("APV_0", "cmd", "a, , b", "empty positional slot"),
        ("APV_0", "cmd", '"  spaced  "', "whitespace inside quotes"),
        ("APV_0", "cmd", 'k="007"', "coerces it to int 7"),
        ("APV_0", "cmd", r"a\,b", "escaped comma"),
        ("APV_0", "cmd_config", "show a, b", "['show a', 'b']"),
        ("test_env", "clientc", "show a, b", "['show a', 'b']"),
        ("test_env", "routerb", "show a, b", "['show a', 'b']"),
        ("Seg0_tmp", "cmd_seg_config", "show a, b", "['show a', 'b']"),
        ("test_env", "clientc", "FOO=1 env", "FOO"),
    ]
    for idx, (obj, method, text, expected) in enumerate(bad_cases):
        wb_bytes = make_workbook(tmp_path / f"bad_{idx}.xlsx", [(A1, obj, method, text)])
        with pytest.raises(gates.GateError) as exc:
            gates.freeze(wb_bytes, framework_root=fw)
        msg = "\n".join(exc.value.problems)
        assert f"执行!G{row}:" in msg and expected in msg, (text, msg)

    # Merged cells on execution sheet
    merged_path = tmp_path / "merged.xlsx"
    make_workbook(merged_path, [(A1, "APV_0", "cmd", "show version")])
    wb = load_workbook(merged_path)
    wb["执行"].merge_cells(f"C{row}:D{row}")
    wb.save(merged_path)
    with pytest.raises(gates.GateError, match=f"执行!C{row}:D{row}: merged cells"):
        gates.freeze(merged_path.read_bytes(), framework_root=fw)

    # Non-empty cell in column J (index 10)
    col_j_path = tmp_path / "colj.xlsx"
    make_workbook(col_j_path, [(A1, "APV_0", "cmd", "show version")])
    wb = load_workbook(col_j_path)
    wb["执行"].cell(row=row, column=10, value="hidden extra")
    wb.save(col_j_path)
    with pytest.raises(gates.GateError) as exc:
        gates.freeze(col_j_path.read_bytes(), framework_root=fw)
    assert f"执行!J{row}:" in "\n".join(exc.value.problems)
    assert "hidden extra" in "\n".join(exc.value.problems)

    # Formula literal disclosed
    eq_path = tmp_path / "eq.xlsx"
    make_workbook(eq_path, [(A1, "APV_0", "cmd", "show version")])
    wb = load_workbook(eq_path)
    wb["执行"].cell(row=row, column=4, value="=SUM(1,2)")
    wb.save(eq_path)
    with pytest.raises(gates.GateError) as exc:
        gates.freeze(eq_path.read_bytes(), framework_root=fw)
    assert "=SUM(1,2)" in "\n".join(exc.value.problems)


@pytest.mark.parametrize("seg", ["Seg0_tmp", "Seg1_tmp", "Seg2_tmp"])
def test_seg_tmp_destructive_commands_are_scanned(tmp_path, seg):
    data = make_workbook(tmp_path / f"{seg}.xlsx", [(A1, seg, "cmd_seg_config", "clear config all")])
    with pytest.raises(gates.GateError, match="destructive"):
        gates.check(gates.freeze(data), grammar=GRAMMAR)


def test_regex_anchors_reject_trailing_newline():
    assert auth._ACTOR.match("alice\n") is None
    assert auth._HEX64.match("a" * 64 + "\n") is None
    assert config._SAFE.match("ok\n") is None
    assert framework._SAFE.match("ok\n") is None
    assert framework._IMAGE_RE.match("img.click\n") is None
    assert "safe table name" in jumphost_agent.op_results({"build": "tbl\n", "case_ids": []})["error"]


@pytest.mark.parametrize("bad", [[], "", 0, False])
def test_service_rejects_non_dict_params_and_arguments(fake_env, bad):
    gw = fake_env["gateway"]
    res1 = service.handle_rpc(gw, ALICE, {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": bad})
    assert res1["error"]["code"] == -32602
    res2 = service.handle_rpc(
        gw, ALICE, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "lease_status", "arguments": bad}})
    assert res2["error"]["code"] == -32602


def test_config_preserves_explicit_zero_and_empty_list(fake_env, tmp_path):
    base = fake_env["config"].read_text(encoding="utf-8")
    empty_cases = tmp_path / "empty_cases.toml"
    empty_cases.write_text(base + "\n[upgrade]\ncases = []\n", encoding="utf-8")
    with pytest.raises(config.ConfigError, match="upgrade.cases"):
        config.load(empty_cases)

    zeros = tmp_path / "zeros.toml"
    text = (base
            .replace("lease_ttl_s = 600", "lease_ttl_s = 0")
            .replace("step_timeout_s = 3", "step_timeout_s = 0")
            .replace("login_timeout_s = 5", "login_timeout_s = 0")
            + "\n[listen]\nport = 0\n")
    zeros.write_text(text, encoding="utf-8")
    cfg = config.load(zeros)
    assert (cfg.port, cfg.lease_ttl_s,
            cfg.init_step_timeout_s, cfg.login_timeout_s) == (0, 0, 0, 0)


def test_read_conf_and_bed_reject_git_conflict_markers(fake_env):
    conf = fake_env["apv"] / "conf" / "bed.conf"
    conf.write_text(conf.read_text(encoding="utf-8") + "\n<<<<<<< HEAD\nfoo = 1\n", encoding="utf-8")
    with pytest.raises(framework.FrameworkError, match="conflict"):
        framework.read_conf(fake_env["gateway"].cfg)
    with pytest.raises(ValueError, match="conflict"):
        bed.collect(fake_env["gateway"].cfg, hosts=lambda h: {}, probe_show_ip=lambda i: "",
                    reachable=lambda ip: False)


def test_case_sessions_returns_all_files_untruncated_and_unredacted(tmp_path):
    case_dir = tmp_path / A1
    case_dir.mkdir()
    payload = "password=hunter2secret\n" + ("x" * 13000) + "\nend\r\n"
    for i in range(10):
        (case_dir / f"s{i:02d}.txt").write_bytes(payload.encode())
    sessions = framework.case_sessions(tmp_path, A1)
    assert len(sessions) == 10
    assert sessions["s09.txt"] == payload


def test_tail_lines_single_long_line_ending_with_newline():
    assert framework.tail_lines("a" * 50 + "\n", 10) == "a" * 9 + "\n"
    assert framework.tail_lines("a" * 50 + "\r\n", 10) == "a" * 8 + "\r\n"


def test_outputs_and_errors_are_not_redacted_or_truncated(fake_env, tmp_path, monkeypatch):
    gw = fake_env["gateway"]
    base = tmp_path / "rep"
    cdir = base / A1
    cdir.mkdir(parents=True)
    long_log = "password=hunter2secret\n" + ("L" * 21000) + "\n"
    (cdir / f"{A1}.txt").write_bytes(long_log.encode())
    assert framework.delivery_logs(base)[A1]["log"] == long_log

    raw_reply = {"command": "show version", "output": f"devpass {CRED_LITERAL}",
                 "raw_output": f"RAW devpass {CRED_LITERAL}\r\n", "reached_device": True}
    monkeypatch.setattr(framework, "agent_call", lambda *a, **k: raw_reply)
    probed = framework.probe(gw.cfg, "show version", gw.cfg.build, 0)
    assert probed["raw_output"] == raw_reply["raw_output"]
    assert probed["output"] == raw_reply["output"]

    lease = _lease(gw)
    out = gw.call(ALICE, "probe_show", {**lease, "command": "show version"})
    assert out["ok"] and CRED_LITERAL in out["output"] and out["raw_output"] == raw_reply["raw_output"]

    long_err = "E" * 650
    monkeypatch.setattr(framework, "probe", lambda *a, **k: {"error": long_err, "reached_device": True})
    failed = gw.call(ALICE, "probe_show", {**lease, "command": "show version"})
    assert failed["ok"] is False and long_err in failed["error"]
    audit_lines = gw.audit_path.read_text(encoding="utf-8").splitlines()
    last = json.loads(audit_lines[-1])
    assert long_err in last["reason"]


def test_op_probe_preserves_blank_echo_and_caret_line(monkeypatch):
    class _Chan:
        def __init__(self):
            self.buf = [b"SYNTH>"]

        def send(self, value):
            replies = {
                "enable\n": [b"enable\r\nSYNTH#"],
                "no page\n": [b"no page\r\nSYNTH#"],
                "show bogus\n": [b"show bogus\r\n\r\n     ^\r\nSYNTH#"],
            }
            self.buf.extend(replies[value])

        def recv_ready(self):
            return bool(self.buf)

        def recv(self, _size):
            return self.buf.pop(0)

    chan = _Chan()
    client = types.SimpleNamespace(set_missing_host_key_policy=lambda p: None,
                                   connect=lambda **kw: None, invoke_shell=lambda: chan,
                                   close=lambda: None)
    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace(
        SSHClient=lambda: client, AutoAddPolicy=object))
    monkeypatch.setattr(jumphost_agent, "PROMPT_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "COMMAND_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "QUIET_S", 0.05)
    reply = jumphost_agent.op_probe({"ip": "192.0.2.70", "user": "u", "passwd": "p",
                                     "command": "show bogus"})
    assert reply["syntax_error"] is True
    assert reply["output"] == "show bogus\r\n\r\n     ^\r\nSYNTH#"
    assert reply["raw_output"] == "show bogus\r\n\r\n     ^\r\nSYNTH#"


def test_op_hosts_separates_stdout_stderr_and_returns_exit_code(monkeypatch, tmp_path):
    apv = tmp_path / "apv"
    (apv / "lib").mkdir(parents=True)
    (apv / "lib" / "ssh_server.py").write_text('ssh.connect(username="u", password="p")\n')
    seen_cmd = []

    class _Chan:
        def __init__(self):
            self.out = [b"eth0 UP\n"]
            self.err = [b"ip: command warning\n"]

        def settimeout(self, _t):
            pass

        def exec_command(self, cmd):
            seen_cmd.append(cmd)

        def recv_ready(self):
            return bool(self.out)

        def recv(self, _n):
            return self.out.pop(0)

        def recv_stderr_ready(self):
            return bool(self.err)

        def recv_stderr(self, _n):
            return self.err.pop(0)

        def exit_status_ready(self):
            return not self.out and not self.err

        def recv_exit_status(self):
            return 1

    class _Key:
        def get_name(self):
            return "ssh-ed25519"

        def asbytes(self):
            return b"fakekey"

    class _Transport:
        def __init__(self, _sock):
            pass

        def start_client(self, timeout=8):
            pass

        def get_remote_server_key(self):
            return _Key()

        def auth_password(self, u, p):
            pass

        def open_session(self, timeout=8):
            return _Chan()

        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace(Transport=_Transport))
    import socket
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: object())
    res = jumphost_agent.op_hosts({"apv_src": str(apv), "hosts": {"h1": "192.0.2.5"},
                                   "pins": str(tmp_path / "pins.json")})
    assert "2>/dev/null" not in seen_cmd[0]
    assert res["hosts"]["h1"]["stdout"] == "eth0 UP\n"
    assert res["hosts"]["h1"]["stderr"] == "ip: command warning\n"
    assert res["hosts"]["h1"]["exit_code"] == 1


def test_console_init_one_returns_raw_output_and_fails_on_device_rejection(tmp_path):
    script = tmp_path / "bad_cu.py"
    script.write_text(
        "import sys\n"
        "sys.stdout.write('Connected.\\r\\n'); sys.stdout.flush()\n"
        "state = 'start'\n"
        "for raw in sys.stdin:\n"
        "    line = raw.strip()\n"
        "    if state == 'start':\n"
        "        sys.stdout.write('login: '); state = 'user'\n"
        "    elif state == 'user':\n"
        "        sys.stdout.write('Password: '); state = 'pass'\n"
        "    elif state == 'pass':\n"
        "        sys.stdout.write('APV#'); state = 'enable'\n"
        "    elif line == 'conf ter':\n"
        "        sys.stdout.write('APV(config)#'); state = 'config'\n"
        "    elif line == 'bad cmd':\n"
        "        sys.stdout.write(\"bad cmd\\r\\n   ^\\r\\n% Invalid input\\r\\nAPV(config)#\")\n"
        "    else:\n"
        "        sys.stdout.write('APV#')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    res = console.init_one(
        0, console_argv=[sys.executable, str(script)], tty="ttyS0",
        hostname="APV", user="admin", passwd="p", commands=["bad cmd"],
        long_commands={}, step_timeout=3, login_timeout=5,
    )
    assert res.status == "error"
    assert res.failed_step == "bad cmd"
    assert "% Invalid input" in res.raw_output and "^" in res.raw_output


def test_submitted_at_uses_utc_z_format(fake_env, tmp_path):
    gw = fake_env["gateway"]
    lease = _lease(gw)
    data = make_workbook(tmp_path / "t.xlsx", [(A1, "APV_0", "cmd", "show version")])
    submitted = gw.call(ALICE, "case_submit", {**lease, "xlsx_b64": base64.b64encode(data).decode()})
    assert submitted["ok"], submitted
    results = gw.call(ALICE, "case_results", {"task_id": submitted["task_id"]})
    assert results["submitted_at"].endswith("Z") and "+00:00" not in results["submitted_at"]


# ── Retraction items #5–#9 regression tests ─────────────────────────────────────────

def test_env_prepare_refuses_truncated_or_errored_probe(fake_env, monkeypatch):
    from conftest import BUILD

    gw = fake_env["gateway"]
    lease = _lease(gw)
    monkeypatch.setattr(framework, "device_reachable", lambda ip, **_: True)
    raw_b64 = base64.b64encode(b"raw bytes").decode("ascii")
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
        "output": f"Software Version : {BUILD}\n",
        "raw_output": f"RAW {BUILD}\n",
        "raw_output_encoding": "utf-8-replace",
        "raw_output_base64": raw_b64,
        "truncated": True,
        "note": "no device prompt within 45s; output may be incomplete",
        "reached_device": True,
    })
    out = gw.call(ALICE, "env_prepare", lease)
    assert out["ok"] is True and out["ready"] is False, out
    assert "device_build" not in out
    assert lease["lease_id"] not in gw._observed_builds
    check = next(c for c in out["checks"] if c["check"] == "device_build")
    assert check["ok"] is False
    assert check["truncated"] is True
    assert "no device prompt" in check["note"] and "no device prompt" in check["detail"]
    assert check["output"] == f"Software Version : {BUILD}\n"
    assert check["raw_output"] == f"RAW {BUILD}\n"
    assert check["raw_output_base64"] == raw_b64
    assert check["raw_output_encoding"] == "utf-8-replace"

    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
        "output": f"Software Version : {BUILD}\n",
        "error": "OSError: link reset",
        "reached_device": True,
    })
    out2 = gw.call(ALICE, "env_prepare", lease)
    assert out2["ready"] is False
    assert "device_build" not in out2
    assert lease["lease_id"] not in gw._observed_builds
    check2 = next(c for c in out2["checks"] if c["check"] == "device_build")
    assert check2["ok"] is False and "link reset" in check2["error"]
    assert check2["output"] == f"Software Version : {BUILD}\n"


def test_console_init_one_fails_on_bare_caret_and_replaces_invalid_utf8(tmp_path):
    script = tmp_path / "caret_cu.py"
    script.write_text(
        "import sys\n"
        "sys.stdout.write('Connected.\\r\\n'); sys.stdout.flush()\n"
        "state = 'start'\n"
        "for raw in sys.stdin:\n"
        "    line = raw.strip()\n"
        "    if state == 'start':\n"
        "        sys.stdout.write('login: '); state = 'user'\n"
        "    elif state == 'user':\n"
        "        sys.stdout.write('Password: '); state = 'pass'\n"
        "    elif state == 'pass':\n"
        "        sys.stdout.write('APV#'); state = 'enable'\n"
        "    elif line == 'conf ter':\n"
        "        sys.stdout.write('APV(config)#'); state = 'config'\n"
        "    elif line == 'bad cmd':\n"
        "        sys.stdout.write('bad cmd\\r\\n   ^\\r\\nAPV(config)#')\n"
        "    else:\n"
        "        sys.stdout.write('APV#')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    res = console.init_one(
        0, console_argv=[sys.executable, str(script)], tty="ttyS0",
        hostname="APV", user="admin", passwd="p", commands=["bad cmd"],
        long_commands={}, step_timeout=3, login_timeout=5,
    )
    assert res.status == "error"
    assert res.failed_step == "bad cmd"
    assert "^" in res.raw_output

    con = console.Console([sys.executable, "-c",
                           "import sys; sys.stdout.buffer.write(b'bad\\xffcmd\\r\\nAPV(config)#'); sys.stdout.buffer.flush()"])
    try:
        ok, text = con.read_until(r"\(config\)#", 5)
    finally:
        con.close()
    assert ok and "\ufffd" in text and "bad\ufffdcmd" in text


def test_op_results_no_overwrite_null_preserved_and_strict_url_anchoring(monkeypatch):
    a1 = "202612300000000011"
    a2 = "202612300000000012"
    a3 = "202612300000000013"
    owned_base = "report/run-this/sdns/cex_1/ist_staging_sdns/x/test_xlsx/case.xlsx"
    rows = [
        (a1, "FAIL", f"http://jumphost/test/fw/{owned_base}/{a1}/1/"),
        (a1, "PASS", f"http://jumphost/test/fw/{owned_base}/{a1}/2/"),
        (a2, None, f"http://jumphost/test/fw/{owned_base}/{a2}/1/"),
        (a3, "PASS", f"http://jumphost/test/fw/report/run-other/sdns/{owned_base}/{a3}/1/"),
        (a3, "PASS", f"http://jumphost/test/fw/report/run-other/x?next=/{owned_base}/{a3}/1/"),
        (a3, "PASS", f"http://jumphost/test/fw/report/run-this/sdns/../../{owned_base}/{a3}/1/"),
        (a3, "PASS", f"http://jumphost/test/fw/{owned_base}.bak/{a3}/1/"),
    ]

    class _Cur:
        def execute(self, sql, params):
            pass

        def fetchall(self):
            return rows

        def close(self):
            pass

    class _Conn:
        def cursor(self):
            return _Cur()

        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "pymysql", types.SimpleNamespace(connect=lambda **kw: _Conn()))
    out = jumphost_agent.op_results({
        "build": "SAMPLE_BUILD_LOCAL",
        "mysql_ip": "192.0.2.9",
        "mysql_password": "pw",
        "case_ids": [a1, a2, a3],
        "run_dir": "run-this",
        "report_path": owned_base,
    })
    assert out["results"][a1] == "INCONCLUSIVE"
    assert len(out["conflicts"][a1]) == 2
    assert {r["result"] for r in out["conflicts"][a1]} == {"FAIL", "PASS"}
    assert a2 in out["results"] and out["results"][a2] is None
    assert a3 not in out["results"]
    assert out["ignored_rows"] == 4


def test_case_results_flags_conflicts_abnormal_rc_and_log_issues(fake_env, tmp_path, monkeypatch):
    gw = fake_env["gateway"]
    lease = _lease(gw)
    data = make_workbook(tmp_path / "rc.xlsx", [(A1, "APV_0", "cmd", "show version")])
    monkeypatch.setattr(framework, "launch_run", lambda cfg, task_id, *_:
                        framework.task_paths(cfg, task_id)["start"].write_text("start"))
    submitted = gw.call(ALICE, "case_submit", {**lease, "xlsx_b64": base64.b64encode(data).decode()})
    assert submitted["ok"], submitted
    task_id = submitted["task_id"]
    base = gw.cfg.apv_src / "report" / "run-rc" / "sdns"
    base.mkdir(parents=True)
    monkeypatch.setattr(framework, "delivery_report_lookup", lambda *_: {"base": base, "reason": None})
    monkeypatch.setattr(framework, "case_sessions", lambda *_: {})

    # Conflicting rows from result store
    monkeypatch.setattr(framework, "read_status", lambda *_: {"state": "done", "rc": 0, "log_tail": "ok"})
    monkeypatch.setattr(framework, "query_results", lambda *a, **kw: {
        "results": {A1: "INCONCLUSIVE"},
        "conflicts": {A1: [{"case_id": A1, "result": "FAIL", "url": "u1"},
                           {"case_id": A1, "result": "PASS", "url": "u2"}]},
    })
    monkeypatch.setattr(framework, "delivery_logs", lambda *_: {A1: {"stale": False, "log": "end"}})
    conflict_res = gw.call(ALICE, "case_results", {"task_id": task_id})
    assert conflict_res["complete"] is False and conflict_res["channel"] == "result_conflict"
    assert len(conflict_res["conflicts"][A1]) == 2

    # Abnormal rc (2, None, and 1 with only PASS)
    monkeypatch.setattr(framework, "query_results", lambda *a, **kw: {"results": {A1: "PASS"}})
    for bad_rc in (2, None, 1):
        monkeypatch.setattr(framework, "read_status", lambda *_, _rc=bad_rc: {
            "state": "done", "rc": _rc, "log_tail": "runner output"})
        res = gw.call(ALICE, "case_results", {"task_id": task_id})
        assert res["complete"] is False and res["channel"] == "runner_error", (bad_rc, res)

    # Truncated and missing logs
    monkeypatch.setattr(framework, "read_status", lambda *_: {"state": "done", "rc": 0, "log_tail": "ok"})
    monkeypatch.setattr(framework, "delivery_logs", lambda *_: {
        A1: {"stale": False, "log": "partial", "log_truncated": True}})
    trunc_res = gw.call(ALICE, "case_results", {"task_id": task_id})
    assert trunc_res["complete"] is False and trunc_res["channel"] == "incomplete_logs"
    assert trunc_res["cases"][0]["log_truncated"] is True

    monkeypatch.setattr(framework, "delivery_logs", lambda *_: {})
    miss_res = gw.call(ALICE, "case_results", {"task_id": task_id})
    assert miss_res["complete"] is False and miss_res["cases"][0]["log_missing"] is True

    # delivery_logs discloses OSError instead of raising or hiding
    monkeypatch.undo()
    cdir = base / A1
    cdir.mkdir()
    (cdir / f"{A1}.txt").write_text("log", encoding="utf-8")
    monkeypatch.setattr(framework, "read_verbatim", lambda p: (_ for _ in ()).throw(OSError("disk err")))
    logs = framework.delivery_logs(base)
    assert "disk err" in logs[A1]["log_error"]


def test_bed_topology_and_collect_preserve_probe_and_host_errors(fake_env, monkeypatch):
    from test_bed_topology import CONF, JUMPHOST_ADDR, SHOW_IP

    gw = fake_env["gateway"]
    cfg = gw.cfg
    cfg.conf_path.write_text(CONF, encoding="utf-8")
    monkeypatch.setattr(bed, "_local", lambda argv: JUMPHOST_ADDR if argv[0] == "ip" else "")
    monkeypatch.setattr(framework, "device_reachable", lambda *_: True)
    monkeypatch.setattr(framework, "bed_hosts", lambda _cfg, hosts: {
        "routera": {"ip": "198.51.100.206", "output": "2: eth0 inet 203.0.113.206/24\n",
                    "stdout": "2: eth0 inet 203.0.113.206/24\n",
                    "stderr": "ip: permission warning\n", "exit_code": 0},
        "server231": {"ip": "198.51.100.231", "output": "2: eth0 inet 192.0.2.231/24\n",
                      "stdout": "2: eth0 inet 192.0.2.231/24\n",
                      "stderr": "", "exit_code": 2},
    })

    def fake_probe(_cfg, _cmd, _build, index):
        if index == 0:
            return {"output": SHOW_IP, "raw_output": "RAW0", "truncated": True,
                    "note": "no device prompt within 45s", "reached_device": True}
        return {"error": "ssh reset", "note": "auth note", "reached_device": True}

    monkeypatch.setattr(framework, "probe", fake_probe)
    lease = _lease(gw)
    answer = gw.call(ALICE, "bed_topology", {**lease, "refresh": True})
    assert answer["ok"] is True
    obs = answer["observation"]
    assert obs["device_probe_errors"]["APV0"]["truncated"] is True
    assert "no device prompt" in obs["device_probe_errors"]["APV0"]["note"]
    assert obs["device_probe_errors"]["APV0"]["raw_output"] == "RAW0"
    assert obs["device_probe_errors"]["APV1"]["error"] == "ssh reset"
    assert obs["device_probe_errors"]["APV1"]["note"] == "auth note"
    assert "ip: permission warning" in obs["host_errors"]["routera"]["stderr"]
    assert obs["host_errors"]["server231"]["exit_code"] == 2
    assert set(obs["unprobed_devices"]) == {"APV0", "APV1", "routerA", "server231"}
    by_name = {d["name"]: d for d in answer["topology"]["devices"]}
    assert "interfaces" not in by_name["APV0"] and by_name["APV0"].get("_mask_assumed") is True
    assert "interfaces" not in by_name["APV1"] and by_name["APV1"].get("_mask_assumed") is True
    assert "203.0.113.206/24" not in by_name["routerA"].get("ipv4", [])
    assert "192.0.2.231/24" not in by_name["server231"].get("ipv4", [])


def test_gates_lists_all_formula_cells_without_truncation(tmp_path):
    path = tmp_path / "many_formulas.xlsx"
    make_workbook(path, [(A1, "APV_0", "cmd", "show version")])
    wb = load_workbook(path)
    ws, layout = resolve_execution_sheet(wb, allow_legacy=False)
    for i in range(25):
        ws.cell(row=layout.data_start + i, column=4, value=f"={i}+1")
    wb.save(path)
    wb.close()
    with pytest.raises(gates.GateError) as exc:
        gates.freeze(path.read_bytes())
    msg = "\n".join(exc.value.problems)
    assert "more formula cells" not in msg
    for i in range(25):
        assert f"执行!D{layout.data_start + i}:" in msg


def test_read_status_returns_full_log_and_discloses_oserror(fake_env):
    cfg = fake_env["gateway"].cfg
    task_id = "cex_" + "f" * 32
    paths = framework.task_paths(cfg, task_id)
    paths["status"].parent.mkdir(parents=True, exist_ok=True)
    paths["status"].write_text(json.dumps({"state": "done", "rc": 0}), encoding="utf-8")
    lines = [f"line-{i:02d}\n" for i in range(40)]
    paths["log"].write_text("".join(lines), encoding="utf-8")
    status = framework.read_status(cfg, task_id)
    assert status["log_tail"] == "".join(lines)
    assert "log_error" not in status

    paths["log"].unlink()
    missing = framework.read_status(cfg, task_id)
    assert missing["log_tail"] == "" and "log_error" in missing


def test_agent_call_returns_full_stderr_without_800_char_cap(fake_env, tmp_path):
    import dataclasses

    fake_py = tmp_path / "fake_py38.py"
    fake_py.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.stderr.write('X' * 1500)\n",
        encoding="utf-8",
    )
    fake_py.chmod(0o755)
    cfg = dataclasses.replace(fake_env["gateway"].cfg, py38=fake_py)
    out = framework.agent_call(cfg, {"op": "probe"})
    assert out["error"] == "agent returned no JSON"
    assert out["stderr"] == "X" * 1500


def test_probe_preserves_raw_output_base64_and_encoding(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    raw_b64 = base64.b64encode(b"wire\xffbytes").decode("ascii")
    monkeypatch.setattr(framework, "agent_call", lambda *a, **k: {
        "command": "show version",
        "output": "out",
        "raw_output": "wire\ufffdbytes",
        "raw_output_base64": raw_b64,
        "raw_output_encoding": "utf-8-replace",
        "reached_device": True,
    })
    probed = framework.probe(gw.cfg, "show version", gw.cfg.build, 0)
    assert probed["raw_output_base64"] == raw_b64
    assert probed["raw_output_encoding"] == "utf-8-replace"


def test_load_framework_parsers_rejects_missing_test_xlsx_and_uses_lock(tmp_path):
    import threading

    valid = make_workbook(tmp_path / "v.xlsx", [(A1, "APV_0", "cmd", "show version")])
    with pytest.raises(gates.GateError, match="framework parser"):
        gates.freeze(valid, framework_root=tmp_path / "missing_fw")

    assert isinstance(gates._PARSER_LOCK, type(threading.Lock()))
    fw = tmp_path / "fw"
    _write_fake_framework_parser(fw)
    errors: list[Exception] = []

    def worker():
        try:
            gates.freeze(valid, framework_root=fw)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors


def test_check_g_readback_checks_multiline_single_cmd_methods(tmp_path):
    fw = tmp_path / "fw"
    _write_fake_framework_parser(fw)
    row = _exec_row()
    bad_single = make_workbook(tmp_path / "ml_bad.xlsx", [
        (A1, "APV_0", "cmd_config", "a, , b\nline2"),
    ])
    with pytest.raises(gates.GateError) as exc:
        gates.freeze(bad_single, framework_root=fw)
    assert f"执行!G{row}:" in "\n".join(exc.value.problems)

    ok_multi = make_workbook(tmp_path / "ml_ok.xlsx", [
        (A1, "APV_0", "cmds_config", "a, , b\nline2"),
        ("", "APV_0", "execute", "a, , b\nline2"),
    ])
    assert gates.freeze(ok_multi, framework_root=fw).autoids == (A1,)


def test_device_index_supports_double_digit_devices():
    assert gates.device_index("APV_10") == 10
    assert gates.device_index("APV_12") == 12
    assert gates.device_index("Seg10_tmp") == 10


# ── Second-review findings #5–#10 and minor fixes ───────────────────────────────────

def test_load_framework_parsers_rejects_empty_or_incomplete_test_xlsx(tmp_path):
    valid = make_workbook(tmp_path / "v.xlsx", [(A1, "APV_0", "cmd", "show version")])
    empty_fw = tmp_path / "empty_fw"
    (empty_fw / "lib").mkdir(parents=True)
    (empty_fw / "lib" / "test_xlsx.py").write_text("", encoding="utf-8")
    with pytest.raises(gates.GateError, match="missing required attribute"):
        gates.freeze(valid, framework_root=empty_fw)

    partial_fw = tmp_path / "partial_fw"
    (partial_fw / "lib").mkdir(parents=True)
    (partial_fw / "lib" / "test_xlsx.py").write_text(
        "def _split_parameter_parts(t): return [t]\n"
        "def _unquote_parameter(t): return t\n",
        encoding="utf-8",
    )
    with pytest.raises(gates.GateError) as exc:
        gates.freeze(valid, framework_root=partial_fw)
    msg = "\n".join(exc.value.problems)
    assert "get_parameter" in msg and "_raw_call_arguments" in msg

    non_call_fw = tmp_path / "non_call_fw"
    (non_call_fw / "lib").mkdir(parents=True)
    (non_call_fw / "lib" / "test_xlsx.py").write_text(
        "_split_parameter_parts = 123\n"
        "def _unquote_parameter(t): return t\n"
        "def get_parameter(t): return ([], {})\n"
        "def _raw_call_arguments(t, m=''): return ([], {})\n",
        encoding="utf-8",
    )
    with pytest.raises(gates.GateError, match="_split_parameter_parts"):
        gates.freeze(valid, framework_root=non_call_fw)


def test_bed_local_and_collect_report_failures_in_host_errors(fake_env, monkeypatch):
    import subprocess
    from test_bed_topology import CONF

    def raise_oserror(argv, **kw):
        raise OSError("binary missing")

    monkeypatch.setattr(subprocess, "run", raise_oserror)
    err_res = bed._local(["ip", "-o", "addr", "show"])
    assert isinstance(err_res, dict) and "OSError" in err_res["error"] and "binary missing" in err_res["error"]

    def raise_timeout(argv, **kw):
        raise subprocess.TimeoutExpired(argv, 15, output=b"partial out", stderr=b"partial err")

    monkeypatch.setattr(subprocess, "run", raise_timeout)
    to_res = bed._local(["ip", "-o", "addr", "show"])
    assert isinstance(to_res, dict) and "TimeoutExpired" in to_res["error"]
    assert to_res["stdout"] == "partial out" and to_res["stderr"] == "partial err"

    def fake_run(argv, **kw):
        if argv[0] == "ip":
            raise OSError("ip unavailable")
        return subprocess.CompletedProcess(argv, 1, "arp out", "arp failed\n")

    monkeypatch.setattr(subprocess, "run", fake_run)
    rc_res = bed._local(["arp", "-an"])
    assert isinstance(rc_res, dict) and rc_res["returncode"] == 1
    assert rc_res["stdout"] == "arp out" and rc_res["stderr"] == "arp failed\n"

    cfg = fake_env["gateway"].cfg
    cfg.conf_path.write_text(CONF, encoding="utf-8")
    out = bed.collect(cfg, hosts=lambda h: {}, probe_show_ip=lambda i: "", reachable=lambda ip: False)
    host_errors = out["observation"]["host_errors"]
    assert "jumphost_ip" in host_errors and "OSError" in host_errors["jumphost_ip"]["error"]
    assert "jumphost_arp" in host_errors and host_errors["jumphost_arp"]["returncode"] == 1
    assert host_errors["jumphost_arp"]["stderr"] == "arp failed\n"


def test_env_prepare_rejects_syntax_error_and_preserves_probe_extra(fake_env, monkeypatch):
    from conftest import BUILD

    gw = fake_env["gateway"]
    lease = _lease(gw)
    monkeypatch.setattr(framework, "device_reachable", lambda ip, **_: True)
    raw_b64 = base64.b64encode(b"wire").decode("ascii")
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
        "output": f"Software Version : {BUILD}\n   ^\n",
        "raw_output": "RAW\n",
        "raw_output_encoding": "utf-8-replace",
        "raw_output_base64": raw_b64,
        "syntax_error": True,
        "note": "paging note",
        "reached_device": True,
    })
    out = gw.call(ALICE, "env_prepare", lease)
    assert out["ok"] is True and out["ready"] is False, out
    assert "device_build" not in out
    assert lease["lease_id"] not in gw._observed_builds
    check = next(c for c in out["checks"] if c["check"] == "device_build")
    assert check["ok"] is False and check["syntax_error"] is True
    assert check["note"] == "paging note" and check["raw_output_base64"] == raw_b64
    assert "syntax error" in check["detail"]

    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
        "output": f"Software Version : {BUILD}\n",
        "raw_output": "RAW_OK\n",
        "raw_output_encoding": "utf-8-replace",
        "raw_output_base64": raw_b64,
        "note": "paging note",
        "reached_device": True,
    })
    ok_out = gw.call(ALICE, "env_prepare", lease)
    assert ok_out["ok"] is True and ok_out["ready"] is True
    ok_check = next(c for c in ok_out["checks"] if c["check"] == "device_build")
    assert ok_check["note"] == "paging note" and ok_check["raw_output_base64"] == raw_b64


def test_op_probe_detects_caret_with_error_line_below(monkeypatch):
    class _Chan:
        def __init__(self):
            self.buf = [b"SYNTH>"]

        def send(self, value):
            replies = {
                "enable\n": [b"enable\r\nSYNTH#"],
                "no page\n": [b"no page\r\nSYNTH#"],
                "show bogus\n": [b"show bogus\r\n   ^\r\n% Invalid input detected\r\nSYNTH#"],
            }
            self.buf.extend(replies[value])

        def recv_ready(self):
            return bool(self.buf)

        def recv(self, _size):
            return self.buf.pop(0)

    chan = _Chan()
    client = types.SimpleNamespace(set_missing_host_key_policy=lambda p: None,
                                   connect=lambda **kw: None, invoke_shell=lambda: chan,
                                   close=lambda: None)
    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace(
        SSHClient=lambda: client, AutoAddPolicy=object))
    monkeypatch.setattr(jumphost_agent, "PROMPT_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "COMMAND_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "QUIET_S", 0.05)
    reply = jumphost_agent.op_probe({"ip": "192.0.2.70", "user": "u", "passwd": "p",
                                     "command": "show bogus"})
    assert reply["syntax_error"] is True


def test_console_device_error_re_matches_bare_cr_lines():
    assert console._DEVICE_ERROR_RE.search("bad cmd\r   ^\rAPV(config)#")
    assert console._DEVICE_ERROR_RE.search("bad cmd\r% Invalid input\rAPV(config)#")
    assert console._DEVICE_ERROR_RE.search("bad cmd\rError: nope\rAPV(config)#")
    assert console._DEVICE_ERROR_RE.search("ok cmd\rAPV(config)#") is None
    assert console._DEVICE_ERROR_RE.search("foo ^ bar\rAPV(config)#") is None


def test_sync_gateway_vendor_excludes_credential_literals(tmp_path):
    import importlib.util
    import subprocess

    script = Path(__file__).resolve().parents[2] / "tools" / "sync_gateway_vendor.py"
    spec = importlib.util.spec_from_file_location("_test_sync_gateway_vendor", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.PARTS == ("cex_core",)
    assert not hasattr(mod, "_credential_literals")
    assert mod._owned("credential_literals.py", mod.PARTS) is False

    repo = tmp_path / "skills"
    (repo / "cex_core").mkdir(parents=True)
    (repo / "cex_core" / "__init__.py").write_text("", encoding="utf-8")
    for cmd in (["init", "-q"], ["add", "-A"],
                ["-c", "user.name=T", "-c", "user.email=t@example.com",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "init"]):
        subprocess.run(["git", "-C", str(repo), *cmd], check=True)
    built = mod.build(repo)
    assert "credential_literals.py" not in built and "cex_core/__init__.py" in built


def test_url_owned_rejects_backslash_and_encoded_backslash():
    assert jumphost_agent._url_owned(
        "http://j/report/r1/sdns\\..\\x", "/report/r1/", None) is False
    assert jumphost_agent._url_owned(
        "http://j/report/r1/sdns%5c..%5cx", "/report/r1/", None) is False


def test_probe_show_preserves_wire_capture_on_error(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    lease = _lease(gw)
    raw_b64 = base64.b64encode(b"RAW\xff").decode("ascii")
    monkeypatch.setattr(framework, "probe", lambda *a, **k: {
        "error": "RuntimeError: link lost",
        "reached_device": True,
        "output": "partial",
        "raw_output": "RAW\ufffd",
        "raw_output_encoding": "utf-8-replace",
        "raw_output_base64": raw_b64,
        "note": "paging note",
    })
    failed = gw.call(ALICE, "probe_show", {**lease, "command": "show version"})
    assert failed["ok"] is False and "RuntimeError: link lost" in failed["error"]
    assert failed["output"] == "partial"
    assert failed["raw_output"] == "RAW\ufffd"
    assert failed["raw_output_encoding"] == "utf-8-replace"
    assert failed["raw_output_base64"] == raw_b64
    assert failed["note"] == "paging note"


def test_dead_credential_literals_removed():
    import inspect

    assert "credential_literals" not in inspect.signature(gates.check).parameters
    assert not (Path(gates.__file__).resolve().parent / "vendor" / "credential_literals.py").exists()
