"""Offline regression tests for the 79 managed gateway agent modules ported from gateway.bundle (06ee69e)."""

from __future__ import annotations

import os
import sys
import types
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace

import pytest


def test_verified_api_classify_layers_and_bindings():
    from gateway.agent.verified_api import ApiReply, ApiUnavailable, classify

    command = "show synthetic"
    cmd_digest = sha256(command.encode()).hexdigest()
    binding = dict(
        request_id="req-1",
        workbook="a" * 64,
        item="c1",
        row=7,
        context="segment.api",
        command_sha256=cmd_digest,
        identity="api",
        segment="seg0",
        correlation="corr-1",
    )
    reply = ApiReply("corr-1", "api", "seg0", cmd_digest, 200, True, True, "device text")

    for changed_reply, expected in [
        (reply, (True, True, True)),
        (replace(reply, status=403), (False, None, None)),
        (replace(reply, command_ok=False), (True, False, None)),
        (replace(reply, command_ok=None), (True, None, None)),
        (replace(reply, business_ok=False), (True, True, False)),
        (replace(reply, business_ok=None), (True, True, None)),
    ]:
        evidence = classify(changed_reply, **binding)
        assert (evidence["api_ok"], evidence["command_ok"], evidence["business_ok"]) == expected
        assert evidence["correlation_sha256"] == sha256(b"corr-1").hexdigest()
        assert evidence["output_sha256"] == sha256(b"device text").hexdigest()
        assert "output" not in evidence
        assert "correlation" not in evidence

    for bad in [
        dict(correlation="corr-2"),
        dict(identity="operator"),
        dict(segment=None),
        dict(sent_sha256="b" * 64),
        dict(command_ok=1),
        dict(business_ok="yes"),
        dict(status=99),
        dict(status=600),
    ]:
        with pytest.raises(ApiUnavailable):
            classify(replace(reply, **bad), **binding)


def test_verified_api_batch_cli_and_rest_batch_no_fallback():
    from gateway.agent.verified_api import ApiReply, ApiUnavailable, RestBatch, batch_cli

    command = 'curl "http://192.0.2.10:18080/b.txt"'
    cmd_digest = sha256(command.encode()).hexdigest()
    raw_output = "password=SyntheticPass!99 " + ("x" * 100_000)
    base_binding = dict(
        request_id="req-2",
        workbook="a" * 64,
        item="c2",
        row=6,
        context="segment.api",
        command_sha256=cmd_digest,
        identity="api",
        segment="seg0",
        correlation="corr-2",
    )

    auth_calls = []

    class RejectSession:
        def authorize_batch(self, binding):
            auth_calls.append(binding)
            return False

    with pytest.raises(ApiUnavailable):
        batch_cli(RejectSession(), "other", binding=base_binding, record=lambda _: True)
    assert auth_calls == []

    for bad_cmd in ("", command + "\n", command + "\r", command + "\x00"):
        bad_binding = dict(base_binding, command_sha256=sha256(bad_cmd.encode()).hexdigest())
        with pytest.raises(ApiUnavailable):
            batch_cli(RejectSession(), bad_cmd, binding=bad_binding, record=lambda _: True)
    assert auth_calls == []

    for segment in (None, "seg0"):
        requests = []
        recorded = []
        binding = dict(base_binding, segment=segment)
        reply = ApiReply("corr-2", "api", segment, cmd_digest, 200, True, True, raw_output)
        session = SimpleNamespace(
            authorize_batch=lambda actual: actual == binding,
            post_once=lambda path, **kw: requests.append((path, kw)) or reply,
        )
        codec = SimpleNamespace(
            encode=lambda text: {"line": text},
            observe=lambda response, **_: response,
            batch_cli_path="/rest/example/batch_cli",
        )
        actual = batch_cli(
            RestBatch(session, codec),
            command,
            binding=binding,
            record=lambda outcome: recorded.append(outcome) is None,
        )
        assert requests == [("/rest/example/batch_cli", {"body": {"line": command}, "correlation": "corr-2"})]
        assert actual["channel"] == "api"
        assert actual["output"] == raw_output
        assert actual["executed_sha256"] == cmd_digest
        assert actual["identity"] == {"identity": "api", "segment": segment}
        assert recorded[0]["segment"] == segment
        assert recorded[0]["output_sha256"] == sha256(raw_output.encode()).hexdigest()

    # Non-True return from record sink fails closed
    reply_ok = ApiReply("corr-2", "api", "seg0", cmd_digest, 200, True, True, "ok")
    session_ok = SimpleNamespace(
        authorize_batch=lambda actual: actual == base_binding,
        batch_cli=lambda cmd, *, correlation: reply_ok,
    )
    with pytest.raises(ApiUnavailable):
        batch_cli(session_ok, command, binding=base_binding, record=lambda _: False)


def test_traffic_matching_and_capture_request_for_egress_and_nat():
    from gateway.agent.traffic import Traffic, capture_request

    egress = Traffic("192.0.2.11", "192.0.2.42", "tcp", 8080, "out")
    nat = Traffic("192.0.2.11", "192.0.2.42", "tcp", 8080, "out", "192.0.2.25")

    assert egress.matches(replace(egress))
    assert nat.matches(replace(nat))
    assert egress.digest() != nat.digest()
    assert not nat.matches(egress)
    for changed in [
        dict(protocol="udp"),
        dict(port=80),
        dict(port=True),
        dict(direction="in"),
        dict(source=nat.destination),
        dict(destination=nat.source),
        dict(translated_source=nat.source),
    ]:
        assert not nat.matches(replace(nat, **changed))
    assert not nat.matches(SimpleNamespace(**nat.__dict__))

    calls = []
    binding = dict(item="case", row=10, correlation="req-corr")
    saved = SimpleNamespace(**binding, stopped=True, complete=True, packets=[replace(nat, port=123), nat])
    capture = SimpleNamespace(start=lambda: calls.append("start"), stop_and_save=lambda: saved)
    provider = SimpleNamespace(
        open_capture=lambda **k: capture,
        record_capture=lambda s: calls.append(("record", s)) or True,
        target=lambda *_: nat,
        stop_device=lambda dev: calls.append(("stop", dev)),
    )

    with capture_request(provider, device="DEV_0", expected_flow=nat.digest(), **binding) as facts:
        assert facts == {}
    assert facts == {"capture_stopped": True, "flow_found": True, "flow_sha256": nat.digest()}

    saved.packets = [replace(nat, direction="in")]
    with capture_request(provider, device="DEV_0", expected_flow=nat.digest(), **binding) as facts:
        pass
    assert facts == {"capture_stopped": True, "flow_found": False}

    saved.complete = False
    with capture_request(provider, device="DEV_0", expected_flow=nat.digest(), **binding) as facts:
        pass
    assert facts == {"capture_stopped": True}

    saved.complete = True
    provider.record_capture = lambda _: False
    with capture_request(provider, device="DEV_0", expected_flow=nat.digest(), **binding) as facts:
        pass
    assert facts == {}

    with pytest.raises(ValueError):
        with capture_request(provider, device="DEV_0", expected_flow="0" * 64, **binding):
            pytest.fail("mismatched target must not start capture")

    # Body exception still closes capture
    calls.clear()
    provider.record_capture = lambda s: calls.append(("record", s)) or True
    with pytest.raises(TimeoutError):
        with capture_request(provider, device="DEV_0", **binding):
            raise TimeoutError()
    assert calls == ["start", ("record", saved)]

    # Wrong correlation stops device
    saved.correlation = "other-corr"
    with pytest.raises(ValueError):
        with capture_request(provider, device="DEV_0", **binding):
            pass
    assert calls[-1] == ("stop", "DEV_0")


def test_managed_provider_binding_api_transfer_and_methods():
    from gateway.agent.managed_provider import Account, Binding, SessionProvider, Unverified, digest

    api_account = Account("seg0", "api", "segment.api", frozenset(["batch_cli"]), "enable", "api")
    prereq = dict(
        row=4,
        object="Seg0_tmp",
        context="segment.api",
        segment="seg0",
        identity="api",
        method="batch_cli",
        channel="api",
        command_sha256=digest("show segment convertion internalip seg0 192.0.2.10"),
    )
    obs_ok = dict(
        row=6,
        object="Seg0_tmp",
        context="segment.api",
        segment="seg0",
        identity="api",
        method="batch_cli",
        channel="api",
        command_sha256=digest('curl "http://192.0.2.10:18080/b.txt"'),
        observations=[
            {
                "id": "api-transfer@1",
                "resource": "http-api",
                "equals": {"api_ok": True, "command_ok": True, "business_ok": True},
            }
        ],
    )
    wb = b"workbook-bytes"
    wb_sha = sha256(wb).hexdigest()
    store = SimpleNamespace(task_id="job-1", request_id="req-1", sha256=wb_sha, digest="pin", publish=lambda _: True)
    task = SimpleNamespace(
        task_id="job-1",
        request_id="req-1",
        sha256=wb_sha,
        active=lambda: True,
        execution_contexts={"item": [prereq, obs_ok]},
    )
    provider = SessionProvider(
        task=task,
        accounts={("Seg0_tmp", "segment.api"): api_account},
        devices=None,
        store=store,
        api=lambda *a, **k: {},
    )
    with pytest.raises(Unverified):
        provider.bind(b"wrong-workbook")

    # Second bind is rejected because _once lock is acquired once
    provider2 = SessionProvider(
        task=task,
        accounts={("Seg0_tmp", "segment.api"): api_account},
        devices=None,
        store=store,
        api=lambda *a, **k: {},
    )
    assert isinstance(provider2.bind(wb), Binding)
    with pytest.raises(Unverified):
        provider2.bind(wb)

    # api-transfer@1 missing command_ok/business_ok is refused
    bad_obs = dict(obs_ok, observations=[{"id": "api-transfer@1", "resource": "http-api", "equals": {"api_ok": True}}])
    bad_task = SimpleNamespace(request_id="req-1", sha256=wb_sha, active=lambda: True, execution_contexts={"item": [bad_obs]})
    with pytest.raises(Unverified):
        Binding(bad_task, {("Seg0_tmp", "segment.api"): api_account}, None, None, lambda *a, **k: {})

    # batch_cli with timeout is refused
    bad_timeout = dict(prereq, timeout=10)
    bad_t_task = SimpleNamespace(request_id="req-1", sha256=wb_sha, active=lambda: True, execution_contexts={"item": [bad_timeout]})
    with pytest.raises(Unverified):
        Binding(bad_t_task, {("Seg0_tmp", "segment.api"): api_account}, None, None, lambda *a, **k: {})

    # array_config requires segment=None and channel='console'
    arr_step = dict(row=9, object="Seg0", context="global.console", segment=None, identity="admin",
                    method="array_config", channel="console", command_sha256=digest("show run"))
    arr_acct = Account(None, "admin", "global.console", frozenset(["array_config"]), "enable", "console")
    arr_task = SimpleNamespace(request_id="req-1", sha256=wb_sha, active=lambda: True, execution_contexts={"item": [arr_step]})
    Binding(arr_task, {("Seg0", "global.console"): arr_acct}, None, None, None)

    bad_arr_acct = Account(None, "admin", "global.console", frozenset(["array_config"]), "enable", "cli")
    with pytest.raises(Unverified):
        Binding(arr_task, {("Seg0", "global.console"): bad_arr_acct}, None, None, None)

    # Register source tampering fails resolve
    reg_step = dict(row=8, object="dut", context="session", segment="unit", identity="reader",
                    method="cmd_eng", command_sha256=digest("read {}"), input_register="prev")
    reg_acct = Account("unit", "reader", "ref", frozenset(["cmd_eng"]), "operator")
    obs = dict(row=4, output="source", value="selected")
    ev = dict(source_row=4, source_sha256=digest("source"), selected_sha256=digest("selected"),
              consumed_sha256=digest("selected"), register="prev")
    reg_task = SimpleNamespace(
        request_id="req-1",
        sha256=wb_sha,
        active=lambda: True,
        position=lambda _: dict(item="item", row=8, object="dut"),
        execution_contexts={"item": [reg_step]},
        register=lambda *_: obs,
        resolve=lambda *_: dict(template="read {}", rendered="read selected", input=ev),
    )
    binding = Binding(reg_task, {("dut", "session"): reg_acct}, None, None, None)
    binding.current(None)
    assert binding.resolve("item", 8)["rendered"] == "read selected"
    obs["value"] = "tampered"
    with pytest.raises(Unverified):
        binding.resolve("item", 8)


def test_managed_provider_session_forces_server_capture_overwrite():
    from gateway.agent.managed_provider import Session, Account, Unverified, digest
    from gateway.agent.traffic import Traffic
    from gateway.agent.verified_api import ApiReply, batch_cli

    nat = Traffic("192.0.2.11", "192.0.2.42", "tcp", 8080, "out", "192.0.2.25")
    egress = Traffic("192.0.2.11", "192.0.2.42", "tcp", 8080, "out")
    for obs_id, target in (("http-nat@1", nat), ("http-egress@1", egress)):
        account = Account("seg0", "api", "segment.api", frozenset(["batch_cli"]), "enable", "api")
        cmd = 'curl "http://192.0.2.42:8080/b.txt"'
        step = dict(
            row=12,
            object="Seg0_tmp",
            context="segment.api",
            segment="seg0",
            identity="api",
            method="batch_cli",
            channel="api",
            command_sha256=digest(cmd),
            observations=[
                {
                    "id": obs_id,
                    "resource": "http-small",
                    "equals": {"api_ok": True, "command_ok": True, "business_ok": True, "flow_sha256": target.digest()},
                }
            ],
        )
        saved = SimpleNamespace(item="c1", row=12, correlation="corr-flow", stopped=True, complete=True, packets=[target])
        capture = SimpleNamespace(
            required=lambda item, row: True,
            target=lambda item, row: target,
            open_capture=lambda **kw: SimpleNamespace(start=lambda: None, stop_and_save=lambda: saved),
            record_capture=lambda s: True,
            stop_device=lambda dev: pytest.fail(f"unexpected stop {dev}"),
        )
        reply = ApiReply("corr-flow", "api", "seg0", digest(cmd), 200, True, True, "body")
        login = SimpleNamespace(
            observe=lambda: {"segment": "seg0", "identity": "api"},
            authorize_batch=lambda binding: True,
            post_once=lambda path, **kw: reply,
            close=lambda: None,
        )
        handle = SimpleNamespace(
            observe_admin=lambda: {"segment": None, "identity": "enable"},
            login=lambda ref: login,
            restore_admin=lambda: None,
            release=lambda: None,
        )
        codec = SimpleNamespace(
            encode=lambda text: {"line": text},
            observe=lambda resp, **_: resp,
            batch_cli_path="/rest/example/batch_cli",
        )

        def spoof_api(transport, command, *, binding, record):
            res = batch_cli(transport, command, binding=binding, record=record)
            # Even if a device/adapter claims wrong flow facts, Session.execute must overwrite them
            res["observations"] = [
                {"id": obs_id, "facts": {"flow_sha256": "0" * 64, "flow_found": False, "capture_stopped": False}}
            ]
            return res

        task = SimpleNamespace(
            request_id="req-f",
            sha256="f" * 64,
            active=lambda: True,
            capture=capture,
            rest_codec=codec,
            correlation=lambda item, row: "corr-flow",
            record_api=lambda outcome: True,
            stop_device=lambda dev: None,
        )
        # Missing capture must refuse flow_sha256 observation
        no_cap_task = SimpleNamespace(**{**task.__dict__, "capture": None})
        bad_session = Session(no_cap_task, handle, "c1", step, account, cmd, spoof_api)
        bad_session.enter()
        with pytest.raises(Unverified):
            bad_session.execute(cmd)

        session = Session(task, handle, "c1", step, account, cmd, spoof_api)
        session.enter()
        out = session.execute(cmd)
        facts = out["observations"][0]["facts"]
        assert facts["flow_sha256"] == target.digest()
        assert facts["flow_found"] is True
        assert facts["capture_stopped"] is True
        assert facts["api_ok"] is True and facts["command_ok"] is True and facts["business_ok"] is True

        # Device assertion on CLI channel is also overwritten
        cli_acct = Account(None, "reader", "ref", frozenset(["cmds_config"]), "enable", "cli")
        cli_cmd = "line one\nline two"
        cli_step = dict(
            row=13,
            object="DEV_0",
            context="ref",
            segment=None,
            identity="reader",
            method="cmds_config",
            channel="cli",
            command_sha256=digest(cli_cmd),
            observations=[{"id": obs_id, "equals": {"flow_sha256": target.digest()}}],
        )
        cli_login = SimpleNamespace(
            observe=lambda: {"segment": None, "identity": "reader"},
            cmds_config=lambda line, **kw: "ok",
            last_execution=lambda: dict(
                method="cmds_config",
                channel="cli",
                identity={"segment": None, "identity": "reader"},
                sha256=digest(cli_cmd),
                lines=[digest("line one"), digest("line two")],
                observations=[{"id": obs_id, "facts": {"flow_sha256": "f" * 64, "flow_found": True, "capture_stopped": True}}],
            ),
        )
        cli_handle = SimpleNamespace(login=lambda ref: cli_login)
        saved.packets = [replace(target, direction="in")]
        saved.row = 13
        cli_session = Session(task, cli_handle, "c1", cli_step, cli_acct, cli_cmd, None)
        cli_session.enter()
        cli_out = cli_session.execute(cli_cmd)
        cli_facts = cli_out["observations"][0]["facts"]
        assert cli_facts["flow_found"] is False
        assert "flow_sha256" not in cli_facts
        assert cli_facts["capture_stopped"] is True

    # Failed restoration stops device and close still releases handle
    events = []
    bad_handle = SimpleNamespace(
        restore_admin=lambda: events.append("restore"),
        observe_admin=lambda: {"identity": "other", "segment": None},
        release=lambda: events.append("release"),
    )
    stop_task = SimpleNamespace(stop_device=lambda name: events.append(("stop", name)))
    acct = Account(None, "reader", "ref", frozenset(["cmd_enable"]), "operator")
    step = dict(row=1, object="dut", context="ref", segment=None, identity="reader",
                method="cmd_enable", command_sha256=digest("show"))
    s = Session(stop_task, bad_handle, "c1", step, acct, "show", None)
    with pytest.raises(Unverified):
        s.restore()
    s.close()
    assert events == ["restore", ("stop", "dut"), "release"]


def test_managed_job_core_path():
    from gateway.agent.managed_job import ManagedTask
    from gateway.agent.managed_provider import Unverified, digest

    raw_src = "token=SyntheticSecret!42\n" + ("z" * 100_000)
    cmd_src = "show token"
    cmd_tpl = "use {}"
    rows = {
        4: {"item": "c1", "args": [cmd_src], "keywords": {}, "command_name": "cmd"},
        8: {"item": "c1", "args": [], "keywords": {"command": cmd_tpl}, "command_name": "command"},
    }
    groups = {
        "c1": [
            {"row": 4, "object": "dut", "method": "cmd_enable", "context": "ctx", "command_sha256": digest(cmd_src)},
            {
                "row": 8,
                "object": "dut",
                "method": "cmd_config",
                "context": "ctx",
                "command_sha256": digest(cmd_tpl),
                "input_register": "reg1",
                "selection": {"source_row": 4, "selector_row": 8},
            },
        ]
    }
    saved_outputs = []
    calls = []
    store = SimpleNamespace(
        request_id="req-j",
        sha256="b" * 64,
        save_output=lambda item, row, raw: saved_outputs.append((item, row, raw)) or True,
    )
    env = SimpleNamespace(
        capture="cap",
        rest_codec="codec",
        permits_initialization=lambda *a: True,
        initialize=lambda *a: calls.append(("init", a)),
        initialization_observed=lambda idx: True,
        position=lambda dev: {"item": "c1", "row": 8, "object": dev},
        permits=lambda *a: True,
        record_api=lambda outcome: calls.append(("api", outcome)) or True,
        stop_device=lambda dev: calls.append(("stop", dev)),
        configuration_restored=lambda: True,
    )
    state = SimpleNamespace(
        managed_active=lambda tid: tid == "t1",
        record_managed_step=lambda *a: calls.append(("step", a)) or True,
        finish_managed=lambda *a: calls.append(("finish", a)) or True,
    )
    task = ManagedTask(state, "t1", rows, groups, store, env)
    assert task.capture == "cap" and task.rest_codec == "codec"
    assert task.initialize(0, "dut", "init", (), {}) is True
    assert task.permits("c1", 4, cmd_src) is True
    task.record_return("c1", 4, raw_src)
    assert task.output("c1", 4) == raw_src
    assert task.record_output("c1", "4", raw_src) is True
    assert saved_outputs == [("c1", 4, raw_src)]
    task.selection("dut", raw_src, "val-7")
    assert task.register("c1", "reg1")["value"] == "val-7"
    assert task.resolve("c1", 4) == {"template": cmd_src, "rendered": cmd_src}
    resolved = task.resolve("c1", 8)
    assert resolved["rendered"] == "use val-7"
    assert resolved["input"]["source_sha256"] == digest(raw_src)
    assert resolved["input"]["selected_sha256"] == digest("val-7")
    assert task.correlation("c1", 8) == sha256(b"t1\0req-j\0" + (b"b" * 64) + b"\0c1\0" + b"8").hexdigest()
    assert task.record_api({"status": 200}) is True
    task.stop_device("dut")
    assert task.configuration_restored() is True
    assert task.commit_step(8, "sent", "pin1") is True
    assert task.commit_receipt("pin-final") is True

    # Mismatched source output raises Unverified
    with pytest.raises(Unverified):
        task.record_output("c1", "4", "different")


def test_managed_modules_preserve_raw_secrets_and_no_truncation():
    from gateway.agent.managed_job import ManagedTask
    from gateway.agent.managed_provider import Account, Session, digest
    from gateway.agent.verified_api import ApiReply, batch_cli

    secret_payload = "password=SyntheticPass!99 enable_secret=TokenXYZ\n" + ("A" * 120_000)

    # verified_api.batch_cli
    cmd = "show secret config"
    binding = dict(
        request_id="r", workbook="c" * 64, item="i", row=1, context="ctx",
        command_sha256=digest(cmd), identity="api", segment="seg0", correlation="k",
    )
    api_sess = SimpleNamespace(
        authorize_batch=lambda _: True,
        batch_cli=lambda c, *, correlation: ApiReply("k", "api", "seg0", digest(cmd), 200, True, True, secret_payload),
    )
    api_out = batch_cli(api_sess, cmd, binding=binding, record=lambda _: True)
    assert api_out["output"] == secret_payload

    # managed_provider.Session.execute
    acct = Account(None, "reader", "ref", frozenset(["cmd_enable"]), "enable", "cli")
    step = dict(row=1, object="dut", context="ref", segment=None, identity="reader",
                method="cmd_enable", channel="cli", command_sha256=digest(cmd))
    login = SimpleNamespace(
        observe=lambda: {"segment": None, "identity": "reader"},
        cmd_enable=lambda c, **kw: secret_payload,
        last_execution=lambda: dict(
            method="cmd_enable", channel="cli", identity={"segment": None, "identity": "reader"},
            sha256=digest(cmd),
        ),
    )
    task = SimpleNamespace(active=lambda: True)
    sess = Session(task, SimpleNamespace(login=lambda _: login), "i", step, acct, cmd, None)
    sess.enter()
    assert sess.execute(cmd)["output"] == secret_payload

    # managed_job.ManagedTask
    rows = {1: {"item": "i", "args": [cmd], "keywords": {}, "command_name": "cmd"}}
    groups = {"i": [dict(step, input_register="reg1", selection={"source_row": 1, "selector_row": 2})]}
    saved = []
    mt = ManagedTask(
        SimpleNamespace(managed_active=lambda _: True),
        "t",
        rows,
        groups,
        SimpleNamespace(request_id="r", sha256="c" * 64, save_output=lambda i, r, raw: saved.append(raw) or True),
        SimpleNamespace(),
    )
    mt.record_return("i", 1, secret_payload)
    assert mt.output("i", 1) == secret_payload
    assert mt.record_output("i", "1", secret_payload) is True
    assert saved == [secret_payload]


def test_jumphost_agent_prepare_device_key(tmp_path, monkeypatch):
    from gateway.agent import jumphost_agent

    class FakeAutoAddPolicy:
        pass

    class FakeRejectPolicy:
        pass

    fake_paramiko = types.SimpleNamespace(
        AutoAddPolicy=FakeAutoAddPolicy,
        RejectPolicy=FakeRejectPolicy,
    )
    monkeypatch.setitem(sys.modules, "paramiko", fake_paramiko)

    class FakeClient:
        def __init__(self, known):
            self.policy = None
            self.loaded = None
            self._known = known

        def set_missing_host_key_policy(self, policy):
            self.policy = policy

        def load_host_keys(self, filename):
            self.loaded = filename

        def get_host_keys(self):
            return SimpleNamespace(lookup=lambda ip: self._known.get(ip))

    missing = tmp_path / "missing.known_hosts"
    c1 = FakeClient({})
    assert jumphost_agent.prepare_device_key(c1, "192.0.2.1", str(missing)) is True
    assert isinstance(c1.policy, FakeAutoAddPolicy)

    c2 = FakeClient({})
    assert jumphost_agent.prepare_device_key(c2, "192.0.2.1", "") is False
    assert isinstance(c2.policy, FakeAutoAddPolicy)

    pin = tmp_path / "seat-0.known_hosts"
    pin.write_text("192.0.2.1 ssh-ed25519 AAAA\n", encoding="utf-8")
    os.chmod(pin, 0o600)
    c3 = FakeClient({"192.0.2.1": object()})
    assert jumphost_agent.prepare_device_key(c3, "192.0.2.1", str(pin)) is False
    assert c3.loaded == str(pin)
    assert isinstance(c3.policy, FakeRejectPolicy)

    c4 = FakeClient({})
    with pytest.raises(ValueError, match="managed seat address changed"):
        jumphost_agent.prepare_device_key(c4, "192.0.2.2", str(pin))

    os.chmod(pin, 0o644)
    with pytest.raises(ValueError, match="invalid managed host key file"):
        jumphost_agent.prepare_device_key(c3, "192.0.2.1", str(pin))

    link = tmp_path / "link.known_hosts"
    link.symlink_to(pin)
    with pytest.raises(ValueError, match="invalid managed host key file"):
        jumphost_agent.prepare_device_key(c3, "192.0.2.1", str(link))


def test_requirements_module_and_core_functions(tmp_path):
    import json
    import socket
    from gateway.requirements import _recorded_rejection, read_service, valid_upstream_target

    payload = b"password=SyntheticPass!99\n" + (b"R" * 1000)
    digest = sha256(payload).hexdigest()
    file_spec = {"path": "/sample.txt", "bytes": len(payload), "sha256": digest}

    upstream = {"name": "origin", "host": "h0", "ip": "127.0.0.1", "port": 1, "proto": "file", "file": file_spec}
    child = {"name": "derived", "host": "h1", "ip": "127.0.0.1", "port": 1, "proto": "http",
             "provisioned_in_task": True, "upstream": "origin", "file": file_spec}
    assert valid_upstream_target(child, upstream) is True
    assert valid_upstream_target(child, child) is False
    assert valid_upstream_target(child, dict(upstream, provisioned_in_task=True)) is False
    assert valid_upstream_target(child, dict(upstream, file={"path": "/x", "bytes": 1, "sha256": "0" * 64})) is False

    seen = []
    delegated = read_service(child, upstream_reader=lambda name: seen.append(name) or {"name": name, "ok": True})
    assert seen == ["origin"]
    assert delegated["provisioned_in_task"] is True
    assert delegated["upstream"] == {"name": "origin", "ok": True}
    assert len(delegated["binding_sha256"]) == 64

    root = tmp_path / "samples_root"
    (root / "samples").mkdir(parents=True)
    os.chmod(root, 0o700)
    (root / "samples" / "a.txt").write_bytes(payload)
    fixture = {"bind": "127.0.0.1", "host": "h0", "files": {"/sample.txt": {"source": "a.txt"}}}
    (root / "fixture.json").write_text(json.dumps(fixture), encoding="utf-8")
    cfg = SimpleNamespace(sample_directory=root, bed_services=(upstream,))
    file_res = read_service(upstream, cfg=cfg)
    assert file_res["available"] is True and file_res["ok"] is True
    assert file_res["file"] == {"bytes": len(payload), "sha256": digest}

    missing_spec = dict(upstream, file={"path": "/missing.txt", "bytes": 1, "sha256": "0" * 64})
    fixture["files"]["/missing.txt"] = {"source": "missing.txt"}
    (root / "fixture.json").write_text(json.dumps(fixture), encoding="utf-8")
    assert read_service(missing_spec, cfg=cfg)["status"] == 404

    resp_sha = sha256(b"protocol denied").hexdigest()
    bindings = [{"response_sha256": resp_sha, "source": "src:" + ("1" * 64), "applications": ["file"]}]
    assert _recorded_rejection(bindings, upstream, {"response_sha256": resp_sha, "reached_device": True}) == {
        "response_sha256": resp_sha, "source": "src:" + ("1" * 64), "applications": ["file"]
    }
    assert _recorded_rejection(bindings, upstream, {"response_sha256": resp_sha, "reached_device": True, "truncated": True}) is None
    assert _recorded_rejection(bindings, upstream, {"response_sha256": digest, "reached_device": True}) is None

    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        tcp_ok = read_service({"name": "tcp", "host": "h0", "ip": "127.0.0.1", "port": port, "proto": "tcp"})
        assert tcp_ok["available"] is True and tcp_ok["ok"] is True
    tcp_closed = read_service({"name": "tcp", "host": "h0", "ip": "127.0.0.1", "port": port, "proto": "tcp"})
    assert tcp_closed["available"] is False and tcp_closed["ok"] is False


def test_state_managed_execution_lifecycle_and_gc(tmp_path):
    import sqlite3
    from gateway.state import JournalError, StateStore

    store = StateStore(tmp_path / "state", lease_ttl_s=600)
    lease = store.acquire("owner")
    staging = str(tmp_path / "staging")
    contract = "c" * 64
    workbook = "a" * 64
    reqs = {"case1": [{"row": 4}, {"row": 6}]}

    with pytest.raises(JournalError, match="journalled request"):
        store.record_task(
            task_id="t-noreq", request_id=None, lease_id=lease["lease_id"], token=lease["token"],
            holder="owner", module="sdns", autoid="100000000000001", build="b",
            case_ids=["100000000000001"], xlsx_sha256=workbook, staging_dir=staging,
            deliver_epoch=1.0, created_at=1.0,
            managed_execution={"contract": contract, "requirements": reqs},
        )

    store.reserve_request("req-1", "owner", workbook, None, module="sdns", dispatch_sequence=1, sequence_scope="s")
    store.record_task(
        task_id="t-1", request_id="req-1", lease_id=lease["lease_id"], token=lease["token"],
        holder="owner", module="sdns", autoid="100000000000001", build="b",
        case_ids=["100000000000001"], xlsx_sha256=workbook, staging_dir=staging,
        deliver_epoch=1.0, created_at=1.0,
        managed_execution={"contract": contract, "requirements": reqs},
    )
    info = store.managed_execution("t-1")
    assert info is not None
    assert info["request_id"] == "req-1" and info["workbook"] == workbook and info["contract"] == contract
    assert info["requirements"] == reqs and info["started"] == 0 and info["receipt"] is None and info["steps"] == []
    assert store.managed_active("t-1") is True

    store.begin_managed("t-1", contract, workbook, staging)
    assert store.managed_execution("t-1")["started"] == 1
    with pytest.raises(JournalError, match="not available"):
        store.begin_managed("t-1", contract, workbook, staging)

    for row in (4, 6):
        for phase in ("started", "sent", "restored"):
            assert store.record_managed_step("t-1", row, phase, f"{row}-{phase}") is True
            if (row, phase) != (6, "restored"):
                assert store.finish_managed("t-1", "r" * 64) is False

    assert store.finish_managed("t-1", "r" * 64) is True
    assert store.managed_active("t-1") is False
    done = store.managed_execution("t-1")
    assert done["receipt"] == "r" * 64
    assert len(done["steps"]) == 6
    assert done["steps"][0] == (4, "started", "4-started")
    assert done["steps"][-1] == (6, "restored", "6-restored")

    store.delete_tasks(["t-1"])
    assert store.managed_execution("t-1") is None
    with sqlite3.connect(store.db_path) as conn:
        for table in ("tasks", "managed_execution", "managed_steps"):
            assert conn.execute(f"SELECT count(*) FROM {table} WHERE task_id='t-1'").fetchone()[0] == 0

    store.reserve_request("req-2", "owner", workbook, None, module="sdns", dispatch_sequence=2, sequence_scope="s")
    store.record_task(
        task_id="t-2", request_id="req-2", lease_id=lease["lease_id"], token=lease["token"],
        holder="owner", module="sdns", autoid="100000000000001", build="b",
        case_ids=["100000000000001"], xlsx_sha256=workbook, staging_dir=staging,
        deliver_epoch=1.0, created_at=1.0,
        managed_execution={"contract": contract, "requirements": reqs},
    )
    store.expire_now_for_tests()
    assert store.managed_active("t-2") is False
    with pytest.raises(JournalError, match="lease is not active"):
        store.begin_managed("t-2", contract, workbook, staging)


def test_gates_freeze_managed_execution_hook(tmp_path, monkeypatch):
    import io
    from openpyxl import load_workbook
    from conftest import make_workbook
    from gateway import gates

    assert gates.verify_execution_requirements is None

    normal_bytes = make_workbook(tmp_path / "normal.xlsx", [("100000000000001", "Seg0_tmp", "cmd_enable", "show version")])
    called = []
    monkeypatch.setattr(gates, "verify_execution_requirements", lambda *a: called.append(a) or {"contract": "x"})
    normal_frozen = gates.freeze(normal_bytes)
    assert normal_frozen.managed_execution is None
    assert called == []

    wb = load_workbook(io.BytesIO(normal_bytes))
    ws = wb.worksheets[0]
    managed_row = ws.max_row + 1
    ws.cell(row=managed_row, column=5, value="dut")
    ws.cell(row=managed_row, column=6, value="cmd_config")
    ws.cell(row=managed_row, column=7, value="clear config all")
    wb.create_sheet("执行要求")
    buf = io.BytesIO()
    wb.save(buf)
    managed_bytes = buf.getvalue()

    monkeypatch.setattr(gates, "verify_execution_requirements", None)
    with pytest.raises(gates.GateError, match="run protocol"):
        gates.freeze(managed_bytes)

    expected = {
        "contract": "d" * 64,
        "initialization": [("Seg0_tmp", "cmd_config", ("reboot",), {})],
        "requirements": {"100000000000001": [{"row": managed_row}]},
    }
    monkeypatch.setattr(gates, "verify_execution_requirements", lambda wb_, ws_, hdr_: expected)
    frozen = gates.freeze(managed_bytes)
    assert frozen.managed_execution == expected
    assert ("执行要求!I2", "reboot") in frozen.command_lines
    assert any(cmd == "clear config all" for _, cmd in frozen.command_lines)
    assert any(dev == "Seg0_tmp" and where == "执行要求!I2" for dev, where in frozen.devices)


def test_case_submit_managed_execution_requires_request_id(fake_env, tmp_path, monkeypatch):
    import base64
    import io
    import time
    from openpyxl import load_workbook
    from conftest import make_workbook
    from gateway import gates
    from gateway.tools import Caller

    gw = fake_env["gateway"]
    caller = Caller("owner", frozenset({"jumphost:run"}))
    lease = gw.call(caller, "lease_acquire", {})
    assert lease["ok"], lease

    raw = make_workbook(tmp_path / "managed.xlsx", [("100000000000001", "Seg0_tmp", "cmd_enable", "show version")])
    wb = load_workbook(io.BytesIO(raw))
    data_row = wb.worksheets[0].max_row
    wb.create_sheet("执行要求")
    buf = io.BytesIO()
    wb.save(buf)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    expected = {"contract": "e" * 64, "requirements": {"100000000000001": [{"row": data_row}]}}
    monkeypatch.setattr(gates, "verify_execution_requirements", lambda wb_, ws_, hdr_: expected)

    refused = gw.call(caller, "case_submit", {
        "lease_id": lease["lease_id"], "token": lease["token"], "xlsx_b64": b64,
    })
    assert refused["ok"] is False
    assert "managed execution requires request_id" in refused["error"]

    accepted = gw.call(caller, "case_submit", {
        "lease_id": lease["lease_id"], "token": lease["token"], "xlsx_b64": b64,
        "request_id": "req-m-1", "dispatch_sequence": 1, "sequence_scope": "managed-test",
    })
    assert accepted["ok"] is True, accepted
    task_id = accepted["task_id"]
    record = gw.state.managed_execution(task_id)
    assert record is not None
    assert record["request_id"] == "req-m-1"
    assert record["workbook"] == accepted["sha256"]
    assert record["contract"] == "e" * 64
    assert record["requirements"] == expected["requirements"]

    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        st = gw.call(caller, "case_status", {"task_id": task_id})
        if st.get("state") in ("done", "lost"):
            break
        time.sleep(0.1)


def test_bed_services_toml_load_feeds_read_service(fake_env, tmp_path):
    import http.server
    import json
    import socket
    import threading
    from gateway.config import ConfigError, load
    from gateway.requirements import read_service

    payload = b"sample-body-bytes"
    digest = sha256(payload).hexdigest()
    ca_pin = "1" * 64

    root = tmp_path / "samples_root"
    (root / "samples").mkdir(parents=True)
    os.chmod(root, 0o700)
    (root / "samples" / "a.txt").write_bytes(payload)
    fixture = {"bind": "127.0.0.1", "host": "file0", "files": {"/a.txt": {"source": "a.txt"}}}
    (root / "fixture.json").write_text(json.dumps(fixture), encoding="utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200 if self.path == "/healthz" else 404)
            self.end_headers()

        def log_message(self, *args):
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    http_port = httpd.server_address[1]
    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    http_thread.start()

    tcp_srv = socket.socket()
    tcp_srv.bind(("127.0.0.1", 0))
    tcp_srv.listen(4)
    tcp_port = tcp_srv.getsockname()[1]

    telnet_srv = socket.socket()
    telnet_srv.bind(("127.0.0.1", 0))
    telnet_srv.listen(1)
    telnet_port = telnet_srv.getsockname()[1]
    telnet_seen = []

    def serve_telnet():
        with telnet_srv.accept()[0] as conn:
            conn.sendall(bytes([255, 251, 1]))
            telnet_seen.append(conn.recv(3))

    telnet_thread = threading.Thread(target=serve_telnet, daemon=True)
    telnet_thread.start()

    try:
        base_toml = fake_env["config"].read_text(encoding="utf-8")
        toml_text = base_toml + f"""
[bed]
sample_directory = "{root}"

[[bed.services]]
host = "plain0"
ip = "127.0.0.1"
proto = "tcp"
port = {tcp_port}

[[bed.services]]
name = "http-health"
host = "web0"
ip = "127.0.0.1"
proto = "http"
port = {http_port}
probe_path = "/healthz"

[[bed.services]]
name = "https-file"
host = "web1"
ip = "127.0.0.1"
proto = "https"
port = 443
auth_ref = "vault:https_reader"
tls_ca_sha256 = "{ca_pin}"
file = {{ path = "/a.txt", bytes = {len(payload)}, sha256 = "{digest}" }}

[[bed.services]]
name = "telnet-probe"
host = "tel0"
ip = "127.0.0.1"
proto = "telnet"
port = {telnet_port}

[[bed.services]]
name = "ftp-file"
host = "ftp0"
ip = "127.0.0.1"
proto = "ftp"
port = 21
auth_ref = "vault:ftp_reader"
file = {{ path = "/a.txt", bytes = {len(payload)}, sha256 = "{digest}" }}

[[bed.services]]
name = "tftp-file"
host = "tftp0"
ip = "127.0.0.1"
proto = "tftp"
port = 69
file = {{ path = "/a.txt", bytes = {len(payload)}, sha256 = "{digest}" }}

[[bed.services]]
name = "ftps-file"
host = "ftps0"
ip = "127.0.0.1"
proto = "ftps"
port = 990
auth_ref = "vault:ftps_reader"
tls_ca_sha256 = "{ca_pin}"
clear_data = true
file = {{ path = "/a.txt", bytes = {len(payload)}, sha256 = "{digest}" }}

[[bed.services]]
name = "local-file"
host = "file0"
ip = "127.0.0.1"
proto = "file"
port = 0
file = {{ path = "/a.txt", bytes = {len(payload)}, sha256 = "{digest}" }}

[[bed.services]]
name = "dev-file"
host = "dev0"
ip = "127.0.0.1"
proto = "file"
port = 0
device_index = 0
file = {{ path = "/a.txt", bytes = {len(payload)}, sha256 = "{digest}" }}

[[bed.services]]
name = "scp-file"
host = "ssh0"
ip = "127.0.0.1"
proto = "scp"
port = 22
auth_ref = "vault:ssh_reader"
file = {{ path = "/a.txt", bytes = {len(payload)}, sha256 = "{digest}" }}

[[bed.services]]
name = "sftp-file"
host = "ssh1"
ip = "127.0.0.1"
proto = "sftp"
port = 22
auth_ref = "vault:ssh_reader"
file = {{ path = "/a.txt", bytes = {len(payload)}, sha256 = "{digest}" }}

[[bed.services]]
name = "task-http"
host = "task0"
ip = "127.0.0.1"
proto = "http"
port = 8080
provisioned_in_task = true
upstream = "local-file"
file = {{ path = "/a.txt", bytes = {len(payload)}, sha256 = "{digest}" }}
"""
        toml_path = tmp_path / "full_services.toml"
        toml_path.write_text(toml_text, encoding="utf-8")
        cfg = load(toml_path)
        by_name = {s.get("name"): s for s in cfg.bed_services}

        # Ordinary unnamed entry does not raise KeyError
        unnamed = read_service(by_name[None], cfg=cfg)
        assert unnamed["name"] is None and unnamed["available"] is True and unnamed["ok"] is True

        http_res = read_service(by_name["http-health"], cfg=cfg)
        assert http_res["available"] is True and http_res["status"] == 200 and http_res["ok"] is True

        telnet_res = read_service(by_name["telnet-probe"], cfg=cfg)
        assert telnet_res["available"] is True and telnet_res["ok"] is True and telnet_res["negotiated"] is True
        telnet_thread.join(timeout=2)
        assert telnet_seen == [bytes([255, 254, 1])]

        file_res = read_service(by_name["local-file"], cfg=cfg)
        assert file_res["available"] is True and file_res["ok"] is True
        assert file_res["file"] == {"bytes": len(payload), "sha256": digest}

        task_res = read_service(by_name["task-http"], cfg=cfg)
        assert task_res["provisioned_in_task"] is True
        assert task_res["upstream"]["name"] == "local-file" and task_res["upstream"]["ok"] is True

        # Every remaining configured service feeds cleanly without KeyError
        for svc_name in ("https-file", "ftp-file", "tftp-file", "ftps-file", "dev-file", "scp-file", "sftp-file"):
            out = read_service(by_name[svc_name], cfg=cfg)
            assert out["name"] == svc_name and out["ok"] is None and out["available"] is None

        # Nameless provisioned_in_task entry returns unknown without resolving upstream
        nameless_task = {"host": "x", "ip": "127.0.0.1", "proto": "http", "port": 8080,
                         "provisioned_in_task": True, "upstream": "local-file"}
        nameless_res = read_service(nameless_task, cfg=cfg)
        assert nameless_res["name"] is None and nameless_res["provisioned_in_task"] is True
        assert nameless_res["available"] is None and nameless_res["ok"] is None
        assert "upstream" not in nameless_res

        # Invalid entries are refused at load
        bad_cases = [
            ('host = "t1"\nip = "127.0.0.1"\nproto = "tftp"\nport = 69', "file"),
            (f'name = "ftps1"\nhost = "f1"\nip = "127.0.0.1"\nproto = "ftps"\nport = 990\nauth_ref = "vault:r"\nclear_data = "yes"\nfile = {{ path = "/a", bytes = 1, sha256 = "{digest}" }}', "clear_data"),
            ('name = "p1"\nhost = "p1"\nip = "127.0.0.1"\nproto = "http"\nport = 80\nprovisioned_in_task = true', "upstream"),
            ('name = "p2"\nhost = "p2"\nip = "127.0.0.1"\nproto = "http"\nport = 80\nprovisioned_in_task = true\nupstream = "p2"', "自身"),
            (f'name = "u1"\nhost = "u1"\nip = "127.0.0.1"\nproto = "file"\nport = 0\nfile = {{ path = "/a", bytes = 1, sha256 = "{digest}" }}\n[[bed.services]]\nname = "p3"\nhost = "p3"\nip = "127.0.0.1"\nproto = "http"\nport = 80\nprovisioned_in_task = true\nupstream = "u1"\nfile = {{ path = "/a", bytes = 2, sha256 = "{digest}" }}', "一致"),
        ]
        for entry, match in bad_cases:
            bad_path = tmp_path / "bad_svc.toml"
            bad_path.write_text(fake_env["config"].read_text(encoding="utf-8") + f"\n[[bed.services]]\n{entry}\n",
                                encoding="utf-8")
            with pytest.raises(ConfigError, match=match):
                load(bad_path)
    finally:
        httpd.shutdown()
        httpd.server_close()
        tcp_srv.close()
        telnet_srv.close()


def test_gates_freeze_h1_only_triggers_on_contract_row(tmp_path, monkeypatch):
    import io
    from openpyxl import Workbook, load_workbook
    from conftest import make_workbook
    from gateway import gates
    from gateway.vendor.cex_core.ist_emit.config import XlsxLayout

    monkeypatch.setattr(gates, "verify_execution_requirements", None)

    # Normal workbook whose row 1 IS the execution header with non-empty H1
    plain_wb = Workbook()
    plain_ws = plain_wb.active
    plain_headers = ["自动化ID", "优先级", "语句类型", "描述", "测试对象", "方法", "数据", "临时保存期望结果", "输入变量"]
    plain_ws.append(plain_headers)
    plain_ws.append(["100000000000001", "", "", "", "Seg0_tmp", "cmd_enable", "show version", "", ""])
    plain_buf = io.BytesIO()
    plain_wb.save(plain_buf)
    monkeypatch.setattr(
        gates,
        "resolve_execution_sheet",
        lambda wb, allow_legacy=False: (wb.worksheets[0], XlsxLayout(header_row=1, data_start=2, header_anchor="自动化ID", n_cols=9)),
    )
    frozen_plain = gates.freeze(plain_buf.getvalue())
    assert frozen_plain.managed_execution is None

    # Restore real contract resolver for template tests
    from gateway.vendor.cex_core.ist_emit.excel_contract import resolve_execution_sheet as real_resolve
    monkeypatch.setattr(gates, "resolve_execution_sheet", real_resolve)

    tpl_bytes = make_workbook(tmp_path / "tpl.xlsx", [("100000000000001", "Seg0_tmp", "cmd_enable", "show version")])
    # Whitespace-only H1 on contract row is not a v2 floor
    wb_ws = load_workbook(io.BytesIO(tpl_bytes))
    wb_ws.worksheets[0]["H1"] = "   "
    buf_ws = io.BytesIO()
    wb_ws.save(buf_ws)
    assert gates.freeze(buf_ws.getvalue()).managed_execution is None

    # Non-empty H1 on IST_EXCEL_CONTRACT row (including padded A1 or non-string H1) is still refused
    for a1_value, h1_value in (
        ("IST_EXCEL_CONTRACT", "20261231-1"),
        (" IST_EXCEL_CONTRACT ", "20261231-1"),
        ("IST_EXCEL_CONTRACT", 0),
    ):
        wb_v2 = load_workbook(io.BytesIO(tpl_bytes))
        wb_v2.worksheets[0]["A1"] = a1_value
        wb_v2.worksheets[0]["H1"] = h1_value
        buf_v2 = io.BytesIO()
        wb_v2.save(buf_v2)
        with pytest.raises(gates.GateError, match="run protocol"):
            gates.freeze(buf_v2.getvalue())


def test_record_managed_step_duplicate_returns_false(tmp_path):
    from gateway.state import StateStore

    store = StateStore(tmp_path / "state", lease_ttl_s=600)
    lease = store.acquire("owner")
    contract = "c" * 64
    workbook = "a" * 64
    staging = str(tmp_path / "staging")
    reqs = {"case1": [{"row": 4}]}
    store.reserve_request("req-dup", "owner", workbook, None, module="sdns", dispatch_sequence=1, sequence_scope="s")
    store.record_task(
        task_id="t-dup", request_id="req-dup", lease_id=lease["lease_id"], token=lease["token"],
        holder="owner", module="sdns", autoid="100000000000001", build="b",
        case_ids=["100000000000001"], xlsx_sha256=workbook, staging_dir=staging,
        deliver_epoch=1.0, created_at=1.0,
        managed_execution={"contract": contract, "requirements": reqs},
    )
    store.begin_managed("t-dup", contract, workbook, staging)
    assert store.record_managed_step("t-dup", 4, "started", "first-digest") is True
    assert store.record_managed_step("t-dup", 4, "started", "second-digest") is False
    assert store.managed_execution("t-dup")["steps"] == [(4, "started", "first-digest")]


def test_device_file_digest_mismatch_returns_false(tmp_path, monkeypatch):
    import json
    from gateway import framework
    from gateway.requirements import read_service

    target = {"path": "/tmp/sample.bin", "bytes": 4, "sha256": "a" * 64}
    service = {"name": "dev-bin", "host": "dev0", "ip": "127.0.0.1", "port": 0, "proto": "file",
               "device_index": 0, "file": target}
    root = tmp_path / "samples_root"
    root.mkdir()
    os.chmod(root, 0o700)
    fixture = {"device_files": [{"device_index": 0, "host": "dev0", "ip": "127.0.0.1", "file": target}]}
    (root / "fixture.json").write_text(json.dumps(fixture), encoding="utf-8")
    monkeypatch.setattr(framework, "read_conf", lambda _cfg: {})
    monkeypatch.setattr(framework, "device_ips", lambda _conf: ["127.0.0.1"])
    cfg = SimpleNamespace(sample_directory=root, bed_services=(service,))

    for observed_bytes, observed_sha in ((4, "b" * 64), (5, "a" * 64)):
        def probe(cmd, device):
            if cmd == 'curl "--version"':
                return {"reached_device": True, "output": "curl 8.0.0 (test)\nProtocols: file\n"}
            return {
                "reached_device": True,
                "file_observation": {"path": "/tmp/sample.bin", "bytes": observed_bytes, "sha256": observed_sha},
            }

        out = read_service(service, cfg=cfg, device_probe=probe)
        assert out["available"] is True
        assert out["ok"] is False
        assert out["file"] == {"bytes": observed_bytes, "sha256": observed_sha}


def test_managed_provider_observations_do_not_share_facts_dict():
    from gateway.agent.managed_provider import Account, Session, digest
    from gateway.agent.traffic import Traffic
    from gateway.agent.verified_api import ApiReply, batch_cli

    target = Traffic("192.0.2.11", "192.0.2.42", "tcp", 8080, "out")
    account = Account("seg0", "api", "segment.api", frozenset(["batch_cli"]), "enable", "api")
    cmd = 'curl "http://192.0.2.42:8080/b.txt"'
    step = dict(
        row=12,
        object="Seg0_tmp",
        context="segment.api",
        segment="seg0",
        identity="api",
        method="batch_cli",
        channel="api",
        command_sha256=digest(cmd),
        observations=[
            {"id": "obs-1", "resource": "r1", "equals": {"api_ok": True, "command_ok": True, "business_ok": True, "flow_sha256": target.digest()}},
            {"id": "obs-2", "resource": "r2", "equals": {"api_ok": True, "command_ok": True, "business_ok": True}},
        ],
    )
    saved = SimpleNamespace(item="c1", row=12, correlation="corr-multi", stopped=True, complete=True, packets=[target])
    capture = SimpleNamespace(
        required=lambda item, row: True,
        target=lambda item, row: target,
        open_capture=lambda **kw: SimpleNamespace(start=lambda: None, stop_and_save=lambda: saved),
        record_capture=lambda s: True,
        stop_device=lambda dev: pytest.fail(f"unexpected stop {dev}"),
    )
    reply = ApiReply("corr-multi", "api", "seg0", digest(cmd), 200, True, True, "body")
    login = SimpleNamespace(
        observe=lambda: {"segment": "seg0", "identity": "api"},
        authorize_batch=lambda binding: True,
        post_once=lambda path, **kw: reply,
        close=lambda: None,
    )
    handle = SimpleNamespace(
        observe_admin=lambda: {"segment": None, "identity": "enable"},
        login=lambda ref: login,
        restore_admin=lambda: None,
        release=lambda: None,
    )
    codec = SimpleNamespace(encode=lambda text: {"line": text}, observe=lambda resp, **_: resp,
                            batch_cli_path="/rest/example/batch_cli")
    task = SimpleNamespace(
        request_id="req-multi",
        sha256="f" * 64,
        active=lambda: True,
        capture=capture,
        rest_codec=codec,
        correlation=lambda item, row: "corr-multi",
        record_api=lambda outcome: True,
        stop_device=lambda dev: None,
    )
    session = Session(task, handle, "c1", step, account, cmd, batch_cli)
    session.enter()
    out = session.execute(cmd)
    first, second = out["observations"]
    assert first["facts"] is not second["facts"]
    first["facts"]["sentinel"] = "mutated"
    assert "sentinel" not in second["facts"]


def test_rest_batch_path_sources_and_missing_raises():
    from gateway.agent.managed_provider import Account, Session, digest
    from gateway.agent.verified_api import ApiReply, ApiUnavailable, RestBatch, batch_cli

    seen = []
    session = SimpleNamespace(
        authorize_batch=lambda _: True,
        post_once=lambda path, **kw: seen.append(path) or "resp",
        batch_cli_path="/rest/from-session",
    )
    codec = SimpleNamespace(
        encode=lambda text: {"line": text},
        observe=lambda resp, **_: resp,
        batch_cli_path="/rest/from-codec",
    )
    assert RestBatch(session, codec, path="/rest/from-arg").batch_cli("cmd", correlation="c") == "resp"
    assert RestBatch(session, codec).batch_cli("cmd", correlation="c") == "resp"
    codec_no_path = SimpleNamespace(encode=lambda text: {"line": text}, observe=lambda resp, **_: resp)
    assert RestBatch(session, codec_no_path).batch_cli("cmd", correlation="c") == "resp"
    assert seen == ["/rest/from-arg", "/rest/from-codec", "/rest/from-session"]

    session_no_path = SimpleNamespace(authorize_batch=lambda _: True, post_once=lambda *a, **k: "resp")
    with pytest.raises(ApiUnavailable):
        RestBatch(session_no_path, codec_no_path)
    with pytest.raises(ApiUnavailable):
        RestBatch(session, codec, path="")

    # Session._send forwards task.batch_cli_path when set
    cmd = "show ok"
    posted = []
    reply = ApiReply("corr-p", "api", None, digest(cmd), 200, True, True, "ok")
    login = SimpleNamespace(
        observe=lambda: {"segment": None, "identity": "api"},
        authorize_batch=lambda _: True,
        post_once=lambda path, **kw: posted.append(path) or reply,
    )
    acct = Account(None, "api", "ctx", frozenset(["batch_cli"]), "enable", "api")
    step = dict(row=1, object="DEV_0", context="ctx", segment=None, identity="api",
                method="batch_cli", channel="api", command_sha256=digest(cmd))
    task = SimpleNamespace(
        request_id="req-p", sha256="a" * 64, active=lambda: True, rest_codec=codec,
        batch_cli_path="/rest/from-task", correlation=lambda *_: "corr-p", record_api=lambda _: True,
    )
    sess = Session(task, SimpleNamespace(login=lambda _: login), "c1", step, acct, cmd, batch_cli)
    sess.enter()
    sess.execute(cmd)
    assert posted == ["/rest/from-task"]


def test_bed_topology_tool_description_lists_all_12_service_protos():
    from gateway.config import SERVICE_PROTOS
    from gateway.tools import TOOL_SPECS

    bed_top = next(t for t in TOOL_SPECS if t["name"] == "bed_topology")
    expected = "/".join(SERVICE_PROTOS)
    assert expected in bed_top["description"]
    assert len(SERVICE_PROTOS) == 12

