"""只读探测：命令只许 show/get 一族与安全字符；
代理读回显要等到锚在末尾的设备提示符，等不到就标 truncated。"""

from __future__ import annotations

import sys
import types

import pytest

from gateway import framework
from gateway.agent import jumphost_agent

from test_gateway import ALICE, _lease


def test_managed_device_enrolment_is_authenticated_and_never_replaces_a_key(tmp_path, monkeypatch):
    path = tmp_path / "seat.known_hosts"
    key = types.SimpleNamespace(get_name=lambda:"synthetic", get_base64=lambda:"a2V5")
    transport = types.SimpleNamespace(is_authenticated=lambda:False, get_remote_server_key=lambda:key)
    policies = []
    client = types.SimpleNamespace(get_transport=lambda:transport, load_host_keys=lambda _: None,
        get_host_keys=lambda:types.SimpleNamespace(lookup=lambda address:address=="192.0.2.4"),
        set_missing_host_key_policy=policies.append)
    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace(
        AutoAddPolicy=lambda:"first", RejectPolicy=lambda:"strict"))
    assert jumphost_agent.prepare_device_key(client,"192.0.2.4",str(path))
    with pytest.raises(ValueError):
        jumphost_agent.enroll_device_key(client,"192.0.2.4",str(path))
    assert not path.exists()
    transport.is_authenticated = lambda:True
    jumphost_agent.enroll_device_key(client,"192.0.2.4",str(path))
    assert path.stat().st_mode & 0o077 == 0
    with pytest.raises(FileExistsError):
        jumphost_agent.enroll_device_key(client,"192.0.2.5",str(path))
    assert not jumphost_agent.prepare_device_key(client,"192.0.2.4",str(path))
    assert policies == ["first","strict"]
    with pytest.raises(ValueError):
        jumphost_agent.prepare_device_key(client,"192.0.2.5",str(path))
    path.chmod(0o644)
    with pytest.raises(ValueError):
        jumphost_agent.prepare_device_key(client,"192.0.2.4",str(path))


def test_probe_rejects_ambiguous_device_sections_before_connecting(fake_env, monkeypatch):
    from dataclasses import replace

    cfg = fake_env["gateway"].cfg
    path = cfg.conf_path
    path.write_text(path.read_text() + "\n[alternative]\nuser = synthetic\npasswd = never-sent\n")
    calls = []
    def transport(_cfg, req, **kw):
        calls.append(req["user"])
        return {"output": "synthetic", "reached_device": True}
    monkeypatch.setattr(framework, "agent_call", transport)
    with pytest.raises(framework.FrameworkError):
        framework.probe(cfg, "show version", "unqualified", 0)
    with pytest.raises(framework.FrameworkError):
        framework.probe(replace(cfg, device_section="missing"), "show version", "unqualified", 0)
    assert calls == []
    framework.probe(replace(cfg, device_section="alternative"), "show version", "unqualified", 0)
    assert calls == ["synthetic"]


def test_device_authentication_refusal_blocks_further_contacts_in_the_running_gateway(fake_env, monkeypatch):
    gateway = fake_env["gateway"]
    lease = _lease(gateway)
    calls = []
    def refuse(_cfg, req, **kw):
        calls.append(req["op"])
        return {"error": "synthetic", "authentication_failed": True, "reached_device": False}
    monkeypatch.setattr(framework, "agent_call", refuse)
    monkeypatch.setattr(framework, "device_reachable", lambda *a, **kw: True)
    first = gateway.call(ALICE, "env_prepare", lease)
    assert first["ok"] is False and first["reached_device"] is False
    assert first["authentication_failed"] is True
    for index in (0, 1):
        again = gateway.call(ALICE, "probe_show", {**lease, "command":"show version", "device_index":index})
        assert not again["ok"]
        assert again["authentication_failed"] is True
    assert not gateway.call(ALICE, "bed_topology", lease)["ok"]
    assert calls == ["probe"]


@pytest.mark.parametrize("fault", [{"truncated": True}, {"syntax_error": True},
                                   {"error": "synthetic"}, {"reached_device": False}])
def test_incomplete_build_read_cannot_bind_a_runner_build(fake_env, monkeypatch, fault):
    gw = fake_env["gateway"]
    lease = _lease(gw)
    monkeypatch.setattr(framework, "device_reachable", lambda _: True)
    monkeypatch.setattr(framework, "probe", lambda *_: {
        "output": "Software Version : OTHER_BUILD_9\n", "reached_device": True, **fault})
    answer = gw.call(ALICE, "env_prepare", lease)
    assert not answer["ready"] and not answer.get("device_build")
    assert gw._runner_build(lease) == gw.cfg.build


def test_agent_marks_an_authentication_refusal_by_exception_type(monkeypatch):
    class Refused(Exception):
        pass

    def connect(**kw):
        raise Refused("synthetic denial")
    client = types.SimpleNamespace(set_missing_host_key_policy=lambda policy: None,
                                   connect=connect, close=lambda: None)
    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace(
        SSHClient=lambda: client, AutoAddPolicy=object, AuthenticationException=Refused))
    answer = jumphost_agent.op_probe({"ip":"192.0.2.70", "user":"u", "passwd":"p", "command":"show version"})
    assert answer["authentication_failed"] is True and answer["reached_device"] is False


class FakeChan:
    """invoke_shell 的替身：每条发出去的命令对应一串分块到达的回显。"""

    def __init__(self, script):
        self.script = script
        self.pending = ["Last login: today\r\n", "APV>"]

    def send(self, text):
        self.pending.extend(self.script.get(text.strip(), ["\r\nAPV#"]))

    def recv_ready(self):
        return bool(self.pending)

    def recv(self, _size):
        return self.pending.pop(0).encode()


def _probe(monkeypatch, output_chunks, command="show running-config"):
    chan = FakeChan({"enable": ["enable\r\n", "APV#"], "no page":
                     ["no page\r\nAPV#"], command: output_chunks})
    client = types.SimpleNamespace(set_missing_host_key_policy=lambda policy: None,
                                   connect=lambda **kw: None, invoke_shell=lambda: chan,
                                   close=lambda: None)
    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace(
        SSHClient=lambda: client, AutoAddPolicy=object))
    monkeypatch.setattr(jumphost_agent, "PROMPT_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "COMMAND_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "QUIET_S", 0.05)
    return jumphost_agent.op_probe({"ip": "192.0.2.70", "user": "u", "passwd": "p",
                                    "command": command})


def test_device_file_reply_is_read_whole_without_changing_the_command(monkeypatch):
    from hashlib import sha256
    cmd='curl "file:///example.txt"'
    reply = _probe(monkeypatch,[cmd+"\r\n","Alpha\r\n","Beta\r\nAPV#"],cmd)
    assert reply['response_sha256']==sha256(b"Alpha\nBeta").hexdigest()
    assert reply['response_lines']==[sha256(s).hexdigest() for s in (b"Alpha",b"Beta")]
    # No size or line count cuts a reply short: the digest covers every line of a long one.
    lines = [("line-%d" % number).encode() for number in range(1000)]
    large = _probe(monkeypatch,[cmd+"\r\n"]+[line.decode()+"\r\n" for line in lines]+["APV#"],cmd)
    assert 'truncated' not in large
    assert large['response_sha256']==sha256(b"\n".join(lines)).hexdigest()
    assert large['response_lines']==[sha256(line).hexdigest() for line in lines]


def test_output_with_hash_lines_arriving_in_chunks_is_read_to_the_prompt(monkeypatch):
    out = _probe(monkeypatch, [
        "show running-config\r\n", "# generated config\r\nslb real http r1 192.0.2.1 80\r\n",
        "#\r\nslb real http r2 192.0.2.2 80\r\n", "APV#"])
    assert out["output"].splitlines() == [
        "show running-config", "# generated config", "slb real http r1 192.0.2.1 80", "#",
        "slb real http r2 192.0.2.2 80", "APV#"]
    assert "truncated" not in out


def test_missing_prompt_is_reported_as_truncated(monkeypatch):
    out = _probe(monkeypatch, ["show running-config\r\n", "slb real http r1 192.0.2.1 80\r\n"])
    assert out["truncated"] is True and "no device prompt" in out["note"]
    assert "slb real http r1 192.0.2.1 80" in out["output"]


@pytest.mark.parametrize("command", [
    "conf t", "show version; reboot", "show version\nreboot", "show\x1bversion", "",
    "show version | include slb", "show running-config > /tmp/x", "show `reboot`",
    "show $(reboot)", "show version && reboot", "show version & reboot", "shows version",
    "show a\\b", 'show slb real "r1', "show <x>"])
def test_probe_show_refuses_anything_but_one_plain_show_or_get_line(fake_env, command):
    gw = fake_env["gateway"]
    out = gw.call(ALICE, "probe_show", {**_lease(gw), "command": command})
    assert out["ok"] is False and "show/get" in out["error"], command


def test_probe_show_passes_a_long_line_whole(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    sent = []
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: (
        sent.append(cmd) or {"command": cmd, "output": "ok"}))
    command = "show " + "x" * 5000
    assert gw.call(ALICE, "probe_show", {**_lease(gw), "command": command})["ok"]
    assert sent == [command]


def test_probe_show_passes_plain_show_and_get_lines(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    lease = _lease(gw)
    sent = []
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: (
        sent.append(cmd) or {"command": cmd, "output": "ok"}))
    for command in ("show version", 'show slb real http "r1"', "show ip route 3ffd::/64",
                    "get system status", "  SHOW  statistics  slb  "):
        assert gw.call(ALICE, "probe_show", {**lease, "command": command})["ok"], command
    assert sent[-1] == "SHOW  statistics  slb"
