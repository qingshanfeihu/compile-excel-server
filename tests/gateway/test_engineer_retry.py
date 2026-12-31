"""A show command the device refuses at its CLI level is repeated in engineer mode, then in config mode."""

from __future__ import annotations

import sys
import types

import pytest

from gateway.agent import jumphost_agent

ENGINEER_HELPER = '''
def generate_response(challenge, append_newline=True):
    return "signed-" + challenge + ("\\n" if append_newline else "")
'''


class Seq:
    """The answers to a line sent more than once, in order; the last one repeats."""

    def __init__(self, *replies):
        self.replies = list(replies)

    def next(self):
        return self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]


class Session:
    """invoke_shell stand-in: what each line sent to the device is answered with, and what was sent."""

    def __init__(self, answers):
        self.answers, self.sent = answers, []
        self.pending = ["Last login: today\r\n", "APV>"]

    def send(self, text):
        self.sent.append(text)
        key = "signature" if text.startswith("--begin--") else text.strip()
        answer = self.answers.get(key, ["\r\nAPV#"])
        self.pending.extend(answer.next() if isinstance(answer, Seq) else answer)

    def recv_ready(self):
        return bool(self.pending)

    def recv(self, _size):
        return self.pending.pop(0).encode()

    def lines(self):
        return [s.strip() for s in self.sent]


BASE = {"enable": ["enable\r\n", "APV#"], "no page": ["no page\r\nAPV#"]}
CARET = ["show diag\r\n", "^\r\nAPV#"]
DIAG = ["show diag\r\n", "state: ok\r\nAPV(engineer)#"]
CONFIG_DIAG = ["show diag\r\n", "state: config\r\nAPV(config)#"]


def _probe(monkeypatch, tmp_path, answers, *, command="show diag", helper=True, apv_src=True):
    session = Session({**BASE, **answers})
    client = types.SimpleNamespace(set_missing_host_key_policy=lambda policy: None, connect=lambda **kw: None,
                                   invoke_shell=lambda: session, close=lambda: None)
    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace(SSHClient=lambda: client, AutoAddPolicy=object))
    monkeypatch.setattr(jumphost_agent, "PROMPT_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "COMMAND_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "QUIET_S", 0.05)
    # The helper module is read from the framework and must not outlive the test.
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.delitem(sys.modules, "eng_challenge", raising=False)
    apv = tmp_path / "apv"
    (apv / "lib" / "apv").mkdir(parents=True, exist_ok=True)
    module = apv / "lib" / "apv" / "eng_challenge.py"
    if helper:
        module.write_text(ENGINEER_HELPER)
    elif module.exists():
        module.unlink()
    request = {"ip": "192.0.2.70", "user": "u", "passwd": "p", "command": command}
    if apv_src:
        request["apv_src"] = str(apv)
    return jumphost_agent.op_probe(request), session


ENTER_CONFIG = {"conf ter": ["conf ter\r\n", "APV(config)#"]}
ENTER_ENGINEER = {"engineering": ["engineering\r\n", "challenge: AB12CD\r\nresponse:"],
                  "signature": ["\r\nAPV(engineer)#"]}


def test_a_command_of_the_engineer_level_is_read_in_engineer_mode_and_the_session_is_left_as_it_was(
        monkeypatch, tmp_path):
    reply, session = _probe(monkeypatch, tmp_path, {
        "show diag": Seq(CARET, DIAG), **ENTER_CONFIG, **ENTER_ENGINEER,
        "exit": Seq(["exit\r\n", "APV(config)#"], ["exit\r\n", "APV#"])})
    assert "syntax_error" not in reply and reply["reached_device"] is True
    assert reply["output"] == "show diag\r\nstate: ok\r\nAPV(engineer)#" and reply["note"] == "executed in engineer mode"
    # The challenge is answered with the framework helper's signature, in the begin/end frame.
    assert "--begin--\nsigned-AB12CD\n--end--" in "".join(session.sent)
    assert session.lines()[:3] == ["enable", "no page", "show diag"]
    assert session.lines().count("show diag") == 2 and session.lines()[-2:] == ["exit", "exit"]


def test_a_command_of_the_config_level_is_read_in_config_mode_when_engineer_mode_refuses_it(monkeypatch, tmp_path):
    reply, session = _probe(monkeypatch, tmp_path, {
        "show diag": Seq(CARET, CONFIG_DIAG), **ENTER_CONFIG,
        "engineering": ["engineering\r\n", "denied\r\nAPV(config)#"],
        "exit": ["exit\r\n", "APV#"]})
    # The device never asked for a response, so the repeat runs at the config level the session is in.
    assert reply["output"] == "show diag\r\nstate: config\r\nAPV(config)#" and reply["note"] == "executed in config mode"
    assert session.lines().count("show diag") == 2 and session.lines()[-1] == "exit"
    assert "--begin--" not in "".join(session.sent)


def test_a_command_no_level_accepts_keeps_the_original_refusal_and_leaves_config_mode(monkeypatch, tmp_path):
    reply, session = _probe(monkeypatch, tmp_path, {
        "show diag": CARET, **ENTER_CONFIG, **ENTER_ENGINEER,
        "exit": Seq(["exit\r\n", "APV(config)#"], ["exit\r\n", "APV#"])})
    assert reply["syntax_error"] is True and "note" not in reply
    lines = session.lines()
    assert lines.count("show diag") == 3 and lines.count("exit") == 2 and lines[-1] == "exit"


def test_nothing_is_sent_beyond_the_command_without_the_framework_helper_or_the_framework_path(monkeypatch, tmp_path):
    for helper, apv_src in ((False, True), (True, False)):
        reply, session = _probe(monkeypatch, tmp_path, {"show diag": CARET, **ENTER_CONFIG, **ENTER_ENGINEER},
                                helper=helper, apv_src=apv_src)
        assert reply["syntax_error"] is True
        assert session.lines() == ["enable", "no page", "show diag"]


def test_only_a_show_or_get_line_is_repeated_at_a_higher_level(monkeypatch, tmp_path):
    command = 'curl "file:///example.txt"'
    reply, session = _probe(monkeypatch, tmp_path, {
        command: [command + "\r\n", "^\r\nAPV#"], **ENTER_CONFIG, **ENTER_ENGINEER}, command=command)
    assert reply["syntax_error"] is True
    assert session.lines() == ["enable", "no page", command]
