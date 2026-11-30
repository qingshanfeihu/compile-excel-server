"""Evidence read back from the framework's report directory keeps the line endings the device sent.

Text mode folds CRLF and a lone CR into LF, so a pattern written against the device's own text stopped
matching and the verifier could not see what the device drew. The readers decode bytes, the tail cut treats a
lone CR like any other line end, and redaction behaves the same whatever ends the lines.
"""

from __future__ import annotations

import base64
import json

import pytest

from conftest import make_workbook

from gateway import framework
from gateway.framework import case_sessions, delivery_logs, tail_lines
from gateway.vendor.cex_core.security_scrub import scrub_text

from test_gateway import ALICE, _lease, _wait_done

# CRLF as a device's terminal sends it, a lone CR as a redrawn progress line, and no final line end.
DEVICE_TEXT = "APV(config)#show version\r\nArray APV 1.0\r\nprogress 10%\rprogress 100%\r\nAPV(config)#"

SECRET_LINES = [
    "APV(config)#ssh login admin",
    "Password: Zk3hunter2pw",
    "token=abcDEF123456",
    'api_key: "Q9exampleKEY"',
    "enable password hunter2secret again",
    "ssh -p 22 admin@192.0.2.10",
    "done",
]
SECRETS = ("Zk3hunter2pw", "abcDEF123456", "Q9exampleKEY", "hunter2secret")


def test_session_text_preserves_crlf_and_lone_carriage_returns(tmp_path):
    aid = "202610090000000001"
    folder = tmp_path / aid
    folder.mkdir()
    raw = b"prompt> inspect\r\nREADY\r\nprogress\rnext\r\n"
    (folder / "client.txt").write_bytes(raw)
    result = case_sessions(tmp_path, aid)
    assert json.loads(json.dumps(result))["client.txt"].encode() == raw


def test_tail_preserves_line_endings_of_retained_lines():
    text = "discard this line\r\nREADY\r\nDONE\r\n"
    assert tail_lines(text, 18) == "READY\r\nDONE\r\n"


def test_undecodable_bytes_are_replaced_and_the_line_endings_stay(tmp_path):
    aid = "202610090000000006"
    folder = tmp_path / aid
    folder.mkdir()
    (folder / "client.txt").write_bytes(b"ok\xff\r\nnext\r\n")
    assert case_sessions(tmp_path, aid) == {"client.txt": "ok\ufffd\r\nnext\r\n"}


def test_every_evidence_reader_returns_the_text_the_device_wrote(fake_env):
    case = "202610090000000002"
    base = fake_env["apv"] / "report" / "r1" / "x" / "ist_staging_sdns" / case / "test_xlsx" / "case.xlsx"
    folder = base / case
    folder.mkdir(parents=True)
    (folder / f"{case}.txt").write_bytes(DEVICE_TEXT.encode())
    (folder / "apv_192.0.2.10.txt").write_bytes(DEVICE_TEXT.encode())
    assert case_sessions(base, case) == {"apv_192.0.2.10.txt": DEVICE_TEXT}
    assert delivery_logs(base)[case]["log"] == DEVICE_TEXT
    assert framework.batch_logs(fake_env["gateway"].cfg, "sdns", case, 0)[case]["log"] == DEVICE_TEXT


@pytest.mark.parametrize("ending", ["\n", "\r\n", "\r"], ids=["lf", "crlf", "cr"])
def test_tail_starts_on_a_whole_line_whatever_ends_the_lines(ending):
    tail = "vpass" + ending + "second line" + ending
    text = "first line" + ending + "login de" + tail
    assert tail_lines(text, len(tail)) == "second line" + ending


def test_tail_does_not_start_inside_a_crlf_pair():
    text = "abc\r\ndef\r\n"
    assert tail_lines(text, len("\ndef\r\n")) == "def\r\n"


def test_a_half_secret_never_starts_the_session_tail_of_text_with_only_carriage_returns(tmp_path):
    aid = "202610090000000003"
    folder = tmp_path / aid
    folder.mkdir()
    secret = "Zk3hunter2pw"
    (folder / "client.txt").write_bytes(f"login: admin\rpassword={secret}\rshow version\rversion 1.0\r".encode())
    window = f"{secret[3:]}\rshow version\rversion 1.0\r"
    tail = case_sessions(tmp_path, aid, max_chars=len(window))["client.txt"]
    assert tail == "show version\rversion 1.0\r"


@pytest.mark.parametrize("ending", ["\r\n", "\r"], ids=["crlf", "cr"])
def test_redaction_is_the_same_whatever_ends_the_lines(tmp_path, ending):
    plain = "\n".join(SECRET_LINES) + "\n"
    expected = scrub_text(plain)
    assert not any(secret in expected for secret in SECRETS), "the LF form must mask every secret"
    aid = "202610090000000004"
    folder = tmp_path / aid
    folder.mkdir()
    (folder / "client.txt").write_bytes(plain.replace("\n", ending).encode())
    assert case_sessions(tmp_path, aid)["client.txt"] == expected.replace("\n", ending)


def test_case_results_differ_only_in_the_line_endings_the_device_sent(fake_env, tmp_path):
    gw, apv = fake_env["gateway"], fake_env["apv"]
    case = "202610090000000005"
    data = make_workbook(tmp_path / "s.xlsx", [(case, "APV_0", "cmd", "show slb real")])
    submitted = gw.call(ALICE, "case_submit", {**_lease(gw), "xlsx_b64": base64.b64encode(data).decode()})
    assert submitted["ok"], submitted
    _wait_done(gw, ALICE, submitted["task_id"])
    before = gw.call(ALICE, "case_results", {"task_id": submitted["task_id"]})
    one = before["cases"][0]
    assert before["complete"] is True and one["log"] and one["sessions"]
    assert "\r" not in one["log"] and not any("\r" in text for text in one["sessions"].values())
    for path in apv.glob(f"report/**/{case}/*.txt"):
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    after = gw.call(ALICE, "case_results", {"task_id": submitted["task_id"]})
    changed = after["cases"][0]
    assert after["complete"] is True and after["channel"] == before["channel"]
    assert changed["log"] == one["log"].replace("\n", "\r\n")
    assert changed["sessions"] == {name: text.replace("\n", "\r\n") for name, text in one["sessions"].items()}
    assert json.loads(json.dumps(after)) == after
