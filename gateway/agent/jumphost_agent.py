#!/usr/bin/env python3
"""jumphost_agent: small helper executed in the test framework's py38 (invoked as a gateway subprocess).

Handles only work requiring the framework runtime:
- probe: SSH to a device and run one read-only command (paramiko from the framework env);
- results: query the result database (pymysql directly if given a password, else the framework's lib.mysqldb.Result_DB);
- hosts: log into hosts in this test environment with the framework's literal credentials to read interface addresses
  (topology facts), pinning host keys on first sight.
Requests arrive as one JSON object on stdin (credentials stay out of CLI args); the result is the last line of stdout as JSON.
Must stay compatible with Python 3.8 (no 3.9+ syntax).
Merged from InfoTest device_mcp_server/tools.py probe_show and result_db.py.
"""

from __future__ import print_function

import json
import re
import sys
import time
import codecs
import base64
from urllib.parse import unquote, urlsplit

# Device prompt: final buffer line ends with # or > (anchored at buffer end so a mid-echo '#' does not match)
_PROMPT_END = re.compile(r"(?:^|[\r\n])([^\r\n]*?)(?:\([^)\r\n]*\))?[#>][ \t]*\Z")
_PASSWORD_END = re.compile(r"(?:^|[\r\n])[^\r\n]*assword:?[ \t]*\Z", re.I)
# Pager line: devices render "<newline><spaces>--More--<spaces>" (as seen in retained gateway replies),
# so leading whitespace is allowed; anchored at buffer end so a literal --More-- inside output does not match.
_PAGER_LINE = re.compile(r"(?:^|[\r\n])([ \t]*--More--[ \t\b]*)\Z", re.I)
_PAGER_WIDTH = len("--More--")
PROMPT_WAIT_S = 5.0      # Wait time for prompt after login, enable, and no page
COMMAND_WAIT_S = 45.0    # Probe command silence timeout (resets whenever new data arrives)
HOST_PROBE_SILENCE_S = 25.0  # Host read-only probe silence timeout (resets whenever new data arrives)
QUIET_S = 0.3            # Wait this long with no new data after seeing a prompt before treating output as complete
_SERIAL_RE = re.compile(r"^\s*serial(?:\s+(?:number|no\.?|#))?\s*[:=]\s*([A-Za-z0-9._-]+)\s*$", re.I | re.M)
_SHOW_VERSION_RE = re.compile(r"^(?:show|get)\s+version\b", re.I)


def normalize_build_name(build_name):
    b = build_name
    b = re.sub(r".*(ArrayOS.*?\.array)", r"\1", b)
    b = re.sub(r".*(nodebug.*?\.click)", r"\1", b)
    b = re.sub(r".*(Rel.*?).click", r"\1", b)
    b = re.sub(r".*(Rel.*?).array", r"\1", b)
    b = re.sub(r".*(Beta.*?).click", r"\1", b)
    b = re.sub(r".*(Beta.*?).array", r"\1", b)
    b = re.sub(r".*(Alpha.*?).click", r"\1", b)
    b = re.sub(r".*(Alpha.*?).array", r"\1", b)
    b = re.sub(r"-", r"_", b)
    return b


def bare_autoid(case_id):
    s = str(case_id).strip()
    if s.startswith("test_"):
        s = s[len("test_"):]
    m = re.match(r"^(.+?)\.[A-Za-z]+\Z", s)
    if m:
        s = m.group(1)
    return s


def _url_owned(url, marker, owned):
    if marker is None or not url:
        return False
    path = urlsplit(url).path
    if (not path.startswith("/") or "\\" in path or "\\" in unquote(path)
            or ".." in path.split("/") or ".." in unquote(path).split("/")):
        return False
    idx = path.find("/report/")
    if idx < 0:
        return False
    from_report = path[idx:]
    if not from_report.startswith(marker):
        return False
    if owned is not None:
        target = from_report if owned.startswith("/report/") else from_report[len(marker) - 1:]
        return target == owned[:-1] or target.startswith(owned)
    return True


def op_results(req):
    table = normalize_build_name(str(req["build"]))
    if not re.match(r"^[A-Za-z0-9_.]+\Z", table):
        return {"error": "build name does not map to a safe table name"}
    bare = [bare_autoid(c) for c in req.get("case_ids") or []]
    if not bare:
        return {"results": {}}
    clauses, params = [], []
    for b in bare:
        clauses.append("(case_id = %s OR case_id LIKE %s OR case_id LIKE %s)")
        params.extend([b, b + ".%", "test_" + b + "%"])
    sql = "SELECT case_id, result, url FROM `%s` WHERE %s" % (table, " OR ".join(clauses))
    if req.get("mysql_password"):
        import pymysql

        conn = pymysql.connect(host=req["mysql_ip"], port=3306,
                               user=req.get("mysql_user") or "root",
                               passwd=req["mysql_password"],
                               db=req.get("mysql_db") or "smoke_test", charset="UTF8")
        try:
            cur = conn.cursor()
            cur.execute(sql, params)
            rows = cur.fetchall()
            cur.close()
        finally:
            conn.close()
    else:
        apv_src = req.get("apv_src") or "."
        if apv_src not in sys.path:
            sys.path.insert(0, apv_src)
        from lib.mysqldb import Result_DB

        class _Config(object):
            pass

        config = _Config()
        config.other = {"mysql_ip": req["mysql_ip"]}
        database = Result_DB.__new__(Result_DB)
        database.configer = config
        rows = database.db_exec([(sql, params)]) or []
    # One build table may hold multiple rows per case (other test environments or prior runs); keep only rows whose url is in this run's report dir without overwriting duplicates
    marker = "/report/%s/" % req["run_dir"] if req.get("run_dir") else None
    owned = '/' + req['report_path'].strip('/') + '/' if req.get('report_path') else None
    grouped, ignored = {}, 0
    for row in rows:
        case_id, result = row[0], row[1]
        url = "" if len(row) <= 2 or row[2] is None else str(row[2])
        if not _url_owned(url, marker, owned):
            ignored += 1
            continue
        cid = bare_autoid(case_id)
        val = None if result is None else str(result)
        grouped.setdefault(cid, []).append({"case_id": case_id, "result": val, "url": url})
    results, conflicts, duplicate_rows = {}, {}, {}
    for cid, matched in grouped.items():
        distinct = {item["result"] for item in matched}
        if len(matched) == 1:
            results[cid] = matched[0]["result"]
        elif len(distinct) == 1:
            results[cid] = matched[0]["result"]
            duplicate_rows[cid] = matched
        else:
            results[cid] = "INCONCLUSIVE"
            conflicts[cid] = matched
    out = {"results": results, "ignored_rows": ignored}
    if conflicts:
        out["conflicts"] = conflicts
    if duplicate_rows:
        out["duplicate_rows"] = duplicate_rows
    return out


class _CsiView(object):
    """Interpret only complete ANSI CSI controls; keep incomplete ones pending."""
    def __init__(self):
        self.phase = "text"
        self.pending = []

    def feed(self, text):
        if self.phase == "text" and "\x1b" not in text:
            return text
        out = []
        idx = 0
        length = len(text)
        while idx < length:
            if self.phase == "text":
                esc = text.find("\x1b", idx)
                if esc < 0:
                    out.append(text[idx:])
                    break
                if esc > idx:
                    out.append(text[idx:esc])
                self.pending = ["\x1b"]
                self.phase = "escape"
                idx = esc + 1
                continue
            char = text[idx]
            idx += 1
            if self.phase == "escape" and char == "[":
                self.pending.append(char)
                self.phase = "parameter"
                continue
            code = ord(char)
            if self.phase == "parameter" and 0x30 <= code <= 0x3f:
                self.pending.append(char)
                continue
            if self.phase in ("parameter", "intermediate") and 0x20 <= code <= 0x2f:
                self.pending.append(char)
                self.phase = "intermediate"
                continue
            if self.phase in ("parameter", "intermediate") and 0x40 <= code <= 0x7e:
                self.pending = []
                self.phase = "text"
                continue
            out.extend(self.pending)
            self.pending = []
            self.phase = "text"
            if char == "\x1b":
                self.pending = [char]
                self.phase = "escape"
            else:
                out.append(char)
        return "".join(out)

    def finish(self):
        remaining = "".join(self.pending)
        self.pending = []
        self.phase = "text"
        return remaining


# How much of the tail read_until_prompt keeps in the string it searches for a prompt or a pager marker.
# Nothing is discarded or cut: older output sits in prefix_chunks and _join_output returns every byte read.
# Without this window the two end-anchored patterns scan the whole buffer on every chunk (for 8 MiB, 9.1 s
# against 0.02 s with the window).
_TAIL_KEEP = 8192
_TAIL_COMPACT = 16384


def _compact_tail(prefix_chunks, tail):
    """Move older output into prefix_chunks, keeping a bounded trailing window."""
    if len(tail) <= _TAIL_COMPACT:
        return tail
    min_cut = len(tail) - _TAIL_KEEP
    nl = tail.find("\n", min_cut)
    if nl >= 0:
        cut = nl + 1
    else:
        cr = tail.find("\r", min_cut)
        cut = cr + 1 if cr >= 0 else min_cut
    prefix_chunks.append(tail[:cut])
    return tail[cut:]


def _search_window(prefix_chunks, tail):
    """Return (window, lead) preserving line-start anchor semantics on tail."""
    if not prefix_chunks:
        return tail, 0
    if prefix_chunks[-1][-1] in ("\r", "\n"):
        return "\n" + tail, 1
    return "\x00" + tail, 1


def _join_output(prefix_chunks, tail):
    if not prefix_chunks:
        return tail
    if tail:
        prefix_chunks.append(tail)
    return "".join(prefix_chunks)


def _erase_forms(drawn):
    """What a pager may send to wipe its prompt before the next page, longest first.

    Two spellings, each for the width the device drew (`drawn`, blanks included) and for the bare
    marker: w backspaces, w blanks, w backspaces; or w times backspace, blank, backspace."""
    forms = []
    for width in sorted({_PAGER_WIDTH, len(drawn)}, reverse=True):
        forms.append("\b" * width + " " * width + "\b" * width)
        forms.append("\b \b" * width)
    return tuple(forms)


def read_until_prompt(chan, prompt, timeout, quiet=None, raw=None, raw_bytes=None, meta=None):
    """Read one frame, preserving wire bytes while interpreting pager controls.

    The timeout is a silence wait: every non-empty chunk restarts the deadline."""
    quiet = QUIET_S if quiet is None else quiet
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    view = _CsiView()
    erase_forms = ()
    erase_pending = ""
    erase_expected = False
    awaiting_page = False
    prefix_chunks = []
    tail_buf = ""
    end = time.monotonic() + timeout
    seen_at = None
    eof = False
    while time.monotonic() < end:
        if chan.recv_ready():
            data = chan.recv(65535)
            if not data:
                eof = True
                break
            end = time.monotonic() + timeout
            if raw_bytes is not None:
                raw_bytes.append(data)
            text = decoder.decode(data)
            if raw is not None:
                raw.append(text)
            text = view.feed(text)
            if erase_expected:
                erase_pending += text
                matched = next((form for form in erase_forms
                                if erase_pending.startswith(form)), None)
                if matched is not None:
                    text = erase_pending[len(matched):]
                    erase_pending = ""
                    erase_expected = False
                elif any(form.startswith(erase_pending) for form in erase_forms):
                    continue
                else:
                    text = erase_pending
                    erase_pending = ""
                    erase_expected = False
            if text:
                awaiting_page = False
                tail_buf = _compact_tail(prefix_chunks, tail_buf + text)
            window, lead = _search_window(prefix_chunks, tail_buf)
            marker = _PAGER_LINE.search(window)
            if marker:
                erase_forms = _erase_forms(marker.group(1).strip("\b"))
                tail_buf = tail_buf[:marker.start(1) - lead]
                chan.send(" ")
                erase_expected = True
                awaiting_page = True
                seen_at = None
                continue
            ready = not decoder.getstate()[0] and not view.pending and not awaiting_page and prompt.search(window)
            seen_at = time.monotonic() if ready else None
            continue
        if seen_at is not None and time.monotonic() - seen_at >= quiet:
            return _join_output(prefix_chunks, tail_buf), True
        if getattr(chan, "closed", False):
            eof = True
            break
        time.sleep(0.05)
    incomplete_utf8 = bool(decoder.getstate()[0])
    final_text = decoder.decode(b"", final=True)
    if raw is not None:
        raw.append(final_text)
    incomplete_csi = bool(view.pending)
    extra = erase_pending + view.feed(final_text) + view.finish()
    if extra:
        tail_buf = _compact_tail(prefix_chunks, tail_buf + extra)
    window, _ = _search_window(prefix_chunks, tail_buf)
    complete = eof and not incomplete_utf8 and not incomplete_csi and not awaiting_page and bool(prompt.search(window))
    if meta is not None:
        meta["eof"] = eof
        meta["complete"] = complete
    return _join_output(prefix_chunks, tail_buf), complete


def _probe_wire_capture(chunks):
    data = b"".join(chunks)
    return {"raw_output": data.decode("utf-8", "replace"),
            "raw_output_encoding": "utf-8-replace",
            "raw_output_base64": base64.b64encode(data).decode("ascii")}


def _response_lines(command, frame, prompt, complete):
    """Remove transport echo, blank framing and the already verified final prompt."""
    end = prompt.search(frame) if complete else None
    if not end or end.end() != len(frame):
        return None
    lines = frame[:end.start()].strip("\r\n").splitlines()
    if not lines or not command:
        return None
    echoed = lines[0] == command or (lines[0].endswith(command) and prompt.fullmatch(lines[0][:-len(command)]))
    start = 1 if echoed else 0
    while start < len(lines) and not lines[start]:
        start += 1
    lines = lines[start:]
    if not lines or any("\ufffd" in s for s in lines):
        return None
    return lines


def _response_digest(command, frame, prompt, complete):
    import hashlib
    lines = _response_lines(command, frame, prompt, complete)
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest() if lines else None


def _no_page_accepted(reply, prompt):
    """An accepted `no page` is answered by its echo and a bare enable prompt ('#'), nothing else.

    Anything more (a caret line, an error text) or a '>' prompt means the device did not take it."""
    lines = [ln.strip() for ln in reply.splitlines() if ln.strip()]
    if not lines or not prompt.search("\n" + lines[-1]) or not lines[-1].endswith("#"):
        return False
    return all(ln == "no page" for ln in lines[:-1])


def prepare_device_key(client, ip, filename):
    """Only the leased framework probe may enroll a previously unseen device."""
    import os
    import stat
    import paramiko
    if not filename or not os.path.lexists(filename):
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return bool(filename)
    info = os.lstat(filename)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("invalid managed host key file")
    client.load_host_keys(filename)
    if not client.get_host_keys().lookup(ip):
        raise ValueError("managed seat address changed")
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    return False


def enroll_device_key(client, ip, filename):
    import os
    transport = client.get_transport()
    if not transport or not transport.is_authenticated():
        raise ValueError("device session is not authenticated")
    key = transport.get_remote_server_key()
    data = "%s %s %s\n" % (ip, key.get_name(), key.get_base64())
    with os.fdopen(os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as saved:
        saved.write(data)
        saved.flush()
        os.fsync(saved.fileno())


_SHOW_LINE = re.compile(r"^(?:show|get)\b", re.I)


def _is_prompt_line(line, prompt):
    """A line that is only the device prompt, including the learned host name and its mode suffix."""
    stripped = line.strip()
    return bool(stripped and (prompt.search("\n" + stripped) or re.match(r"^\S*[#>]\Z", stripped)))


def _is_caret_error(text, cmd, prompt):
    """True when the device answered only with a caret line: the command is not valid at this CLI level."""
    if "^" not in text:
        return False
    kept = [ln for ln in text.splitlines() if ln.strip() not in (cmd, "")]
    while kept and (not kept[-1].strip() or _is_prompt_line(kept[-1], prompt)):
        kept.pop()
    core = "\n".join(kept).strip()
    return bool(core and re.match(r"^\^+\Z", core))


def _retry_at_higher_level(chan, prompt, cmd, apv_src, notes):
    """Repeat a show command that the device refused at this level, in engineer mode and then in config mode.

    The engineer-mode challenge is answered by the framework's own helper (lib/apv/eng_challenge.py in apv_src);
    where the framework has none, nothing is sent. Never sends 'config ter force': a read-only probe must not
    take configuration mode from another session. Returns (output, complete, wire_bytes, meta) of the attempt the
    device accepted, or None when none was; the original answer then stands."""
    eng_file = apv_src.rstrip("/") + "/lib/apv/eng_challenge.py"
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("_cexg_eng_challenge", eng_file)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        generate_response = mod.generate_response
    except Exception:
        return None
    chan.send("conf ter\n")
    cfg_reply, cfg_ok = read_until_prompt(chan, prompt, PROMPT_WAIT_S)
    if not (cfg_ok and "(config)#" in cfg_reply):
        notes.append("not read in engineer mode: configuration mode was not entered")
        return None
    accepted = None
    try:
        in_eng = False
        try:
            chan.send("engineering\n")
            chal_out, chal_ok = read_until_prompt(chan, re.compile(r"response:[ \t]*\Z", re.I), PROMPT_WAIT_S,
                                                  quiet=0.15)
            match = re.search(r"challenge:\s*([^\r\n]+)", chal_out, re.I) if chal_ok else None
            if match:
                signature = generate_response(match.group(1).strip(), append_newline=False)
                chan.send("--begin--\n" + signature + "\n--end--\n")
                eng_enter, eng_ok = read_until_prompt(chan, prompt, PROMPT_WAIT_S)
                if eng_ok and "(engineer)#" in eng_enter:
                    in_eng = True
                    wire = []
                    eng_meta = {}
                    chan.send(cmd + "\n")
                    eng_out, eng_complete = read_until_prompt(chan, prompt, COMMAND_WAIT_S, raw_bytes=wire, meta=eng_meta)
                    if not _is_caret_error(eng_out, cmd, prompt):
                        notes.append("executed in engineer mode")
                        accepted = (eng_out, eng_complete, wire, eng_meta)
        finally:
            if in_eng:
                try:
                    chan.send("exit\n")
                    read_until_prompt(chan, prompt, PROMPT_WAIT_S)
                except Exception:
                    pass
        if accepted is None:
            # The command may be a config-level show.
            wire = []
            cfg_meta = {}
            chan.send(cmd + "\n")
            cfg_out, cfg_complete = read_until_prompt(chan, prompt, COMMAND_WAIT_S, raw_bytes=wire, meta=cfg_meta)
            if not _is_caret_error(cfg_out, cmd, prompt):
                notes.append("executed in config mode")
                accepted = (cfg_out, cfg_complete, wire, cfg_meta)
    finally:
        try:
            chan.send("exit\n")
            read_until_prompt(chan, prompt, PROMPT_WAIT_S)
        except Exception:
            pass
    return accepted


def _extract_serial(text):
    """Extract the device chassis serial from show version output, or None if unreadable."""
    match = _SERIAL_RE.search(text or "")
    if not match:
        return None
    value = match.group(1).strip()
    return value if value else None


def _probe_single_ip(req, ip, require_serial=None):
    import paramiko

    cmd = str(req.get("command") or "").strip()
    ssh = paramiko.SSHClient()
    reached = False
    wire_bytes = []
    notes = []
    read_meta = {}
    observed_serial = None
    try:
        enroll = prepare_device_key(ssh, ip, req.get("device_key"))
        ssh.connect(hostname=ip, port=22, username=req["user"], password=req["passwd"],
                    timeout=15, look_for_keys=False, allow_agent=False)
        reached = True
        if req.get('login_marker'):
            with open(req['login_marker'], 'w') as marker:
                marker.write('logged in')
        if enroll:
            enroll_device_key(ssh, ip, req["device_key"])
        chan = ssh.invoke_shell()
        banner, complete = read_until_prompt(chan, _PROMPT_END, PROMPT_WAIT_S)
        if not complete:
            raise RuntimeError("terminal login prompt was not completely observed")
        # The post-login prompt establishes the hostname; wait until "<hostname>[(mode)]#" appears at the end
        match = _PROMPT_END.search(banner)
        host = match.group(1).strip() if match and match.group(1).strip() else ""
        prompt = re.compile(r"(?:^|[\r\n])" + re.escape(host) + r"(?:\([^)\r\n]*\))?[#>][ \t]*\Z") \
            if host else _PROMPT_END
        either = re.compile("|".join((prompt.pattern, _PASSWORD_END.pattern)), re.I)
        chan.send("enable\n")
        echo, complete = read_until_prompt(chan, either, PROMPT_WAIT_S)
        if not complete:
            raise RuntimeError("terminal enable prompt was not completely observed")
        if _PASSWORD_END.search(echo) or not re.search(r"#[ \t]*\Z", echo.rstrip("\r\n")):
            chan.send("\n")
            _, complete = read_until_prompt(chan, prompt, PROMPT_WAIT_S)
            if not complete:
                raise RuntimeError("terminal enable completion was not observed")
        # Disable paging for this session only: send directly at the enable prompt without entering config mode or sending exit
        # (InfoTest also sends no page at enable level). Rejection is not fatal: record a note and page through --More--.
        chan.send("no page\n")
        paging, complete = read_until_prompt(chan, prompt, PROMPT_WAIT_S)
        if not complete:
            raise RuntimeError("terminal paging setup prompt was not completely observed")
        if not _no_page_accepted(paging, prompt):
            notes.append("paging not switched off ('no page' was not accepted); "
                         "output is read page by page")
        if require_serial is not None:
            ver_wire = []
            ver_meta = {}
            chan.send("show version\n")
            ver_out, ver_complete = read_until_prompt(chan, prompt, COMMAND_WAIT_S, raw_bytes=ver_wire, meta=ver_meta)
            observed_serial = _extract_serial(ver_out) if ver_complete and not _is_caret_error(ver_out, "show version", prompt) else None
            if not observed_serial:
                err_res = {
                    "error": "cannot read device serial from show version on backup address; disconnected",
                    "serial_check": "unreadable",
                    "expected_serial": require_serial,
                    "output": ver_out,
                    "reached_device": True,
                }
                err_res.update(_probe_wire_capture(ver_wire))
                return err_res
            if observed_serial != require_serial:
                err_res = {
                    "error": "different device at this address (expected serial %s, observed %s)" % (require_serial, observed_serial),
                    "serial_check": "mismatch",
                    "expected_serial": require_serial,
                    "observed_serial": observed_serial,
                    "output": ver_out,
                    "reached_device": True,
                }
                err_res.update(_probe_wire_capture(ver_wire))
                return err_res
            if cmd.lower() == "show version":
                out, complete, wire_bytes, read_meta = ver_out, ver_complete, ver_wire, ver_meta
            else:
                chan.send(cmd + "\n")
                out, complete = read_until_prompt(chan, prompt, COMMAND_WAIT_S, raw_bytes=wire_bytes, meta=read_meta)
        else:
            chan.send(cmd + "\n")
            out, complete = read_until_prompt(chan, prompt, COMMAND_WAIT_S, raw_bytes=wire_bytes, meta=read_meta)
        if req.get("apv_src") and _SHOW_LINE.match(cmd) and _is_caret_error(out, cmd, prompt):
            # The command may belong to a higher CLI level than the login lands in (CLI_LEVEL_ENGINEER).
            retried = _retry_at_higher_level(chan, prompt, cmd, req["apv_src"], notes)
            if retried is not None:
                out, complete, wire_bytes, read_meta = retried
    except Exception as exc:
        result = {"error": "%s: %s" % (type(exc).__name__, exc), "reached_device": reached}
        if isinstance(exc, getattr(paramiko, "AuthenticationException", ())):
            result["authentication_failed"] = True
        result.update(_probe_wire_capture(wire_bytes))
        return result
    finally:
        ssh.close()
    tail = [ln for ln in out.splitlines() if ln.strip() not in (cmd, "")]
    while tail and (not tail[-1].strip() or _is_prompt_line(tail[-1], prompt)):
        tail.pop()
    result = {"command": cmd, "output": out, "reached_device": True}
    if any(re.match(r"^\^+\Z", ln.strip()) for ln in tail):
        result["syntax_error"] = True
    result.update(_probe_wire_capture(wire_bytes))
    if cmd.startswith('curl "file://'):
        digest = _response_digest(cmd, out, prompt, complete)
        if digest:
            import hashlib
            result["response_sha256"] = digest
            result["response_lines"] = [hashlib.sha256(line.encode("utf-8")).hexdigest()
                                        for line in _response_lines(cmd, out, prompt, complete)]
    if not complete:
        # Device prompt never arrived: output may be incomplete and cannot be treated as a full response
        result["truncated"] = True
        if read_meta.get("eof"):
            notes.append("no device prompt; connection closed (EOF) before prompt; output may be incomplete")
        else:
            notes.append("no device prompt; no new data for %ds (silence timeout); output may be incomplete" % int(COMMAND_WAIT_S))
    elif not result.get("syntax_error") and _SHOW_VERSION_RE.match(cmd):
        parsed_serial = _extract_serial(out)
        if parsed_serial:
            observed_serial = parsed_serial
    if observed_serial:
        result["observed_serial"] = observed_serial
    if require_serial is not None:
        result["serial_verified"] = True
    if notes:
        result["note"] = "; ".join(notes)
    return result


def op_probe(req):
    primary_ip = str(req["ip"])
    expected_serial = req.get("expected_serial")
    expected_serial_str = str(expected_serial).strip() if expected_serial not in (None, "") else None
    return _probe_single_ip(req, primary_ip, require_serial=expected_serial_str)


def framework_credentials(apv_src):
    """The single literal credential in framework lib/ssh_server.py used for hosts in this test environment (same rule as InfoTest's topology generator).

    Accepts exactly one connect(username=<literal>, password=<literal>): when multiple exist, pairing is ambiguous, so refuse to guess.
    """
    import ast

    import io
    with io.open(apv_src.rstrip("/") + "/lib/ssh_server.py", encoding="utf-8", errors="replace") as fh:
        tree = ast.parse(fh.read())
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "connect":
            kw = dict((k.arg, k.value) for k in node.keywords)
            user, password = kw.get("username"), kw.get("password")
            if isinstance(user, ast.Constant) and isinstance(password, ast.Constant) \
                    and isinstance(user.value, str) and isinstance(password.value, str):
                found.append((user.value, password.value))
    if len(found) != 1:
        raise RuntimeError("framework ssh_server.py has %d literal connect credentials; "
                           "need exactly one" % len(found))
    return found[0]


def _load_pins(pins_path):
    """Read host-key pins JSON; return {} only if absent, failing closed on unreadable or invalid files."""
    if not pins_path:
        return {}
    import errno
    try:
        with open(pins_path) as fh:
            data = json.load(fh)
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ENOENT:
            return {}
        raise ValueError("host-key pins file unreadable (%s): %s" % (pins_path, exc))
    except ValueError as exc:
        raise ValueError("host-key pins file invalid JSON (%s): %s" % (pins_path, exc))
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
        raise ValueError("host-key pins file must be a JSON object of string fingerprints (%s)" % pins_path)
    return data


def _merge_pins(pins_path, additions):
    """Persist only newly discovered host-key pins under a lock via a unique temp file."""
    if not pins_path or not additions:
        return
    import fcntl
    import os
    import tempfile

    lock_path = pins_path + ".lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        current = _load_pins(pins_path)
        changed = False
        for ip, fp in additions.items():
            if ip not in current:
                current[ip] = fp
                changed = True
        if not changed:
            return
        parent = os.path.dirname(os.path.abspath(pins_path)) or "."
        tfd, tmp = tempfile.mkstemp(prefix=".pins.", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(tfd, "w") as fh:
                json.dump(current, fh, sort_keys=True)
            os.replace(tmp, pins_path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    finally:
        os.close(fd)


def op_hosts(req):
    """Log into each host in this test environment to read interface addresses (ip -o addr show). Pin host keys on first sight; do not send credentials on mismatch."""
    import hashlib
    import socket

    import paramiko

    user, password = framework_credentials(req["apv_src"])
    pins_path = req.get("pins") or ""
    try:
        pins = _load_pins(pins_path)
    except ValueError as exc:
        return {"error": str(exc), "hosts": {}}
    new_pins = {}
    out = {}
    for name, ip in sorted((req.get("hosts") or {}).items()):
        transport = None
        try:
            sock = socket.create_connection((ip, 22), timeout=8)
            transport = paramiko.Transport(sock)
            transport.start_client(timeout=8)
            key = transport.get_remote_server_key()
            fingerprint = key.get_name() + ":" + hashlib.sha256(key.asbytes()).hexdigest()
            pinned = pins.get(ip)
            if pinned and pinned != fingerprint:
                out[name] = {"ip": ip, "error": "host_key_mismatch"}
                continue
            transport.auth_password(user, password)
            chan = transport.open_session(timeout=8)
            chan.settimeout(20)
            chan.exec_command("ip -o addr show || ifconfig -a")
            stdout_chunks, stderr_chunks = [], []
            deadline = time.monotonic() + 20.0
            while True:
                progressed = False
                if chan.recv_ready():
                    chunk = chan.recv(65536)
                    if chunk:
                        stdout_chunks.append(chunk)
                        progressed = True
                if chan.recv_stderr_ready():
                    chunk = chan.recv_stderr(65536)
                    if chunk:
                        stderr_chunks.append(chunk)
                        progressed = True
                if not progressed:
                    if (chan.exit_status_ready() and getattr(chan, "eof_received", True)
                            and not chan.recv_ready() and not chan.recv_stderr_ready()):
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError("host probe timed out")
                    time.sleep(0.01)
            exit_code = chan.recv_exit_status()
            stdout_text = b"".join(stdout_chunks).decode("utf-8", "replace")
            stderr_text = b"".join(stderr_chunks).decode("utf-8", "replace")
            if ip not in pins:
                pins[ip] = fingerprint
                new_pins[ip] = fingerprint
            out[name] = {"ip": ip, "output": stdout_text, "stdout": stdout_text,
                         "stderr": stderr_text, "exit_code": exit_code}
        except Exception as exc:  # noqa: BLE001 — isolate per-host failures and record the reason
            out[name] = {"ip": ip, "error": "%s: %s" % (type(exc).__name__, exc)}
        finally:
            if transport is not None:
                transport.close()
    try:
        _merge_pins(pins_path, new_pins)
    except ValueError as exc:
        return {"error": str(exc), "hosts": out}
    return {"hosts": out}


def stage_bytes(sftp, target, url, expected, download, on_progress=None):
    """Verify a pinned image on the file server, including the already-present path."""
    import errno
    import hashlib
    import secrets
    import stat

    def measure(path):
        sha = hashlib.sha256()
        total = 0
        with sftp.open(path, "rb") as source:
            for chunk in iter(lambda: source.read(1 << 20), b""):
                total += len(chunk)
                sha.update(chunk)
                if on_progress is not None:
                    on_progress("measure", total)
        return total, sha.hexdigest()

    try:
        current = sftp.lstat(target)
    except IOError as exc:
        if exc.errno != errno.ENOENT:
            raise
    else:
        if not stat.S_ISREG(current.st_mode) or not current.st_size:
            return {"error": "existing image is not a nonempty regular file"}
        result = {"status": "present", "path": target, "bytes": current.st_size}
        if expected:
            size, actual = measure(target)
            if not size or actual != expected or size != current.st_size:
                return {"error": "existing image does not match the registered SHA-256"}
            result["sha256"] = actual
        return result

    partial = target + ".part-" + secrets.token_hex(10)
    pending = False
    try:
        with download(url, timeout=60) as response, sftp.open(partial, "wx") as out:
            pending = True
            out.set_pipelined(True)
            digest = hashlib.sha256()
            written = 0
            for chunk in iter(lambda: response.read(1 << 20), b""):
                out.write(chunk)
                digest.update(chunk)
                written += len(chunk)
                if on_progress is not None:
                    on_progress("fetch", written)
        if not written:
            return {"error": "the build repository returned an empty image"}
        actual = digest.hexdigest()
        if expected and (actual != expected or measure(partial) != (written, expected)):
            return {"error": "staged image does not match the registered SHA-256"}
        # Standard SFTP rename fails if another process has already published a file.
        sftp.rename(partial, target)
        pending = False
        return {"status": "fetched", "path": target, "bytes": written, "sha256": actual, "source": url}
    finally:
        if pending:
            try:
                sftp.remove(partial)
            except OSError:
                pass


def op_stage_image(req):
    """Stage a build_install image: leave it alone if already present and nonempty (matching the registered digest); otherwise stream to an exclusive temp file, verify, and rename without overwriting."""
    import hashlib
    import os
    import socket
    import urllib.request

    import paramiko

    image, folder, url = req["image"], req["dir"].rstrip("/"), req["source"].rstrip("/") + "/" + req["image"]
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\Z", image) or ".." in image:
        return {"error": "image is not a plain file name"}
    user, password = framework_credentials(req["apv_src"])
    pins_path = req.get("pins") or ""
    progress_path = req.get("progress_file") or ""
    try:
        pins = _load_pins(pins_path)
    except ValueError as exc:
        return {"error": str(exc)}

    def report_progress(phase, nbytes):
        if not progress_path:
            return
        try:
            tmp = progress_path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump({"phase": phase, "bytes": nbytes, "ts": time.time()}, fh)
            os.replace(tmp, progress_path)
        except OSError:
            pass

    ip = req["ip"]
    sock = socket.create_connection((ip, 22), timeout=10)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=10)
        key = transport.get_remote_server_key()
        fingerprint = key.get_name() + ":" + hashlib.sha256(key.asbytes()).hexdigest()
        if pins.get(ip) and pins[ip] != fingerprint:
            return {"error": "host_key_mismatch", "host": req.get("host")}
        transport.auth_password(user, password)
        sftp = paramiko.SFTPClient.from_transport(transport)
        result = stage_bytes(
            sftp, folder + "/" + image, url, req.get("expected_sha256"),
            urllib.request.urlopen, on_progress=report_progress if progress_path else None,
        )
        if "error" in result:
            return result
        if ip not in pins:
            try:
                _merge_pins(pins_path, {ip: fingerprint})
            except ValueError as exc:
                return {"error": str(exc)}
        return result
    finally:
        transport.close()


def op_host_probe(req):
    """Run one validated read-only Linux command on a bed host via SSH with host-key pinning."""
    import hashlib
    import os
    import socket
    import paramiko

    cmd = str(req.get("command") or "").strip()
    ip = str(req.get("ip") or "").strip()
    host = str(req.get("host") or ip)
    user, password = framework_credentials(req["apv_src"])
    pins_path = req.get("pins") or ""
    transport = None
    reached = False
    try:
        pins = _load_pins(pins_path)
        sock = socket.create_connection((ip, 22), timeout=10)
        transport = paramiko.Transport(sock)
        transport.start_client(timeout=10)
        key = transport.get_remote_server_key()
        fingerprint = key.get_name() + ":" + hashlib.sha256(key.asbytes()).hexdigest()
        pinned = pins.get(ip)
        if pinned and pinned != fingerprint:
            return {"error": "host_key_mismatch", "host": host, "reached_device": False}
        transport.auth_password(user, password)
        reached = True
        if ip not in pins:
            _merge_pins(pins_path, {ip: fingerprint})
        chan = transport.open_session(timeout=10)
        chan.settimeout(HOST_PROBE_SILENCE_S)
        chan.exec_command(cmd)
        chunks = []
        err_chunks = []
        truncated = False
        deadline = time.monotonic() + HOST_PROBE_SILENCE_S
        while time.monotonic() < deadline:
            got = False
            if chan.recv_ready():
                data = chan.recv(65536)
                if data:
                    got = True
                    chunks.append(data)
            if chan.recv_stderr_ready():
                edata = chan.recv_stderr(65536)
                if edata:
                    got = True
                    err_chunks.append(edata)
            if got:
                deadline = time.monotonic() + HOST_PROBE_SILENCE_S
            if (chan.exit_status_ready() and getattr(chan, "eof_received", True)
                    and not chan.recv_ready() and not chan.recv_stderr_ready()):
                break
            if not got:
                time.sleep(0.05)
        else:
            truncated = True
        recv_exit = getattr(chan, "recv_exit_status", None)
        exit_code = recv_exit() if (not truncated and chan.exit_status_ready() and callable(recv_exit)) else None
        out_text = b"".join(chunks).decode("utf-8", "replace")
        err_text = b"".join(err_chunks).decode("utf-8", "replace")
        combined = out_text if not err_text else (out_text + ("\n" if out_text and not out_text.endswith("\n") else "") + err_text)
        res = {
            "command": cmd,
            "host": host,
            "output": combined,
            "stdout": out_text,
            "stderr": err_text,
            "exit_code": exit_code,
            "reached_device": True,
        }
        if truncated:
            res["truncated"] = True
            res["note"] = "no output from host for %ds (silence timeout); output may be incomplete" % int(HOST_PROBE_SILENCE_S)
        return res
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc), "host": host, "reached_device": reached}
    finally:
        if transport is not None:
            transport.close()


OPS = {"results": op_results, "probe": op_probe, "host_probe": op_host_probe, "hosts": op_hosts,
       "stage_image": op_stage_image}


def main():
    expected = None
    if len(sys.argv) > 1:
        if len(sys.argv) != 3 or sys.argv[1] != "--image-sha256" or not re.fullmatch("[0-9a-f]{64}", sys.argv[2]):
            return 2
        expected = sys.argv[2]
    try:
        req = json.loads(sys.stdin.read() or "{}")
        if expected and (req.get("op") != "stage_image" or req.get("expected_sha256") != expected):
            raise ValueError("the image digest does not match the launch")
        handler = OPS.get(req.get("op"))
        if handler is None:
            result = {"error": "unknown op"}
        else:
            result = handler(req)
    except Exception as exc:  # noqa: BLE001 — agent boundary: return exception type and message only
        result = {"error": "%s: %s" % (type(exc).__name__, exc)}
    sys.stdout.write(json.dumps(result) + "\n")
    if expected and (result.get("status") not in ("present", "fetched") or result.get("sha256") != expected):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
