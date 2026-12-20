#!/usr/bin/env python3
"""jumphost_agent：在测试框架自带的 py38 里执行的小代理（由网关子进程调用）。

只做需要框架运行环境的事：
- probe：SSH 到设备执行一条只读命令（paramiko，框架环境自带）；
- results：查结果库（给了口令就用 pymysql 直连，否则借框架自己的 lib.mysqldb.Result_DB）；
- hosts：用框架自己的字面凭据登床内主机取接口地址（拓扑事实），主机密钥首见即钉。
请求是 stdin 上的一个 JSON（含凭据，不进命令行参数）；结果是 stdout 最后一行 JSON。
必须兼容 Python 3.8：不用 3.9+ 语法。
合并自 InfoTest device_mcp_server/tools.py 的 probe_show 与 result_db.py。
"""

from __future__ import print_function

import json
import re
import sys
import time
import codecs
import base64

# 设备提示符：缓冲区最后一行以 # 或 > 结尾（锚在缓冲区末尾，回显中间的 '#' 不算）
_PROMPT_END = re.compile(r"(?:^|[\r\n])([^\r\n]*?)(?:\([^)\r\n]*\))?[#>][ \t]*$")
_PASSWORD_END = re.compile(r"(?:^|[\r\n])[^\r\n]*assword:?[ \t]*$", re.I)
# 分页提示行：设备实际画的是“换行、空格、--More--、空格”（网关留存的真实回答里就是这个形状），
# 所以标记前允许空白；锚在缓冲区末尾，输出中间的字面 --More-- 不算。
_PAGER_LINE = re.compile(r"(?:^|[\r\n])([ \t]*--More--[ \t\b]*)$", re.I)
_PAGER_WIDTH = len("--More--")
PROMPT_WAIT_S = 5.0      # 登录后与 enable/no page 各等多久提示符
COMMAND_WAIT_S = 45.0    # 探测命令本身最多等多久（大输出分好几块到）
QUIET_S = 0.3            # 看到提示符后再静候这么久没有新数据才算收完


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
    m = re.match(r"^(.+?)\.[A-Za-z]+$", s)
    if m:
        s = m.group(1)
    return s


def op_results(req):
    table = normalize_build_name(str(req["build"]))
    if not re.match(r"^[A-Za-z0-9_.]+$", table):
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
    # 同一构建表里一案可能有多行（别的床、上一轮）；只认 url 落在本次运行报告目录下的那行
    marker = "/report/%s/" % req["run_dir"] if req.get("run_dir") else None
    owned = '/' + req['report_path'].strip('/') + '/' if req.get('report_path') else None
    results, ignored, ambiguous = {}, 0, set()
    for row in rows:
        case_id, result = row[0], row[1]
        url = str(row[2] or "") if len(row) > 2 else ""
        if marker is None or marker not in url or (owned is not None and owned not in url):
            ignored += 1
            continue
        key = bare_autoid(case_id)
        if key in results:
            ambiguous.add(key)
        results[key] = str(result)
    if ambiguous:
        return {"error": "the same task has multiple result rows for a case",
                "ambiguous_count": len(ambiguous), "ignored_rows": ignored, "results": {}}
    return {"results": results, "ignored_rows": ignored}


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


def read_until_prompt(chan, prompt, timeout, quiet=None, raw=None, raw_bytes=None, max_wire_bytes=None):
    """Read one frame, preserving wire bytes while interpreting pager controls."""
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
    received = 0
    seen_at = None
    eof = False
    while time.monotonic() < end:
        if chan.recv_ready():
            budget = 65535 if max_wire_bytes is None else min(65535, max_wire_bytes + 1 - received)
            data = chan.recv(budget)
            if not data:
                eof = True
                break
            received += len(data)
            if max_wire_bytes is not None and received > max_wire_bytes:
                return "", False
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
    if not lines or len(lines) > 32 or any("\ufffd" in s for s in lines):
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
    return bool(stripped and (prompt.search("\n" + stripped) or re.match(r"^\S*[#>]$", stripped)))


def _is_caret_error(text, cmd, prompt):
    """True when the device answered only with a caret line: the command is not valid at this CLI level."""
    if "^" not in text:
        return False
    kept = [ln for ln in text.splitlines() if ln.strip() not in (cmd, "")]
    while kept and (not kept[-1].strip() or _is_prompt_line(kept[-1], prompt)):
        kept.pop()
    core = "\n".join(kept).strip()
    return bool(core and re.match(r"^\^+$", core))


def _retry_at_higher_level(chan, prompt, cmd, apv_src, notes):
    """Repeat a show command that the device refused at this level, in engineer mode and then in config mode.

    The engineer-mode challenge is answered by the framework's own helper (lib/apv/eng_challenge.py in apv_src);
    where the framework has none, nothing is sent. Returns (output, complete, wire_bytes) of the attempt the
    device accepted, or None when none was; the original answer then stands. The session is left at the
    level it started from."""
    eng_dir = apv_src.rstrip("/") + "/lib/apv"
    if eng_dir not in sys.path:
        sys.path.append(eng_dir)
    try:
        from eng_challenge import generate_response
    except Exception:
        return None
    chan.send("conf ter\n")
    cfg_reply, cfg_ok = read_until_prompt(chan, prompt, PROMPT_WAIT_S)
    if cfg_ok and "(config)#" not in cfg_reply:
        chan.send("config ter force\n")
        cfg_reply, cfg_ok = read_until_prompt(chan, prompt, PROMPT_WAIT_S)
    if not (cfg_ok and "(config)#" in cfg_reply):
        return None
    accepted = None
    try:
        in_eng = False
        try:
            chan.send("engineering\n")
            chal_out, chal_ok = read_until_prompt(chan, re.compile(r"response:[ \t]*$", re.I), PROMPT_WAIT_S,
                                                  quiet=0.15)
            match = re.search(r"challenge:\s*([^\r\n]+)", chal_out, re.I) if chal_ok else None
            if match:
                signature = generate_response(match.group(1).strip(), append_newline=False)
                chan.send("--begin--\n" + signature + "\n--end--\n")
                eng_enter, eng_ok = read_until_prompt(chan, prompt, PROMPT_WAIT_S)
                if eng_ok and "(engineer)#" in eng_enter:
                    in_eng = True
                    wire = []
                    chan.send(cmd + "\n")
                    eng_out, eng_complete = read_until_prompt(chan, prompt, COMMAND_WAIT_S, raw_bytes=wire)
                    if not _is_caret_error(eng_out, cmd, prompt):
                        notes.append("executed in engineer mode")
                        accepted = (eng_out, eng_complete, wire)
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
            chan.send(cmd + "\n")
            cfg_out, cfg_complete = read_until_prompt(chan, prompt, COMMAND_WAIT_S, raw_bytes=wire)
            if not _is_caret_error(cfg_out, cmd, prompt):
                notes.append("executed in config mode")
                accepted = (cfg_out, cfg_complete, wire)
    finally:
        try:
            chan.send("exit\n")
            read_until_prompt(chan, prompt, PROMPT_WAIT_S)
        except Exception:
            pass
    return accepted


def op_probe(req):
    import paramiko

    cmd = str(req.get("command") or "").strip()
    ssh = paramiko.SSHClient()
    reached = False
    wire_bytes = []
    notes = []
    try:
        enroll = prepare_device_key(ssh, req["ip"], req.get("device_key"))
        ssh.connect(hostname=req["ip"], port=22, username=req["user"], password=req["passwd"],
                timeout=15, look_for_keys=False, allow_agent=False)
        reached = True
        if req.get('login_marker'):
            with open(req['login_marker'], 'w') as marker:
                marker.write('logged in')
        if enroll:
            enroll_device_key(ssh, req["ip"], req["device_key"])
        chan = ssh.invoke_shell()
        banner, complete = read_until_prompt(chan, _PROMPT_END, PROMPT_WAIT_S)
        if not complete:
            raise RuntimeError("terminal login prompt was not completely observed")
        # 登录后的那一行提示符定下主机名；命令输出要等到“主机名[(模式)]#”出现在末尾才算完
        match = _PROMPT_END.search(banner)
        host = match.group(1).strip() if match and match.group(1).strip() else ""
        prompt = re.compile(r"(?:^|[\r\n])" + re.escape(host) + r"(?:\([^)\r\n]*\))?[#>][ \t]*$") \
            if host else _PROMPT_END
        either = re.compile("|".join((prompt.pattern, _PASSWORD_END.pattern)), re.I)
        chan.send("enable\n")
        echo, complete = read_until_prompt(chan, either, PROMPT_WAIT_S)
        if not complete:
            raise RuntimeError("terminal enable prompt was not completely observed")
        if _PASSWORD_END.search(echo) or not re.search(r"#[ \t]*$", echo.rstrip("\r\n")):
            chan.send("\n")
            _, complete = read_until_prompt(chan, prompt, PROMPT_WAIT_S)
            if not complete:
                raise RuntimeError("terminal enable completion was not observed")
        # 只关本次登录的分页：在 enable 提示符下直接发，不进配置模式、不发 exit（InfoTest 框架同样在
        # enable 级发 no page）。被拒不算失败：记一条 note，照常按 --More-- 逐页翻读。
        chan.send("no page\n")
        paging, complete = read_until_prompt(chan, prompt, PROMPT_WAIT_S)
        if not complete:
            raise RuntimeError("terminal paging setup prompt was not completely observed")
        if not _no_page_accepted(paging, prompt):
            notes.append("paging not switched off ('no page' was not accepted); "
                         "output is read page by page")
        chan.send(cmd + "\n")
        limits = {"max_wire_bytes": 8192} if cmd.startswith('curl "file://') else {}
        out, complete = read_until_prompt(chan, prompt, COMMAND_WAIT_S, raw_bytes=wire_bytes, **limits)
        if req.get("apv_src") and _SHOW_LINE.match(cmd) and _is_caret_error(out, cmd, prompt):
            # The command may belong to a higher CLI level than the login lands in (CLI_LEVEL_ENGINEER).
            retried = _retry_at_higher_level(chan, prompt, cmd, req["apv_src"], notes)
            if retried is not None:
                out, complete, wire_bytes = retried
    except Exception as exc:
        result = {"error": "%s: %s" % (type(exc).__name__, exc), "reached_device": reached}
        if isinstance(exc, getattr(paramiko, "AuthenticationException", ())):
            result["authentication_failed"] = True
        result.update(_probe_wire_capture(wire_bytes))
        return result
    finally:
        ssh.close()
    raw = out.splitlines()
    lines = [ln for ln in raw if ln.strip() not in (cmd, "")]
    tail = list(lines)
    while tail and (not tail[-1].strip() or _is_prompt_line(tail[-1], prompt)):
        tail.pop()
    core = "\n".join(tail).strip()
    if core and re.match(r"^\^+$", core):
        result = {"command": cmd, "syntax_error": True, "reached_device": True,
                  "output": "%% Invalid input: command %r is invalid on this device" % cmd}
        result.update(_probe_wire_capture(wire_bytes))
        if notes:
            result["note"] = "; ".join(notes)
        return result
    result = {"command": cmd, "output": "\n".join(lines), "reached_device": True}
    result.update(_probe_wire_capture(wire_bytes))
    if cmd.startswith('curl "file://'):
        digest = _response_digest(cmd, out, prompt, complete)
        if digest:
            import hashlib
            result["response_sha256"] = digest
            result["response_lines"] = [hashlib.sha256(line.encode("utf-8")).hexdigest()
                                        for line in _response_lines(cmd, out, prompt, complete)]
    if not complete:
        # 等不到设备提示符：输出可能不全，不能当完整回显用
        result["truncated"] = True
        notes.append("no device prompt within %ds; output may be incomplete" % int(COMMAND_WAIT_S))
    if notes:
        result["note"] = "; ".join(notes)
    return result


def framework_credentials(apv_src):
    """框架 lib/ssh_server.py 里登测试床主机的那一处字面凭据（与 InfoTest 拓扑生成器同一取法）。

    只认恰好一处 connect(username=<字面>, password=<字面>)：多处时不知道哪对该配哪对，宁可不取。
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


def op_hosts(req):
    """逐台登床内主机取接口地址（ip -o addr show）。主机密钥首见即钉，之后不一致就不递口令。"""
    import hashlib
    import socket

    import paramiko

    user, password = framework_credentials(req["apv_src"])
    pins_path = req.get("pins") or ""
    try:
        with open(pins_path) as fh:
            pins = json.load(fh)
    except (IOError, OSError, ValueError):
        pins = {}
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
            chan.exec_command("ip -o addr show 2>/dev/null || ifconfig -a")
            data = b""
            while True:
                chunk = chan.recv(65536)
                if not chunk:
                    break
                data += chunk
            pins.setdefault(ip, fingerprint)
            out[name] = {"ip": ip, "output": data.decode("utf-8", "replace")}
        except Exception as exc:  # noqa: BLE001 — 单台失败不连累别台，记下原因
            out[name] = {"ip": ip, "error": "%s: %s" % (type(exc).__name__, exc)}
        finally:
            if transport is not None:
                transport.close()
    if pins_path:
        tmp = pins_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(pins, fh, sort_keys=True)
        import os
        os.replace(tmp, pins_path)
    return {"hosts": out}


def stage_bytes(sftp, target, url, expected, download):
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
            sftp.remove(partial)


def op_stage_image(req):
    """build_install 的镜像落位：InfoTest 的升级用例只在床内文件服务器（stage_dir）上没有镜像时才从它的镜像库下载，
    镜像库不一定有被测构建；这里像 InfoTest 的调度一样先把构建库里的镜像放到那里。文件已在且非空就不动（同升级用例的
    判断）；否则在跳板机上从构建库流式下载，经框架自己的主机登录写到同目录的临时名，写完再换名，半截文件从不占正名。"""
    import hashlib
    import os
    import socket
    import urllib.request

    import paramiko

    image, folder, url = req["image"], req["dir"].rstrip("/"), req["source"].rstrip("/") + "/" + req["image"]
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$", image) or ".." in image:
        return {"error": "image is not a plain file name"}
    user, password = framework_credentials(req["apv_src"])
    pins_path = req.get("pins") or ""
    try:
        with open(pins_path) as fh:
            pins = json.load(fh)
    except (IOError, OSError, ValueError):
        pins = {}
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
        result = stage_bytes(sftp, folder + "/" + image, url, req.get("expected_sha256"), urllib.request.urlopen)
        if "error" in result:
            return result
        pins.setdefault(ip, fingerprint)
        if pins_path:
            with open(pins_path + ".tmp", "w") as fh:
                json.dump(pins, fh, sort_keys=True)
            os.replace(pins_path + ".tmp", pins_path)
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
    try:
        with open(pins_path) as fh:
            pins = json.load(fh)
    except (IOError, OSError, ValueError):
        pins = {}
    transport = None
    reached = False
    try:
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
        pins.setdefault(ip, fingerprint)
        if pins_path:
            tmp = pins_path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(pins, fh, sort_keys=True)
            os.replace(tmp, pins_path)
        chan = transport.open_session(timeout=10)
        chan.settimeout(25)
        chan.exec_command(cmd)
        max_bytes = 262144
        chunks = []
        err_chunks = []
        total = 0
        truncated = False
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            got = False
            if chan.recv_ready():
                data = chan.recv(65536)
                if data:
                    got = True
                    if total + len(data) > max_bytes:
                        chunks.append(data[:max(0, max_bytes - total)])
                        truncated = True
                        break
                    chunks.append(data)
                    total += len(data)
            if chan.recv_stderr_ready():
                edata = chan.recv_stderr(65536)
                if edata:
                    got = True
                    if total + len(edata) <= max_bytes:
                        err_chunks.append(edata)
                        total += len(edata)
                    else:
                        truncated = True
            if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                break
            if not got:
                time.sleep(0.05)
        else:
            truncated = True
        out_text = b"".join(chunks).decode("utf-8", "replace")
        err_text = b"".join(err_chunks).decode("utf-8", "replace")
        combined = out_text if not err_text else (out_text + ("\n" if out_text and not out_text.endswith("\n") else "") + err_text)
        res = {"command": cmd, "host": host, "output": combined, "reached_device": True}
        if truncated:
            res["truncated"] = True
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
    except Exception as exc:  # noqa: BLE001 — 代理边界：只回异常类型与消息
        result = {"error": "%s: %s" % (type(exc).__name__, exc)}
    sys.stdout.write(json.dumps(result) + "\n")
    if expected and (result.get("status") not in ("present", "fetched") or result.get("sha256") != expected):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
