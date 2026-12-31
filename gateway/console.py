"""Serial-console initialization: spawns the console command directly via pty (default `cu -s 9600 -l ttyS<n>`)
instead of SSHing to localhost, so no local password is needed.

Differences from InfoTest tools.init_device:
- All device commands come from init_device.commands in gateway.toml (placeholders {idx} {port1} {port2} {port3});
  no device command is hard-coded here.
- Every step waits for the config-mode prompt and fails the device at that step if missing (InfoTest kept sending
  the next command and still reported ok).
- The login state machine follows InfoTest _ser_console_login branches, checking the prompt at every step.
"""

from __future__ import annotations

import os
import pty
import re
import select
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONFIG_PROMPT = r"\(config\)#"
_DEVICE_ERROR_RE = re.compile(
    r"(?:^|\r|\n)[ \t]*(?:\^+[ \t]*(?:\r|\n|\Z)|%\s*(?:invalid|unknown|ambiguous|incomplete|error|failed|denied|unrecognized)\b|error\s*:)",
    re.I,
)


class ConsoleError(RuntimeError):
    pass


class Console:
    def __init__(self, argv: list[str]):
        self.argv = argv
        pid, fd = pty.fork()
        if pid == 0:  # child process
            try:
                os.execvp(argv[0], argv)
            finally:
                os._exit(127)
        self.pid, self.fd = pid, fd
        self.buffer = ""
        self.transcript: list[str] = []

    def send(self, text: str) -> None:
        os.write(self.fd, text.encode("utf-8"))

    def read_until(self, pattern: str, timeout: float) -> tuple[bool, str]:
        regexp = re.compile(pattern)
        deadline = time.monotonic() + timeout
        seen = ""
        while True:
            match = regexp.search(self.buffer)
            if match:
                seen += self.buffer[:match.end()]
                self.buffer = self.buffer[match.end():]
                self.transcript.append(seen)
                return True, seen
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                seen += self.buffer
                self.buffer = ""
                self.transcript.append(seen)
                return False, seen
            ready, _, _ = select.select([self.fd], [], [], min(remaining, 0.2))
            if ready:
                try:
                    chunk = os.read(self.fd, 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    seen += self.buffer
                    self.buffer = ""
                    self.transcript.append(seen)
                    return False, seen
                self.buffer += chunk.decode("utf-8", errors="replace")

    def close(self, grace: float = 3.0) -> None:
        """Send SIGTERM first; if it does not exit within grace seconds (cu stuck on a serial line often ignores TERM), send SIGKILL."""
        for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, grace)):
            try:
                os.kill(self.pid, sig)
            except ProcessLookupError:
                pass
            if _reaped(self.pid, wait):
                break
        try:
            os.close(self.fd)
        except OSError:
            pass


def _reaped(pid: int, timeout: float) -> bool:
    """Wait up to timeout seconds for the child process to exit and be reaped; already exited counts as True."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            done, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return True
        if done:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def inspect_console_holders(tty: str, proc_root: Path = Path("/proc")) -> tuple[list[dict[str, Any]], str | None]:
    """Return same-user cu processes (pid and cmdline) holding this serial line: an argument must match the device exactly
    (ttyS1 or /dev/ttyS1), not by substring so ttyS1 does not catch ttyS10-ttyS19. If proc_root cannot be read, return the error instead of an empty list."""
    found: list[dict[str, Any]] = []
    uid = os.getuid()
    try:
        entries = list(proc_root.iterdir())
    except OSError as exc:
        return [], f"{type(exc).__name__}: {exc}"
    for proc in entries:
        if not proc.name.isdigit() or int(proc.name) == os.getpid():
            continue
        try:
            if proc.stat().st_uid != uid:
                continue
            argv = (proc / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        words = [a.decode("utf-8", "replace") for a in argv if a]
        if not words or os.path.basename(words[0]) != "cu":
            continue
        # Match the device name exactly across -l ttyS1, -lttyS1, and --line=ttyS1
        values = set(words[1:]) | {w[2:] for w in words[1:] if w.startswith("-l")} \
            | {w.split("=", 1)[1] for w in words[1:] if "=" in w}
        if values & {tty, f"/dev/{tty}"}:
            found.append({"pid": int(proc.name), "cmdline": " ".join(words)})
    found.sort(key=lambda item: item["pid"])
    return found, None


def console_holders(tty: str, proc_root: Path = Path("/proc")) -> list[int]:
    """Return PIDs of this user's cu processes holding the exact tty device."""
    holders, _ = inspect_console_holders(tty, proc_root)
    return [item["pid"] for item in holders]


def _kill_listed_holders(
    tty: str,
    allowed_holders: list[dict[str, Any]] | None,
    proc_root: Path = Path("/proc"),
    *,
    holders_error: str | None = None,
) -> tuple[bool, list[dict[str, Any]], str]:
    """Kill only holders that match the prepare plan (pid and cmdline). Stop without killing unlisted ones."""
    current, err = inspect_console_holders(tty, proc_root)
    if err is not None:
        return False, [], f"line in use; cannot read holding processes ({err}); nothing killed"
    if allowed_holders is not None or holders_error is not None:
        if holders_error is not None:
            return False, [], f"line in use; holders could not be read during prepare ({holders_error}); nothing killed"
        allowed_set = {
            (int(item["pid"]), str(item.get("cmdline", "")))
            for item in (allowed_holders or [])
        }
        unlisted = [item for item in current if (item["pid"], item["cmdline"]) not in allowed_set]
        if unlisted:
            return False, [], (
                f"line in use; unlisted process(es) hold {tty}: {unlisted!r}; nothing killed"
            )
        if not current:
            return False, [], (
                f"line in use; no matching cu process of this user found on {tty} "
                "(may belong to another user or a non-cu program); nothing killed"
            )
    killed: list[dict[str, Any]] = []
    for item in current:
        try:
            os.kill(item["pid"], signal.SIGTERM)
            killed.append(item)
        except OSError:
            pass
    return True, killed, f"line in use; stopped {len(killed)} listed console process(es): {killed!r}"


@dataclass
class InitResult:
    device: int
    tty: str
    status: str = "error"
    failed_step: str = ""
    reached_device: bool = False
    log: list[str] = field(default_factory=list)
    raw_output: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"device": self.device, "tty": self.tty, "status": self.status,
                "failed_step": self.failed_step, "log": self.log,
                "raw_output": self.raw_output, "reached_device": self.reached_device}


def _login(con: Console, hostname: str, user: str, passwd: str, timeout: float) -> bool:
    """Follow InfoTest _ser_console_login branches while checking the prompt at each step; return whether privileged mode was reached."""
    host = re.escape(hostname or "APV")
    con.send("\n")
    ok, out = con.read_until(
        rf"(ogin)|(assword:)|({host}#)|Mode\]#|Init\]#|Standby\]#|Active\]#|\]>|(\]#)|"
        rf"(config\)#)|(\$ )|(\# )|({host}>)", timeout)
    if not ok:
        return False

    if re.search(r'(?:#|>|\$)\s*\Z', out):
        con.reached_device = True

    def enable_if_needed(text: str) -> bool:
        if re.search(r">\s*\Z", text.rstrip()) or re.search(rf"{host}>", text):
            con.send("enable\n")
            ok2, text = con.read_until(r"(#)|(sword:)", timeout)
            if not ok2:
                return False
            if "sword:" in text:
                con.send(passwd + "\n")
                ok2, _ = con.read_until("#", timeout)
                return ok2
        return True

    if re.search(rf"{host}>", out) or re.search(r"\]>", out):
        con.send("quit\n")
        ok, out = con.read_until(r"(ogin)|(\]#)|(\]\$)|(# )", timeout)
        if not ok:
            return False
    if "ogin" in out:
        con.send(user + "\n")
        if not con.read_until("sword:", timeout)[0]:
            return False
        con.send(passwd + "\n")
        ok, out = con.read_until(r"(#)|(>)", timeout)
        if ok:
            con.reached_device = True
        if not ok or not enable_if_needed(out):
            return False
    elif "assword:" in out:
        con.send(passwd + "\n")
        ok, out = con.read_until(r"(#)|(>)", timeout)
        if ok:
            con.reached_device = True
        if not ok or not enable_if_needed(out):
            return False
    elif re.search(r"\$ |\# ", out):
        con.send("su\n")
        if not con.read_until("sword:", timeout)[0]:
            return False
        con.send(passwd + "\n")
        if not con.read_until("#", timeout)[0]:
            return False
    con.send("terminal length 0\n")
    return con.read_until("#", timeout)[0]


def init_one(idx: int, *, console_argv: list[str], tty: str, hostname: str, user: str,
             passwd: str, commands: list[str], long_commands: dict[str, int],
             step_timeout: float, login_timeout: float,
             allowed_holders: list[dict[str, Any]] | None = None,
             holders_error: str | None = None,
             proc_root: Path = Path("/proc")) -> InitResult:
    result = InitResult(device=idx, tty=tty)
    con = Console(console_argv)
    try:
        ok, out = con.read_until(r"(Connected\.)|(Line in use)", login_timeout)
        if "Line in use" in out:
            can_retry, _killed, note = _kill_listed_holders(
                tty, allowed_holders, proc_root, holders_error=holders_error
            )
            result.log.append(note)
            if not can_retry:
                result.failed_step = "line in use"
                return result
            con.close()
            time.sleep(1)
            con = Console(console_argv)
            ok, out = con.read_until(r"Connected\.", login_timeout)
        if not ok:
            result.failed_step = "connect"
            return result
        if not _login(con, hostname, user, passwd, login_timeout):
            result.failed_step = "login"
            return result
        result.reached_device = True
        result.log.append("login ok")
        con.send("conf ter\n")
        ok, out = con.read_until(r"#", step_timeout)
        if "Someone else is in config mode" in out:
            con.send("conf ter force\n")
            ok, out = con.read_until(r"#", step_timeout)
        if not ok or not re.search(CONFIG_PROMPT, out):
            result.failed_step = "enter config mode"
            return result
        for command in commands:
            con.send(command + "\n")
            timeout = float(long_commands.get(command, step_timeout))
            ok, out = con.read_until(CONFIG_PROMPT, timeout)
            if not ok:
                result.failed_step = command
                result.log.append(f"no config prompt within {timeout:.0f}s after: {command} | output={out!r}")
                return result
            if _DEVICE_ERROR_RE.search(out):
                result.failed_step = command
                result.log.append(f"device rejected: {command} | output={out!r}")
                return result
            result.log.append(f"ok: {command} | output={out!r}")
        result.status = "ok"
        return result
    except (OSError, ConsoleError) as exc:
        result.failed_step = "device operation"
        result.log.append(type(exc).__name__ + ": " + str(exc))
        return result
    finally:
        result.raw_output = "".join(getattr(con, "transcript", ()))
        result.reached_device |= getattr(con, 'reached_device', False)
        try:
            con.close()
        except OSError as exc:
            result.log.append('console cleanup failed: ' + type(exc).__name__)



def render_commands(template: list[str], idx: int, port_names: list[str]) -> list[str]:
    values = {"idx": idx, "port1": port_names[0], "port2": port_names[1], "port3": port_names[2]}
    return [line.format(**values) for line in template]
