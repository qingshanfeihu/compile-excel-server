"""Gateway MCP tools: leases, environment checks, case submission, status and results, read-only probes, and two-step device initialization.

Every tool requires a token with jumphost:run; init_device also requires jumphost:admin.
Tools that touch devices (env_prepare, case_submit, probe_show, init_device) require the current lease_id and token,
and run only while the test environment lock is free. Tool descriptions are in English for models.
"""

from __future__ import annotations

import base64
import binascii
import copy
import json
import hashlib
import fcntl
import secrets as random_secrets
from datetime import datetime, timezone
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, NamedTuple

from . import console, framework, gates
from .requirements import read_service, valid_upstream_target
from .audit_chain import AuditChain
from .auth import Caller, StaticSecretAuth  # noqa: F401 — re-exported here for service and tests
from .config import GatewayConfig, SERVICE_PROTOS
from .state import LeaseError, StateStore

RUNNER_LOST = ("the runner exited without recording an end (killed by a gateway restart, OOM or "
               "an operator); this run produced no verdicts to read - resubmit the workbook")
_MYSQL_UNSAFE_RE = re.compile(r"[^0-9A-Za-z_]+")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
# probe_show: allow only one line starting with show/get and safe argument characters — no | ; & ` $ < > \ or newlines
# that could chain a second command, redirect to a file, or expand in a device shell.
_PROBE_RE = re.compile(r"^(?:show|get)(?: +[A-Za-z0-9_.,:/@%+=*\"'-]+)* *\Z", re.IGNORECASE)

# probe_show on a bed host (device_index 2-9 beyond the devices): one Linux line made only of the programs and
# options below, so that what reaches a bed host can only read. The Hub checks such lines with a list of its own
# before it sends them; this one is the last gate and does not rely on it.
_RO_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# Exact read-only options. getopt_long accepts any unique prefix of a long
# option (https://man7.org/linux/man-pages/man3/getopt_long.3.html), including
# options that write. Colon and "=" suffixes describe value arity as in the
# corresponding Hub READ_OPTIONS table.
_RO_OPTIONS = {
    "cat": (
        "AbEnstTuv",
        "show-all number-nonblank show-ends number squeeze-blank show-tabs show-nonprinting help version",
    ),
    "head": (
        "qv0123456789zc:n:",
        "quiet silent verbose zero-terminated help version bytes= lines=",
    ),
    "tail": (
        "qv0123456789zrc:n:s:",
        "retry quiet silent verbose zero-terminated help version bytes= lines= max-unchanged-stats= pid= sleep-interval=",
    ),
    "grep": (
        "EFGPivwxbHhLlonqscaIUrzRZyTe:f:m:A:B:C:d:D:",
        "extended-regexp fixed-strings basic-regexp perl-regexp ignore-case invert-match word-regexp line-regexp null-data no-messages count files-without-match files-with-matches only-matching quiet silent text binary line-number byte-offset with-filename no-filename initial-tab null recursive dereference-recursive line-buffered help version regexp= file= max-count= before-context= after-context= context= directories= devices= exclude= exclude-from= exclude-dir= include= label= binary-files= color=? colour=?",
    ),
    "wc": (
        "clLmw",
        "bytes chars lines max-line-length words help version files0-from=",
    ),
    "ls": (
        "aAbBcCdDfFgGhHiklLmMnNoOpPqQrRsStuUvxXZ1I:T:w:",
        "all almost-all author escape directory dired file-type full-time group-directories-first human-readable inode kibibytes literal numeric-uid-gid no-group hide-control-chars show-control-chars reverse size recursive si context zero help version block-size= format= hide= ignore= indicator-style= sort= time= time-style= tabsize= width= quoting-style= classify=? color=? hyperlink=?",
    ),
    "stat": (
        "fLtc:",
        "dereference file-system terse help version format= printf= cached=?",
    ),
    "file": (
        "bcdhiklLnNrsvzZ0e:f:F:m:P:",
        "brief checking-printout debug dereference no-dereference ignore-printf mime mime-type mime-encoding keep-going list no-buffer no-pad raw special-files version compress compress-no-fork print0 help exclude= exclude-quiet= files-from= separator= magic-file= parameter=",
    ),
    "du": (
        "abcDhHkLlsxS0PB:d:t:X:",
        "all apparent-size count-links dereference dereference-args human-readable inodes kilo one-file-system no-dereference separate-dirs si summarize total null help version block-size= exclude= exclude-from= files0-from= max-depth= threshold= time-style= time=?",
    ),
    "df": (
        "aHhiklmPTB:t:x:",
        "all human-readable inodes local no-sync portability si total print-type help version block-size= type= exclude-type= output=?",
    ),
    "free": (
        "bkmghtlVwc:s:",
        "bytes kilo mega giga tera peta kibi mebi gibi tebi pebi human si lohi total wide help version count= seconds=",
    ),
    "ps": (
        "aAdefHjlLMPsTwZC:G:g:o:p:t:U:u:",
        "context cumulative deselect forest headers no-headers no-heading info version help cols= columns= width= rows= lines= format= group= user= Group= User= pid= ppid= sid= tty= sort=",
    ),
    "uptime": (
        "psV",
        "pretty since help version",
    ),
    "uname": (
        "amnrspvio",
        "all machine nodename kernel-release kernel-name processor hardware-platform operating-system kernel-version help version",
    ),
    "id": (
        "aGgnruzZ",
        "group groups name real user zero context help version",
    ),
    "whoami": (
        "",
        "help version",
    ),
    "which": (
        "a",
        "all help version skip-dot skip-tilde show-dot show-tilde tty-only",
    ),
    "ss": (
        "aBbdeilmnoOprRsStuUwxXz46HZTA:f:F:",
        "all listening numeric resolve options extended memory processes info summary timers contexts ipv4 ipv6 packet netlink sctp tcp udp raw unix help version oneline bpf cgroup no-header query= family= filter=",
    ),
    "netstat": (
        "aCDeFgilMnNoprstTuvVwWxA:",
        "all cache extend fib groups interfaces listening masquerade numeric numeric-hosts numeric-ports numeric-users programs route statistics timer verbose wide tcp udp raw unix udplite sctp help version protocol=",
    ),
    "cut": (
        "nszb:c:d:f:",
        "complement only-delimited zero-terminated help version bytes= characters= fields= delimiter= output-delimiter=",
    ),
    "tr": (
        "cCdst",
        "complement delete squeeze-repeats truncate-set1 help version",
    ),
    "sort": (
        "bCcdfigMhnRrsuVzmk:S:t:T:",
        "ignore-leading-blanks check dictionary-order ignore-case general-numeric-sort ignore-nonprinting month-sort human-numeric-sort numeric-sort random-sort reverse stable unique version-sort zero-terminated merge help version batch-size= buffer-size= field-separator= files0-from= key= parallel= random-source= sort= temporary-directory=",
    ),
    "uniq": (
        "cdiuzf:s:w:D::",
        "count repeated ignore-case unique zero-terminated help version skip-fields= skip-chars= check-chars= all-repeated=? group=?",
    ),
    "sed": (
        "nErsuze:l:",
        "quiet silent regexp-extended separate unbuffered null-data posix sandbox debug help version expression= line-length=",
    ),
    "awk": (
        "bcCMNOPStVe:F:v:L::",
        "characters-as-bytes traditional copyright gen-pot bignum use-lc-numeric optimize posix sandbox non-decimal-data lint-old no-optimize re-interval help version source= field-separator= assign= lint=?",
    ),
    "date": (
        "uRd:r:I::",
        "universal utc rfc-email rfc-822 help version date= reference= rfc-3339= iso-8601=?",
    ),
    "arp": (
        "aenvVhA:H:i:",
        "all numeric verbose version help protocol= hardware-type= device=",
    ),
}
_RO_OPTIONS["egrep"] = _RO_OPTIONS["grep"]
_RO_OPTIONS["fgrep"] = _RO_OPTIONS["grep"]
_RO_SPECIAL = frozenset(("hostname", "echo", "ip", "ifconfig", "find", "curl", "nghttp", "h2load", "openssl"))


def _read_options(prog, args):
    short, long = _RO_OPTIONS[prog]
    arity = {}
    for name, suffix in re.findall(r"([^:])(:{0,2})", short):
        arity["-" + name] = "required" if suffix == ":" else "optional" if suffix == "::" else "flag"
    for option in long.split():
        name, sep, suffix = option.partition("=")
        arity["--" + name] = "flag" if not sep else "optional" if suffix == "?" else "required"
    options, operands = [], []
    first_operand_at = float("inf")
    allowed = ", ".join(arity)
    end_options = False
    i = 0
    while i < len(args):
        arg = args[i]
        if end_options or arg == "-" or not arg.startswith("-"):
            if not operands:
                first_operand_at = i + 1
            operands.append(arg)
        elif arg == "--":
            end_options = True
        else:
            position = i + 1
            invalid = f"{prog} argument {position}: received {arg!r}. Allowed options (full spellings): {allowed or 'none'}"
            if arg.startswith("--"):
                name, sep, inline = arg.partition("=")
                kind = arity.get(name)
                if kind is None or (kind == "flag" and sep):
                    return invalid
                value = inline if sep else None
                if kind == "required" and not sep:
                    i += 1
                    if i >= len(args):
                        return f"{prog} argument {position}: received {arg!r}; {name} requires a value"
                    value = args[i]
                options.append((name, value, position))
            else:
                for offset in range(1, len(arg)):
                    name = "-" + arg[offset]
                    kind = arity.get(name)
                    if kind is None:
                        return invalid
                    if kind == "flag":
                        options.append((name, None, position))
                        continue
                    value = arg[offset + 1:] or None
                    if kind == "required" and value is None:
                        i += 1
                        if i >= len(args):
                            return f"{prog} argument {position}: received {arg!r}; {name} requires a value"
                        value = args[i]
                    options.append((name, value, position))
                    break
        i += 1
    return options, operands, first_operand_at


_RO_IP_FLAGS = frozenset((
    "-4", "-6", "-o", "-oneline", "-s", "-stat", "-stats", "-br", "-brief",
    "-d", "-details", "-j", "-json", "-r", "-resolve", "-c", "-color",
))
_RO_IP_OBJECTS = frozenset(("addr", "address", "route", "link", "neigh"))
_RO_IP_MUTATING = frozenset((
    "add", "del", "delete", "set", "change", "chg", "replace", "rep",
    "flush", "append", "prepend", "save", "restore", "monitor",
))
_RO_HOSTNAME_FLAGS = frozenset((
    "-f", "--fqdn", "--long", "-s", "--short", "-i", "--ip-address",
    "-I", "--all-ip-addresses", "-d", "--domain", "-a", "--alias",
    "-A", "--all-fqdns", "-y", "--yp", "--nis",
))
_RO_OPENSSL_VER_FLAGS = frozenset(("-a", "-v", "-b", "-o", "-f", "-p", "-d", "-e", "-m", "-r"))
_RO_OPENSSL_X509_FLAGS = frozenset((
    "-noout", "-text", "-dates", "-startdate", "-enddate", "-subject", "-issuer", "-serial", "-next_serial",
    "-fingerprint", "-hash", "-subject_hash", "-subject_hash_old", "-issuer_hash", "-issuer_hash_old",
    "-ocspid", "-ocsp_uri", "-email", "-pubkey", "-modulus", "-purpose", "-alias",
    "-md5", "-sha1", "-sha224", "-sha256", "-sha384", "-sha512",
))
_RO_OPENSSL_X509_VALUES = frozenset(("-in", "-inform", "-nameopt", "-certopt", "-ext", "-checkend", "-checkhost", "-checkemail", "-checkip"))


# Shared read-only awk and sed grammar, synced with the Hub's canonical rule
# (packs/system/automation-platform/readonly-linux.ts; held against readonly-awk-sed.json).
# Whatever is not named here is refused; raw spaces in the command line are preserved.
_RO_AWK_FUNCTIONS = frozenset((
    "length", "substr", "index", "split", "sub", "gsub", "match",
    "tolower", "toupper", "sprintf", "int",
))
_RO_AWK_WORDS = frozenset(("BEGIN", "END", "if", "else", "print", "printf", "next", "exit", "in"))
_RO_AWK_BUILT_IN = frozenset((
    "NR", "NF", "FNR", "FS", "OFS", "ORS", "RS", "FILENAME", "ARGV", "ARGC", "RSTART", "RLENGTH", "SUBSEP",
))
_RO_AWK_RESERVED = frozenset((
    "getline", "system", "close", "fflush", "function", "func", "while", "for", "do",
    "delete", "return", "nextfile", "switch", "case", "default", "break", "continue",
))
_RO_AWK_PAIRS = frozenset(("&&", "||", "==", "!=", "<=", ">=", "!~", "++", "--", "+=", "-=", "*=", "%="))
_RO_AWK_SINGLE = frozenset("{}(),;$[]+-*%=<>!~?:")
_RO_AWK_BEFORE_REGEX = frozenset(("", "{", "}", "(", ",", ";", "!", "~", "!~", "&&", "||"))
_RO_AWK_NUMBER = re.compile(r"(?:0[xX][0-9a-fA-F]+|[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)")
_RO_AWK_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_RO_AWK_CLOSES = {"}": "{", ")": "(", "]": "["}


def _ro_regex_end(text, at):
    """The place behind a regular expression that begins behind its first slash, or -1. A slash in brackets is refused."""
    i, n = at, len(text)
    while i < n:
        ch = text[i]
        if ch == "/":
            return i + 1
        if ch == "\\":
            if i + 1 >= n:
                return -1
            i += 2
            continue
        if ch != "[":
            i += 1
            continue
        i += 1
        if text[i:i + 1] == "^":
            i += 1
        if text[i:i + 1] == "]":
            i += 1
        while True:
            if i >= n or text[i] == "/":
                return -1
            if text[i] == "]":
                i += 1
                break
            if text[i] == "\\":
                if i + 1 >= n or text[i + 1] == "/":
                    return -1
                i += 2
                continue
            if text[i] == "[" and text[i + 1:i + 2] in (":", ".", "="):
                end = text.find(text[i + 1] + "]", i + 2)
                if end < 0 or "/" in text[i:end]:
                    return -1
                i = end + 2
                continue
            i += 1
    return -1


def _awk_program_problem(program):
    """What of an awk program is outside of the shared read-only rule, or None."""
    if _RO_CONTROL_RE.search(program):
        return "awk program contains a control character"
    opened, before, printing, i, n = [], "", False, 0, len(program)
    while i < n:
        ch = program[i]
        if ch == " ":
            i += 1
            continue
        if ch == '"':
            end = i + 1
            while end < n and program[end] != '"':
                end += 2 if program[end] == "\\" else 1
            if end >= n:
                return "awk string is not closed"
            if "/inet" in program[i:end]:
                return "awk forbids network connection names"
            i, before = end + 1, "value"
            continue
        if ch == "/":
            if before not in _RO_AWK_BEFORE_REGEX:
                return "awk slash where no regular expression begins"
            end = _ro_regex_end(program, i + 1)
            if end < 0:
                return "awk regular expression is not closed or has a slash in brackets"
            i, before = end, "value"
            continue
        number = _RO_AWK_NUMBER.match(program, i)
        if number:
            i, before = number.end(), "value"
            continue
        found = _RO_AWK_WORD.match(program, i)
        if found:
            word, i = found.group(), found.end()
            called = program[i:].lstrip(" ").startswith("(")
            if word in _RO_AWK_RESERVED:
                return "awk forbids %s" % word
            if word in _RO_AWK_WORDS:
                printing = printing or word in ("print", "printf")
                before = "word"
                continue
            if (word not in _RO_AWK_FUNCTIONS) if called else ("A" <= word[0] <= "Z" and word not in _RO_AWK_BUILT_IN):
                return "awk forbids %s" % word
            before = "value"
            continue
        pair = program[i:i + 2]
        sign = pair if pair in _RO_AWK_PAIRS else ch
        if sign == ch and ch not in _RO_AWK_SINGLE:
            return "awk forbids %r" % ch
        if sign == ch and pair == ">>":
            return "awk forbids >>"
        if sign in (">", ">=") and printing and "(" not in opened:
            return "awk forbids output to a file"
        if sign in ("{", "(", "["):
            opened.append(sign)
        if sign in _RO_AWK_CLOSES and (not opened or opened.pop() != _RO_AWK_CLOSES[sign]):
            return "awk brackets do not match"
        if sign in ("{", "}", ";"):
            if "(" in opened or "[" in opened:
                return "awk brackets do not match"
            printing = False
        i, before = i + len(sign), sign
    return "awk brackets do not match" if opened else None


def _sed_expression_problem(script):
    """What of a sed script (of sed -n) is outside of the shared read-only rule, or None."""
    if _RO_CONTROL_RE.search(script):
        return "sed script contains a control character"
    n = len(script)

    def blanks(i):
        while script[i:i + 1] == " ":
            i += 1
        return i

    def address(i, second):
        plain = re.compile(r"\+?[0-9]+|\$" if second else r"[0-9]+|\$").match(script, i)
        if plain:
            return "yes", plain.end()
        if script[i:i + 1] != "/":
            return "none", i
        end = _ro_regex_end(script, i + 1)
        if end < 0:
            return "bad", i
        return "yes", end + 1 if script[end:end + 1] == "I" else end

    i = 0
    while True:
        i = blanks(i)
        while script[i:i + 1] == ";":
            i = blanks(i + 1)
        if i >= n:
            return None
        kind, i = address(i, False)
        if kind == "bad":
            return "sed address is not closed or has a slash in brackets"
        if kind == "yes":
            i = blanks(i)
            if script[i:i + 1] == ",":
                kind, i = address(blanks(i + 1), True)
                if kind != "yes":
                    return "sed second address is invalid"
            i = blanks(i)
            if script[i:i + 1] == "!":
                i = blanks(i + 1)
        command = script[i:i + 1]
        if command in ("p", "=", "q"):
            i += 1
        elif command == "s" and script[i + 1:i + 2] == "/":
            middle = _ro_regex_end(script, i + 2)
            if middle < 0:
                return "sed substitution is not closed or has a slash in brackets"
            end = middle
            while end < n and script[end] != "/":
                end += 2 if script[end] == "\\" else 1
            if end >= n:
                return "sed substitution is not closed"
            i = end + 1
            while i < n and script[i] in "gpI0123456789":
                i += 1
        else:
            return "sed command %r is not allowed" % (command or "empty")
        i = blanks(i)
        if i < n and script[i] != ";":
            return "sed unexpected character %r" % script[i]


def _segment_options_problem(prog, args):
    parsed = _read_options(prog, args)
    if isinstance(parsed, str):
        return parsed
    options, operands, first_operand_at = parsed
    if prog == "sed":
        if not any(name in ("-n", "--quiet", "--silent") for name, _, _ in options):
            return "sed requires -n, --quiet or --silent"
        explicit = [(value, position) for name, value, position in options if name in ("-e", "--expression")]
        scripts = [value for value, _ in explicit]
        if first_operand_at < (explicit[0][1] if explicit else float("inf")):
            scripts.append(operands[0])
        for script in scripts:
            problem = _sed_expression_problem(script)
            if problem is not None:
                return problem
    elif prog == "awk":
        explicit = [(value, position) for name, value, position in options if name in ("-e", "--source")]
        programs = [value for value, _ in explicit]
        if first_operand_at < (explicit[0][1] if explicit else float("inf")):
            programs.append(operands[0])
        for pr in programs:
            problem = _awk_program_problem(pr)
            if problem is not None:
                return problem
    elif prog == "date":
        if not all(arg.startswith("+") for arg in operands):
            return "date requires + at the start of every format operand"
    elif prog == "uniq":
        if len(operands) > 1:
            return "uniq forbids an output file operand"
    return None


def _readonly_linux_problem(cmd):
    if not isinstance(cmd, str):
        return "command must be a string"
    text = cmd.strip()
    if not text:
        return "command is empty"
    if _RO_CONTROL_RE.search(text):
        return "control characters or newlines are forbidden"
    # A backslash that ends the line is refused whether it escapes a character or another backslash.
    if text.endswith("\\"):
        return "trailing backslash"
    segments = []
    current = []
    word = []
    has_word = False
    expect_cmd = True
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in (" ", "\t"):
            if has_word:
                current.append("".join(word))
                word = []
                has_word = False
            i += 1
            continue
        if ch == "'":
            has_word = True
            end = text.find("'", i + 1)
            if end < 0:
                return "unclosed single quote"
            word.append(text[i + 1:end])
            i = end + 1
            expect_cmd = False
            continue
        if ch == '"':
            has_word = True
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == "\\":
                    if i + 1 >= n:
                        return "trailing backslash"
                    nxt = text[i + 1]
                    if nxt in ('$', '`', '"', '\\'):
                        word.append(nxt)
                        i += 2
                    else:
                        word.append(c)
                        i += 1
                    continue
                if c == '"':
                    closed = True
                    i += 1
                    break
                if c in ("`", "$"):
                    return "shell variable and command expansion is forbidden"
                word.append(c)
                i += 1
            if not closed:
                return "unclosed double quote"
            expect_cmd = False
            continue
        if ch == "\\":
            has_word = True
            word.append(text[i + 1])
            i += 2
            expect_cmd = False
            continue
        if not has_word and text[i:i + 4] == "2>&1":
            nxt = text[i + 4:i + 5]
            if nxt in ("", " ", "\t", "|", ";") or text[i + 4:i + 6] == "&&":
                if not current:
                    return "2>&1 must follow a command"
                i += 4
                continue
            return "redirection other than 2>&1 is forbidden"
        if ch in ("`", "$"):
            return "shell variable and command expansion is forbidden"
        if ch in "*?[]":
            return "Unquoted filename expansion is forbidden; quote or escape the literal pattern"
        if ch in ("(", ")", "{", "}"):
            return "subshell or brace group is forbidden"
        if ch in (">", "<"):
            return "redirection is forbidden"
        if ch == "&":
            if i + 1 < n and text[i + 1] == "&":
                if has_word:
                    current.append("".join(word))
                    word = []
                    has_word = False
                if not current:
                    return "empty command segment"
                segments.append(current)
                current = []
                expect_cmd = True
                i += 2
                continue
            return "background & or &> is forbidden"
        if ch == "|":
            if i + 1 < n and text[i + 1] == "&":
                return "|& is forbidden"
            if has_word:
                current.append("".join(word))
                word = []
                has_word = False
            if not current:
                return "empty pipeline segment"
            segments.append(current)
            current = []
            expect_cmd = True
            i += 2 if (i + 1 < n and text[i + 1] == "|") else 1
            continue
        if ch == ";":
            if i + 1 < n and text[i + 1] == ";":
                return ";; is forbidden"
            if has_word:
                current.append("".join(word))
                word = []
                has_word = False
            if not current:
                return "empty command segment"
            segments.append(current)
            current = []
            expect_cmd = True
            i += 1
            continue
        if not has_word and ch == "#":
            return "shell comment is forbidden"
        has_word = True
        word.append(ch)
        expect_cmd = False
        i += 1
    if expect_cmd and not has_word and not current:
        return "trailing separator"
    if has_word:
        current.append("".join(word))
    if not current:
        return "empty command segment"
    segments.append(current)
    for seg in segments:
        prog, args = seg[0], seg[1:]
        if not prog or "=" in prog or "/" in prog:
            return "command must be a bare whitelisted program name: %r" % prog
        if prog in _RO_OPTIONS:
            problem = _segment_options_problem(prog, args)
            if problem is not None:
                return problem
            continue
        if prog == "echo":
            continue
        long_flags = (tuple(flag for flag in _RO_HOSTNAME_FLAGS if flag.startswith("--")) if prog == "hostname"
                      else ("--version",) if prog in ("curl", "nghttp", "h2load")
                      else ("--help", "--version") if prog == "find" else ())
        for i, arg in enumerate(args, 1):
            if arg.startswith("--") and arg != "--" and arg not in long_flags:
                return f"{prog} argument {i}: received {arg!r}. Allowed long options (full spellings): {', '.join(sorted(long_flags)) or 'none'}"
        if prog not in _RO_SPECIAL:
            return "program not in read-only allowlist: %s" % prog
        if prog == "ip":
            idx = 0
            while idx < len(args) and args[idx].startswith("-"):
                if args[idx] in _RO_IP_FLAGS or args[idx].startswith("-color="):
                    idx += 1
                else:
                    return "ip option not allowed: %s" % args[idx]
            if idx >= len(args) or args[idx] not in _RO_IP_OBJECTS:
                return "ip only allows addr/address/route/link/neigh"
            rest = args[idx + 1:]
            if rest:
                if any(tok in _RO_IP_MUTATING for tok in rest):
                    return "mutating ip subcommand forbidden"
                if not (args[idx] == "route" and rest[0] == "get") and rest[0] not in ("show", "list", "dev"):
                    return "ip subcommand must be show/list/dev (or route get)"
        elif prog == "ifconfig":
            if len(args) > 1 or (len(args) == 1 and args[0] not in ("-a", "-s") and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:@-]*", args[0])):
                return "ifconfig only allows bare or single interface read"
        elif prog == "hostname":
            if any(a not in _RO_HOSTNAME_FLAGS for a in args):
                return "hostname only allows read-only flags"
        elif prog == "find":
            if any(re.match(r"^-(?:exec|execdir|ok|okdir|delete|fls|fprint|fprint0|fprintf)(?:$|=)", a, re.I) for a in args):
                return "find mutating/exec option forbidden"
        elif prog == "curl":
            if args not in (["-V"], ["--version"]):
                return "curl only allows -V/--version"
        elif prog in ("nghttp", "h2load"):
            if args != ["--version"]:
                return "%s only allows --version" % prog
        elif prog == "openssl":
            if not args:
                return "openssl requires subcommand"
            if args[0] == "version":
                if any(a not in _RO_OPENSSL_VER_FLAGS for a in args[1:]):
                    return "openssl version flag not allowed"
            elif args[0] == "x509":
                noout = False
                i = 1
                while i < len(args):
                    arg = args[i]
                    if arg in _RO_OPENSSL_X509_FLAGS:
                        noout = noout or arg == "-noout"
                    elif arg in _RO_OPENSSL_X509_VALUES and i + 1 < len(args):
                        i += 1
                    else:
                        allowed = sorted(_RO_OPENSSL_X509_FLAGS | _RO_OPENSSL_X509_VALUES)
                        return f"openssl x509 argument {i}: received {arg!r}. Allowed options: {', '.join(allowed)}"
                    i += 1
                if not noout:
                    return "openssl x509 requires -noout"
            else:
                return "openssl only allows version or x509 -noout"
    return None


_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_SRC_HEX64_RE = re.compile(r"^src:[a-f0-9]{64}$")
_SERVICE_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]*$")


def _service_ready_for_dispatch(reading: dict[str, Any]) -> bool:
    """Return whether a service reading satisfies dispatch readiness without rewriting raw probe facts."""
    if not isinstance(reading, dict) or reading.get("registered") is False:
        return False
    binding = reading.get("binding_sha256")
    if not isinstance(binding, str) or not _HEX64_RE.fullmatch(binding):
        return False
    if reading.get("provisioned_in_task") is True:
        if reading.get("ok") is not None or reading.get("available") is not None:
            return False
        upstream = reading.get("upstream")
        if (not isinstance(upstream, dict) or upstream.get("registered") is False
                or upstream.get("provisioned_in_task") is True):
            return False
        if "name" in reading and upstream.get("name") == reading.get("name"):
            return False
        up_binding = upstream.get("binding_sha256")
        return (upstream.get("ok") is True and upstream.get("available") is True
                and isinstance(up_binding, str) and bool(_HEX64_RE.fullmatch(up_binding)))
    if reading.get("ok") is True and reading.get("available") is True:
        return True
    if reading.get("ok") is False and reading.get("available") is False:
        rejection = reading.get("client_rejection")
        if not isinstance(rejection, dict):
            return False
        resp_sha = rejection.get("response_sha256")
        source = rejection.get("source")
        apps = rejection.get("applications")
        if (not isinstance(resp_sha, str) or not _HEX64_RE.fullmatch(resp_sha)
                or ("response_sha256" in reading and reading.get("response_sha256") != resp_sha)
                or not isinstance(source, str) or not _SRC_HEX64_RE.fullmatch(source)
                or not isinstance(apps, list) or not apps
                or any(not isinstance(p, str) or not _SERVICE_NAME_RE.fullmatch(p) for p in apps)
                or len(set(apps)) != len(apps)):
            return False
        return True
    return False


class ToolError(RuntimeError):
    def __init__(self, message: str, *, extra: dict[str, Any] | None = None):
        super().__init__(message)
        self.extra = extra or {}


class DeviceAuthenticationRefused(ToolError):
    pass


class ProbeTarget(NamedTuple):
    """What a probe_show request names: a device, or a bed host. A host outside framework.BED_HOST_ORDER has no
    index."""
    kind: str                 # "device" or "host"
    index: int | None
    host: str | None


def _target_at(device_count: int, index: int) -> str:
    seats = framework.host_seats(device_count)
    if index < device_count:
        return f"device {index}"
    return f"bed host {seats[index]!r}" if index in seats else "no target"


def probe_target(device_count: int, index: int | None, host: Any) -> ProbeTarget:
    """The target of a probe_show request on a bed with this many devices.

    The devices keep the indexes 0 to device_count - 1 and the hosts of framework.BED_HOST_ORDER follow them, so an
    index means one thing on a given bed; a host name means the same on every bed. A request that gives both must
    name the same target: that is what catches a seat registered by number for a bed with another number of devices
    (with three devices index 3 is clientc, with two it is clientd), which would otherwise read another host than
    the one named. Only the fixed order is known here: whether the conf declares the host is checked once the
    caller holds the lease (framework.host_probe)."""
    seats = framework.host_seats(device_count)
    if host is None:
        wanted = 0 if index is None else index
        if wanted < device_count:
            return ProbeTarget("device", wanted, None)
        if wanted in seats:
            return ProbeTarget("host", wanted, seats[wanted])
        allowed = ([f"0-{device_count - 1} (devices)"] if device_count else []) + \
                  [f"{device_count}-{device_count + len(seats) - 1} (bed hosts)"]
        raise ToolError(f"device_index {wanted} is not a target of this bed; allowed: {' or '.join(allowed)}")
    if not isinstance(host, str):
        raise ToolError(f"host must be a string, the name of a bed host; received a {type(host).__name__}")
    seat = next((i for i, name in seats.items() if name == host), None)
    if index is not None and index != seat:
        if seat is None:
            raise ToolError(f"device_index {index} cannot go with host {host!r}: this host is not one of "
                            f"{', '.join(framework.BED_HOST_ORDER)}, so it has no device_index; "
                            f"allowed: host {host!r} alone")
        raise ToolError(f"device_index {index} and host {host!r} name different targets: on this bed (device_count "
                        f"{device_count}) host {host!r} is device_index {seat} and device_index {index} is "
                        f"{_target_at(device_count, index)}; allowed: device_index {seat} with host {host!r}, "
                        f"or either one alone")
    return ProbeTarget("host", seat, host)


# The tools that start a runner and share the request protocol, with the argument that carries their bytes.
SUBMIT_TOOLS = {"case_submit": "xlsx_b64", "build_install": "install_b64"}
# The request journal's module of an install task (a workbook's is its staging module).
INSTALL_MODULE = "install"
INSTALL_SCHEMA = "bed-install@1"


def mysql_safe_build(raw: str) -> str:
    """Matches InfoTest bed.mysql_safe_build: full device-reported version -> execution build name."""
    s = _MYSQL_UNSAFE_RE.sub("_", str(raw or "")).strip("_")
    if s and s[0].isdigit():
        s = "b_" + s
    return s


LEASE_PROPS = {
    "lease_id": {"type": "string", "description": "lease_id returned by lease_acquire."},
    "token": {"type": "integer", "description": "Fencing token returned by lease_acquire."},
}


def _schema(props: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": required,
            "additionalProperties": False}


TOOL_SPECS: list[dict[str, Any]] = [
    {"name": "lease_acquire", "scope": "jumphost:run", "read_only": False,
     "description": "Lease the test bed for yourself. Returns lease_id and a fencing token that "
                    "every device-touching tool needs. Leases expire after the configured TTL; "
                    "call lease_heartbeat while working and lease_release when done.",
     "input_schema": _schema({}, [])},
    {"name": "lease_heartbeat", "scope": "jumphost:run", "read_only": False,
     "description": "Extend your bed lease.", "input_schema": _schema(LEASE_PROPS, ["lease_id", "token"])},
    {"name": "lease_release", "scope": "jumphost:run", "read_only": False,
     "description": "Release your bed lease.", "input_schema": _schema(LEASE_PROPS, ["lease_id", "token"])},
    {"name": "lease_status", "scope": "jumphost:run", "read_only": True,
     "description": "Who holds the bed lease and whether a run is in progress.",
     "input_schema": _schema({}, [])},
    {"name": "env_prepare", "scope": "jumphost:run", "read_only": True,
     "description": "With services_only, read only the named registered services under the lease. This does not check job readiness. "
                    "Check the bed before running cases: framework files present, framework conf "
                    "readable, devices reachable, the device's own build matches the gateway's "
                    "bundle build, and destructive-command rules available. "
                    "rules_identity is the sha256 of the rules file the gateway checks workbooks with, plus the id, "
                    "schema and version that file declares; it is absent when the file cannot be read. "
                    "device_count is how many devices the framework conf lists (APV_0 .. "
                    "APV_<device_count-1>); a case can only use those. conf.device_ips gives "
                    "their management IPs in conf order (conf.device_names their names when the "
                    "conf names them); conf.hosts lists the bed hosts the conf [env] section declares, each as "
                    "{name, device_index}, where device_index is the index probe_show reads that host at (the "
                    "first host follows the last device) and is absent for a host outside the fixed order; the "
                    "conf field is absent when the conf cannot be read. device_builds has one row per device "
                    "read: device_index, build and, when the conf names the device, device_name. "
                    "Pass device_build (the build your cases were compiled for): a different build "
                    "is refused; without it the result says build_checked=false. "
                    "Read-only; needs your lease.",
     "input_schema": _schema({**LEASE_PROPS,
                              "services_only": {"type": "boolean"},
                              "services": {"type": "array", "uniqueItems": True,
                                           "items": {"type": "string", "pattern": "^[a-z][a-z0-9_.-]*$"}},
                              "device_build": {"type": "string", "description": "Build the "
                                               "cases were compiled for; must equal this bed's."}},
                             ["lease_id", "token"])},
    {"name": "case_submit", "scope": "jumphost:run", "read_only": False,
     "description": "Run a frozen, checked workbook on the leased bed. Pair request_id with dispatch_sequence and sequence_scope. "
                    "The issuer checks its own deadline before sending. Legacy not_after is recorded but ignored. Same request_id "
                    "is refused without another launch; conflicts refuse "
                    "at admission. Recorded replies have request_record=recorded, request_id, journal_id, "
                    "journal_since and subject; collected history has request_record=collected. Refusals "
                    "carry stage and reached_device. Interrupted recovery may return state=not_started "
                    "without a task_id. Successful launch returns task_id, submit_autoid and module. "
                    "Poll case_status then case_results; never resubmit an uncertain dispatch.",
     "input_schema": _schema({**LEASE_PROPS,
                              "request_id": {"type": "string", "maxLength": 128, "pattern": "^[A-Za-z0-9:._-]+$", "description": "Unique dispatch attempt; never reuse. Pair with a signed dispatch_sequence and sequence_scope."},
            "not_after": {"type": "string", "description": "Legacy record only; ignored for every decision."},
            "dispatch_sequence": {"type": "integer", "minimum": 1, "maximum": 9007199254740991},
            "sequence_scope": {"type": "string", "minLength": 1, "maxLength": 128},
            "xlsx_b64": {"type": "string", "description": "Workbook bytes, base64."},
                              "module": {"type": "string", "description": "Staging module; defaults to the gateway's configured module."}},
                             ["lease_id", "token", "xlsx_b64"])},
    {"name": "build_install", "scope": "jumphost:run", "read_only": False,
     "description": "Install a build on every device of the leased bed with the framework's own upgrade cases "
                    "(InfoTest smoke_test/system/upgrade, one case per conf device, run with test_build set to the "
                    "image): a device that already shows the target version is skipped; otherwise the case fetches "
                    "the image to the bed's file server if missing, updates the device, waits for its reboot and "
                    "checks show version. install_b64 is base64 of a JSON request {schema: 'bed-install@1', build, "
                    "image, attempt?}; attempt (1-1000) marks another try of the same build; image is the build repository's image file name (letters, digits and . _ -, ending .click "
                    "or .array) and must name build the way the upgrade case derives it (text after the first '-' up "
                    "to the last '.', '_' read as '.'). Request protocol, refusals and recovery are exactly "
                    "case_submit's. Successful launch returns task_id, case_ids, image and target_version; poll "
                    "case_status then case_results, which report each device's upgrade case like a workbook case.",
     "input_schema": _schema({**LEASE_PROPS,
                              "request_id": {"type": "string", "maxLength": 128, "pattern": "^[A-Za-z0-9:._-]+$", "description": "Unique dispatch attempt; never reuse. Pair with a signed dispatch_sequence and sequence_scope."},
                              "not_after": {"type": "string", "description": "Legacy record only; ignored for every decision."},
                              "dispatch_sequence": {"type": "integer", "minimum": 1, "maximum": 9007199254740991},
                              "sequence_scope": {"type": "string", "minLength": 1, "maxLength": 128},
                              "install_b64": {"type": "string", "description": "Install request bytes (JSON), base64."}},
                             ["lease_id", "token", "install_b64"])},
    {"name":"case_request","scope":"jumphost:run","read_only":True,
     "description":"Read request_id without a lease or device operation. Every answer includes found, "
                   "gateway_time, gc_before, journal_id, journal_since and resolved subject. Before dispatch "
                   "freeze journal_id and subject; not found proves non-execution only for the same journal_id "
                   "and submit subject. Timestamps are recording only; absence never proves non-execution. "
                   "Found answers include state/stage/reached_device; pending contact is null and must be polled. "
                   "task_id appears only after confirmed runner start.",
     "input_schema":_schema({"request_id":{"type":"string"},"sequence_scope":{"type":"string"}},["request_id"])},
    {"name": "case_status", "scope": "jumphost:run", "read_only": True,
     "description": "State of a submitted run (running/done/lost) with its full log "
                    "(log_error is set if the log cannot be read). "
                    "When state=running, lease_expired reports whether the bed lease has expired while the runner is still alive (runners are not auto-killed on lease expiry). "
                    "lost means the runner died without recording an end (gateway restart, OOM, "
                    "operator kill); nothing more will come from that run.",
     "input_schema": _schema({"task_id": {"type": "string"}}, ["task_id"])},
    {"name": "case_cancel", "scope": "jumphost:run", "read_only": False,
     "description": "Explicitly stop a running task that you submitted, recording who cancelled it and when. "
                    "Finished cases retain their verbatim results and logs; unfinished cases are marked 未执行 in case_results.",
     "input_schema": _schema({"task_id": {"type": "string"},
                              "reason": {"type": "string", "description": "Optional cancellation reason."}},
                             ["task_id"])},
    {"name": "case_results", "scope": "jumphost:run", "read_only": True,
     "description": "Per-case results, owned logs and sessions for this task_id only; echoes request_id. "
                    "ownership=staging_directory means a unique delivery directory was verified, not a time "
                    "window. ownership=none and ownership_reason disclose legacy_layout, no_report or "
                    "ambiguous_reports; early channels disclose not_determined_runner_lost or "
                    "not_determined_not_completed. Inspect this dispatch evidence rather than repeatedly reading. "
                    "Missing or overwritten database rows remain missing, never borrowed from another run. "
                    "channel identifies ready, result_conflict, missing_after_done, runner_error, "
                    "incomplete_logs, query_error, not_completed or runner_lost. "
                    "rc is the process exit code and does not itself establish a case verdict.",
     "input_schema": _schema({"task_id": {"type": "string"}}, ["task_id"])},
    {"name": "probe_show", "scope": "jumphost:run", "read_only": True,
     "description": "Run one read-only command on a device or on a bed host and return its output. "
                    "Pick the target with device_index, with host, or with both; both must name the same "
                    "target, otherwise the call is refused and nothing is sent. "
                    "device_index (default 0) numbers the devices of the framework conf from 0, and the bed "
                    "hosts follow the last device in this fixed order: clientc, clientd, cliente, routera, "
                    "routerb, server213, server231, server232. A device keeps its index whatever the hosts "
                    "are, and the first host's index is the number of devices: with 2 devices clientc is 2 "
                    "and server232 is 9, with 3 devices clientc is 3 and server232 is 10. host names a bed "
                    "host and does not depend on the number of devices: one of those eight names, or another "
                    "name that the [env] section of the framework conf declares (such a host has no "
                    "device_index, so give host alone). env_prepare lists the declared hosts with their "
                    "indexes in conf.hosts. The answer says what was read: device_index (none for a host outside "
                    "the eight), host for a bed host, device_name for a device the conf names. "
                    "A device (an index below the number of devices): one line starting with show or get; "
                    "arguments use letters, digits, spaces and _ . , : / @ % + = * \" ' - "
                    "only (no pipes, ';', '&', '$', backticks, redirection or control characters). "
                    "When the device refuses a show command at its current CLI level (it answers only "
                    "with a caret) and the framework carries its engineer-mode helper, the gateway "
                    "repeats the command in engineer mode, then in config mode, and names the mode "
                    "that answered in note. "
                    "A bed host: one read-only Linux line from a fixed list of reading "
                    "programs (cat, grep, ls, ss, ip addr show, ...), "
                    "joined only by pipes, ';' and '&&'; no redirection except 2>&1, no substitution, "
                    "no options that write or act on the host. truncated=true means the output may be incomplete. "
                    "Needs your lease.",
     "input_schema": _schema({**LEASE_PROPS,
                              "command": {"type": "string"},
                              "device_index": {"type": "integer", "minimum": 0,
                                               "description": "Target number, default 0: devices are 0, 1, ... and "
                                                              "the bed hosts follow the last device in the fixed "
                                                              "order of the tool description. With host given, it "
                                                              "must be that host's index."},
                              "host": {"type": "string",
                                       "description": "Name of a bed host: clientc, clientd, cliente, routera, "
                                                      "routerb, server213, server231, server232, or another name "
                                                      "the [env] section of the framework conf declares. It does "
                                                      "not depend on the number of devices. With device_index "
                                                      "given, it must be that index's host (3 devices: host "
                                                      "clientc is device_index 3)."}},
                             ["lease_id", "token", "command"])},
    {"name": "bed_topology", "scope": "jumphost:run", "read_only": True,
     "description": "Network facts of this bed (network_topology.json, InfoTest layout): every "
                    "bed host's interfaces from the jumphost, device interfaces from a read-only "
                    "'show ip address', the L2 domains the jumphost sits in. Compile-time checks "
                    "(reachability, VIP and trigger-host choice, real-server addresses) read it. "
                    "services lists the bed's standing services from the gateway config "
                    "({host, ip, proto, port, note}; proto is " + "/".join(SERVICE_PROTOS) + "; empty when "
                    "none are configured). observation.interfaces_sha256 binds all probed interfaces, "
                    "including management addresses. Cached for this lease; refresh=true re-probes. Needs "
                    "your lease.",
     "input_schema": _schema({**LEASE_PROPS, "refresh": {"type": "boolean"}},
                             ["lease_id", "token"])},
    {"name": "init_device", "scope": "jumphost:admin", "read_only": False,
     "description": "Wipe and re-baseline devices over the serial console. Two steps: step=prepare "
                    "returns the exact plan (including, for each tty, the gateway user's cu processes "
                    "currently holding it, pid and cmdline) and a one-time confirmation code; show the "
                    "plan to the user, and only after they approve call step=confirm with that code. "
                    "Prepare can only see cu processes belonging to the gateway's own user, cannot read "
                    "device configuration mode (nothing is sent to the device), and confirming allows "
                    "'conf ter force' if the device answers that somebody else is in configuration mode. "
                    "Confirm stops only processes listed in that prepare plan (matching pid and cmdline); "
                    "if another process holds the line, that device stops and reports it without killing "
                    "the unlisted process. The code only binds confirm to that exact plan; the human "
                    "approval itself is enforced by the client's permission prompt for this tool, not by "
                    "the gateway. device_index picks one device; otherwise device_count (at least 1) takes "
                    "the first N; with neither, every device in the conf. Needs jumphost:admin and your lease.",
     "input_schema": _schema({**LEASE_PROPS,
                              "step": {"type": "string", "enum": ["prepare", "confirm"]},
                              "device_index": {"type": "integer", "minimum": 0},
                              "device_count": {"type": "integer", "minimum": 1},
                              "confirmation": {"type": "string"}},
                             ["lease_id", "token", "step"])},
]


class Gateway:
    def __init__(self, cfg: GatewayConfig, auth: StaticSecretAuth | None = None,
                 *, service_authorization: Callable[..., Any] | None = None):
        self.cfg = cfg
        self.state = StateStore(cfg.state_dir, cfg.lease_ttl_s)
        self.auth = auth or StaticSecretAuth.from_config(cfg)
        self._service_authorization = service_authorization
        self._blocked_service_auth: set[str] = set()
        self._device_login_blocked = False
        self._progress = threading.local()
        self._grammar_lock = threading.Lock()
        self._grammar: tuple[tuple[int, int, int, int], dict[str, Any], dict[str, Any]] | None = None
        # The build env_prepare saw the devices report, by lease: the runner's --build (its result table) follows it.
        self._observed_builds: dict[str, str] = {}
        self._topology_lease: str | None = None
        self._recovery_lease: str | None = None
        self.audit_path = cfg.state_dir / "audit.log"
        self._audit = AuditChain(self.audit_path)
        self._audit_delivery_lock = threading.Lock()
        self.handlers: dict[str, Callable[[Caller, dict[str, Any]], dict[str, Any]]] = {
            "lease_acquire": self.lease_acquire, "lease_heartbeat": self.lease_heartbeat,
            "lease_release": self.lease_release, "lease_status": self.lease_status,
            "env_prepare": self.env_prepare, "case_submit": self.case_submit, "build_install": self.build_install,
            "case_request": self.case_request, "case_status": self.case_status, "case_cancel": self.case_cancel,
            "case_results": self.case_results,
            "probe_show": self.probe_show, "bed_topology": self.bed_topology,
            "init_device": self.init_device,
        }
        framework.reattach_watchdogs(self.cfg)

    # ── Common ────────────────────────────────────────────
    def audit(self, event: str, **fields: Any) -> bool:
        """Append a hash-chain event; expose whether AuditChain actually persisted it."""
        with self._audit_delivery_lock:
            previous = self._audit._prev  # AuditChain advances this only after a successful write.
            self._audit.append({'ts':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
                                'event':event,**fields})
            return self._audit._prev != previous

    def flush_request_audit(self):
        self.state.flush_request_events(lambda event:self.audit('request_state',**event))

    def call(self, caller: Caller, name: str, args: dict[str, Any]) -> dict[str, Any]:
        spec = next((s for s in TOOL_SPECS if s["name"] == name), None)
        if spec is None:
            return {"ok": False, "error": f"unknown tool {name!r}", "stage": "admission", "reached_device": False}
        if spec["scope"] not in caller.scopes or "jumphost:run" not in caller.scopes:
            return {"ok": False, "error": f"your token lacks the {spec['scope']} scope", "stage": "admission", "reached_device": False}
        if not isinstance(args, dict):
            return {"ok": False, "error": "arguments must be an object", "stage": "admission", "reached_device": False}
        if name in SUBMIT_TOOLS and any(field in args for field in ("request_id", "not_after", "dispatch_sequence", "sequence_scope")):
            result = self._request_submit(caller, args, name)
        else:
            result = self._invoke(caller, name, args)
        if name in SUBMIT_TOOLS and 'not_after' in args:
            result = {**result, 'not_after_ignored': True, 'not_after': args['not_after']}
        if name in SUBMIT_TOOLS or name == 'case_request':
            result.update(self.state.journal_identity(), subject=caller.subject)
        return result

    def _admission_refusal(self, caller, args, message, tool='case_submit'):
        reply = {'ok': False, 'error': message, 'stage': 'admission', 'reached_device': False}
        self.audit('tool_refused', tool=tool, subject=caller.subject,
                   request_id=args.get('request_id'), stage='admission', reached_device=False,
                   reason=reply['error'])
        return reply

    def _set_stage(self, stage):
        self._progress.stage = stage
        rid = getattr(self._progress, 'request_id', None)
        if rid:
            self.state.update_request(rid, stage=stage)

    def _invoke(self, caller, name, args):
        self._progress.request_id = args.get('request_id') if name in SUBMIT_TOOLS else None
        self._progress.stage, self._progress.reached = "admission", False
        try:
            result = self.handlers[name](caller, args)
        except (LeaseError, ToolError, gates.GateError, framework.FrameworkError, OSError, ValueError) as exc:
            if name in SUBMIT_TOOLS and args.get('request_id'):
                row, _, _ = self.state.request_snapshot(args['request_id'], caller.subject)
                if row and row['task_id']:
                    paths = framework.task_paths(self.cfg, row['task_id'])
                    if paths['start'].exists() or (paths['alive'].exists() and
                                                   not framework.runner_gone(self.cfg, row['task_id'])):
                        return {'ok': True, **self._task_receipt(self.state.task(row['task_id']))}
            stage, reached = self._progress.stage, self._progress.reached
            problems = getattr(exc, "problems", None)
            self.audit("tool_refused", tool=name, subject=caller.subject,
                       request_id=args.get("request_id"), stage=stage, reached_device=reached,
                       reason=str(exc))
            extra = getattr(exc, "extra", None)
            return {"ok": False, "error": str(exc), "stage": stage, "reached_device": reached,
                    **({"authentication_failed": True} if isinstance(exc, DeviceAuthenticationRefused) else {}),
                    **({'request_record': 'none'} if name in SUBMIT_TOOLS and not args.get('request_id') else {}),
                    **({"problems": problems} if problems else {}),
                    **(extra if extra else {})}
        finally:
            self._progress.request_id = None
        return {"ok": True, **({"request_record": "none"} if name in SUBMIT_TOOLS else {}), **result}

    def reconcile_request(self, rid, holder):
        row, _, _ = self.state.request_snapshot(rid,holder)
        if not row or row['state'] not in ('received','starting'):
            return row
        # Nonblocking: a live admission/launch owns this lock. Never turn its work into a refusal.
        path = self.state.request_lock_path(rid)
        fd = os.open(path,os.O_RDWR | os.O_CREAT,0o600)
        try:
            try:
                fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if row['task_id'] and framework.task_paths(self.cfg, row['task_id'])['start'].exists():
                    return self._recover_request_row(row)
                return row
            row, _, _ = self.state.request_snapshot(rid,holder)
            if row['state'] not in ('received','starting'):
                return row
            return self._recover_request_row(row)
        finally:
            os.close(fd)

    def _task_receipt(self, task):
        install = framework.is_install_staging(self.cfg, task['staging_dir'])
        staged = Path(task['staging_dir']) / (framework.INSTALL_REQUEST if install else 'case.xlsx')
        receipt = {'task_id':task['task_id'],'sha256':task['xlsx_sha256'],
                   'bytes':staged.stat().st_size,
                   'case_ids':task['case_ids'],'deliver_epoch':round(task['deliver_epoch'], 6),
                   'submit_autoid':task['autoid'],'module':task['module']}
        if install:
            request = framework.install_request(task['staging_dir'])
            image = str(request.get('image') or '')
            receipt.update(build=request.get('build'), image=image, target_version=framework.image_version(image))
        return receipt

    def _recover_request_row(self, row):
        paths = framework.task_paths(self.cfg,row['task_id']) if row['task_id'] else None
        if paths and paths['start'].exists():
            state,reached,reason = 'started',True,None
        elif paths and paths['alive'].exists() and not framework.runner_gone(self.cfg,row['task_id']):
            return row
        else:
            state,reached,reason = 'not_started',False,'gateway stopped before runner start; submit a new request_id'
        fields = dict(state=state,reached_device=int(reached),stage=row['stage'] if reached else 'interrupted')
        if not row['reply']:
            if reached:
                reply = {'ok':True,**self._task_receipt(self.state.task(row['task_id']))}
            else:
                reply = {'ok':True,'state':'not_started','stage':'interrupted','interrupted_stage':row['stage'],
                         'next_action':reason,'reached_device':False}
            reply.update(request_id=row['request_id'], request_record='recorded')
            fields['reply'] = json.dumps(reply)
        self.state.update_request(row['request_id'],**fields)
        self.flush_request_audit()
        return {**row,**fields,'reason':reason}

    def case_request(self, caller, args):
        rid = args.get('request_id')
        if not isinstance(rid,str) or not re.fullmatch(r'[A-Za-z0-9:._-]{1,128}',rid):
            raise ToolError('invalid request_id; supply the id from the submit receipt')
        self.reconcile_request(rid,caller.subject)
        row,now,floor = self.state.request_snapshot(rid,caller.subject)
        result = {'found':bool(row),'gateway_time':now,'gc_before':floor,'subject':caller.subject, 'sequence_floor':self.state.sequence_floor(caller.subject,args.get('sequence_scope',caller.subject))}
        if row:
            result.update(request_id=rid,state=row['state'],stage=row['stage'],
                          reached_device=(None if row['state'] in ('received','starting') else bool(row['reached_device'])),
                          xlsx_sha256=row['xlsx_sha256'] or None,received_at=row['received_at'],
                          not_after=row['not_after'], not_after_ignored=True, dispatch_sequence=row.get('dispatch_sequence'), sequence_scope=row.get('sequence_scope'))
            if row['reached_device'] and row['task_id']:
                result['task_id'] = row['task_id']
            if row['state'] in ('received','starting'):
                result['next_action'] = 'admission or runner launch is active; poll case_request with this request_id'
            elif row['state'] == 'not_started':
                result['reason'] = 'gateway stopped before runner start; submit a new request_id'
        return result

    def _request_submit(self, caller, args, tool='case_submit'):
        payload = SUBMIT_TOOLS[tool]
        try:
            rid = args.get('request_id')
            if 'request_id' not in args:
                raise ToolError('request_id is required with the dispatch sequence')
            if not isinstance(rid,str) or not re.fullmatch(r'[A-Za-z0-9:._-]{1,128}',rid):
                raise ToolError('request_id must contain 1 to 128 ASCII letters, digits or :._-')
            sequence = args.get('dispatch_sequence')
            scope = args.get('sequence_scope')
            if type(sequence) is not int or not 1 <= sequence <= 9007199254740991 or not isinstance(scope,str) or not 1 <= len(scope) <= 128:
                raise ToolError('dispatch_sequence and sequence_scope are required together with request_id')
            deadline = args.get('not_after')  # Preserve old bytes; never compare an external timestamp.
        except (ToolError,ValueError,binascii.Error) as exc:
            return self._admission_refusal(caller,args,str(exc),tool)
        module_error = None
        if tool == 'build_install':
            module = INSTALL_MODULE
        else:
            try:
                module = framework.safe(args.get('module') or self.cfg.default_module, 'module')
            except framework.FrameworkError as exc:
                module, module_error = None, str(exc)
        decode_error = None
        try:
            raw = base64.b64decode(str(args.get(payload) or ''),validate=True)
            digest = hashlib.sha256(raw).hexdigest()
        except (ValueError,binascii.Error):
            digest = ''  # No submitted bytes exist; never present this as their hash.
            decode_error = f'{payload} is not valid base64; fix the encoding and use a new request_id'
        with self.state.request_lock(rid):
            row, fresh = self.state.reserve_request(rid, caller.subject, digest, deadline, admission_error=decode_error or module_error, module=module, dispatch_sequence=sequence, sequence_scope=scope)
            if row.get('collected'):
                return {**self._admission_refusal(caller, args, 'request falls within collected history; inspect the original dispatch before using a new request_id', tool), 'request_record': 'collected', 'stage':'collected', 'reached_device':None}
            if row['holder'] != caller.subject or row['xlsx_sha256'] != digest or row['module'] != module:
                return self._admission_refusal(caller,args,
                    'request_id conflicts with an existing request; use a new request_id',tool)
            if not fresh:
                return {**self._admission_refusal(caller,args,'request_id already recorded; query case_request, never submit it again',tool), 'request_record':'recorded', 'replayed':True, 'request_id':rid, 'stage':'duplicate', 'reached_device':None if row['state'] in ('received','starting') else bool(row['reached_device'])}
            self.flush_request_audit()
            if row['reply']:
                reply = json.loads(row['reply'])
            elif decode_error:
                reply = {'ok':False,'error':decode_error,'stage':'admission','reached_device':False}
            else:
                reply = self._invoke(caller,tool,args)
            if not reply['ok'] and reply.get('stage') == 'admission':
                self.audit('tool_refused',tool=tool,subject=caller.subject,
                           request_id=rid,stage='admission',reached_device=False,
                           reason=reply['error'])
            reply.update(request_id=rid,request_record='recorded', dispatch_sequence=sequence, sequence_scope=scope, **({'not_after_ignored':True,'not_after':deadline} if 'not_after' in args else {}))
            marked = (reply['ok'] and reply.get('task_id') and
                      framework.task_paths(self.cfg,reply['task_id'])['start'].exists())
            state = ('started' if marked else 'starting') if reply['ok'] else 'rejected'
            self.state.update_request(rid,reply=json.dumps(reply),state=state,
                                      stage=reply.get('stage'),reached_device=int(bool(marked)))
            self.flush_request_audit()
            return reply

    def _lease(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        self._set_stage("lease")
        return self.state.check(caller.subject, str(args.get("lease_id") or ""), args.get("token"))

    def _runner_build(self, lease: dict[str, Any]) -> str:
        """The build the runner is started with: what env_prepare saw the devices report under this lease, else the
        configured build (a client that never ran env_prepare, or a gateway restarted in between)."""
        return self._observed_builds.get(lease["lease_id"], self.cfg.build)

    def _load_grammar(self) -> tuple[dict[str, Any], dict[str, Any]]:
        """Read hub.grammar_file (again when the file changed) and its identity: the sha256 of the bytes read and
        the id, schema and version the file declares. A missing, unreadable or non-JSON file is refused, not guessed."""
        path = self.cfg.grammar_file
        with self._grammar_lock:
            try:
                info = path.stat()
            except OSError:
                raise ToolError(f"rules file missing on the jumphost: {path} (publish the hub's "
                                "rule asset there before submitting)") from None
            # The identity is the hash of the content, so a replaced file must not be answered from the cache: a copy
            # of the same size with its times preserved keeps mtime and size, and changes inode and ctime.
            key = (info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size)
            if self._grammar is None or self._grammar[0] != key:
                try:
                    raw = path.read_bytes()
                except OSError:
                    raise ToolError(f"rules file unreadable on the jumphost: {path}") from None
                try:
                    data = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError) as exc:
                    raise ToolError(f"rules file is not valid JSON: {path} ({exc})") from None
                if not isinstance(data, dict):
                    raise ToolError(f"rules file must be a JSON object: {path}")
                identity = {
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    **{k: data[k] for k in ("id", "schema", "version")
                       if isinstance(data.get(k), (str, int, float)) and not isinstance(data.get(k), bool)
                       and data.get(k) != ""},
                }
                self._grammar = (key, data, identity)
            return self._grammar[1], dict(self._grammar[2])

    def grammar(self) -> dict[str, Any]:
        """Destructive-command grammar file local to the jumphost (hub.grammar_file), updated with hub rule assets and reloaded on change.
        Refuses test execution if missing or invalid JSON instead of guessing."""
        return self._load_grammar()[0]

    def rules_identity(self) -> dict[str, Any]:
        """The identity of the rules file the gateway checks with: sha256 of its bytes, plus the id, schema and
        version it declares. Refused like grammar() when the file cannot be read."""
        return self._load_grammar()[1]

    # ── Lease ─────────────────────────────────────────────
    def lease_acquire(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        lease = self.state.acquire(caller.subject)
        self.audit("lease_acquired", subject=caller.subject, lease_id=lease["lease_id"],
                   token=lease["token"], renewed=lease["renewed"])
        return lease

    def lease_heartbeat(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        return self.state.heartbeat(caller.subject, str(args.get("lease_id") or ""),
                                    args.get("token"))

    def lease_release(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        self.state.release(caller.subject, str(args.get("lease_id") or ""), args.get("token"))
        if args.get("lease_id") == self._recovery_lease:
            self._recovery_lease = None
        if args.get("lease_id") == self._topology_lease:
            self._topology_lease = None
        self._observed_builds.pop(str(args.get("lease_id") or ""), None)
        self.audit("lease_released", subject=caller.subject, lease_id=args.get("lease_id"))
        return {"released": True}

    def lease_status(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        status = self.state.status()
        if status.get("holder") != caller.subject:
            # Expose lease_id and fencing token only to the holder; others see only who holds it and time left
            status.pop("lease_id", None)
            status.pop("token", None)
        return status

    # ── Environment check ─────────────────────────────────
    def _check_device_login(self) -> None:
        if self._device_login_blocked or (self.cfg.pin_device_keys and (self.cfg.state_dir / 'device-login-refused').exists()):
            raise DeviceAuthenticationRefused("device authentication was refused; check the device section before restarting the gateway")

    def _device_probe(self, command: str, index: int) -> dict[str, Any]:
        self._check_device_login()
        reply = framework.probe(self.cfg, command, self.cfg.build, index)
        if reply.get("authentication_failed") is True:
            self._device_login_blocked = True
            if self.cfg.pin_device_keys:
                (self.cfg.state_dir / 'device-login-refused').touch(mode=0o600)
            self._observed_builds.clear()
            self._check_device_login()
        return reply

    def _read_one_service(self, name: str, registered: dict[str, dict[str, Any]],
                          cache: dict[str, dict[str, Any]], *, allow_provisioned: bool = True) -> dict[str, Any]:
        if name in cache:
            return copy.deepcopy(cache[name])
        service = registered.get(name)
        if service is None:
            reading: dict[str, Any] = {"name": name, "registered": False, "ok": False}
        elif not allow_provisioned and service.get("provisioned_in_task") is True:
            reading = {"name": name, "available": None, "ok": None}
        elif service.get("auth_ref") in self._blocked_service_auth:
            reading = {"name": name, "available": None, "ok": None}
        else:
            def read_upstream(upstream_name: str) -> dict[str, Any] | None:
                target = registered.get(upstream_name)
                if not valid_upstream_target(service, target):
                    return None
                return self._read_one_service(upstream_name, registered, cache, allow_provisioned=False)

            reading = read_service(
                service, self._service_authorization, cfg=self.cfg, device_probe=self._device_probe,
                upstream_reader=read_upstream if service.get("provisioned_in_task") is True else None,
            )
            if reading.get("authenticated") is False and "auth_ref" in service:
                self._blocked_service_auth.add(service["auth_ref"])
        cache[name] = copy.deepcopy(reading)
        return reading

    def _read_services(self, names: list[str]) -> list[dict[str, Any]]:
        registered = {s["name"]: s for s in self.cfg.bed_services if "name" in s}
        cache: dict[str, dict[str, Any]] = {}
        return [self._read_one_service(name, registered, cache) for name in names]

    def env_prepare(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        # Build the client compiled cases against: not ready if it differs from the device-reported build
        # (older clients omit it and are checked with a note). The installed build comes from the device itself
        # (changes after build_install); hub.build only selects which credential section the framework uses.
        resources = args.get("services", [])
        if (not isinstance(resources, list) or
                not all(isinstance(v, str) and re.fullmatch("[a-z][a-z0-9_.-]*", v) for v in resources)
                or len(set(resources)) != len(resources)):
            raise ToolError("services must be a list of distinct registered names")
        if type(args.get("services_only", False)) is not bool:
            raise ToolError("services_only must be boolean")
        if args.get("services_only"):
            if not resources or "device_build" in args:
                raise ToolError("services_only needs at least one service and no device_build")
            self._lease(caller, args)
            with self.state.bed_lock() as locked:
                if not locked:
                    raise ToolError("bed busy: a run is in progress")
                self._set_stage("precheck")
                return {"services": self._read_services(resources)}
        wanted = args.get("device_build")
        build_checked = wanted not in (None, "")
        if build_checked and not mysql_safe_build(str(wanted)):
            raise ToolError(f"device_build {str(wanted)!r} is not a build name")
        lease = self._lease(caller, args)
        self._recovery_lease = None
        who = framework.read_who()
        self._set_stage('precheck')
        checks: list[dict[str, Any]] = []

        def add(key: str, ok: bool, detail: str = "", **extra: Any) -> None:
            checks.append({"check": key, "ok": ok, "detail": detail, **extra})

        cfg = self.cfg
        add("framework_files", (cfg.apv_src / "lib" / "test_xlsx.py").is_file()
            and cfg.py38.is_file(), f"apv_src={cfg.apv_src.name}, py38={cfg.py38.name}")
        conf: dict[str, Any] | None = None
        names: list[str] = []
        try:
            parser = framework.read_conf(cfg)
            ips = framework.device_ips(parser)
            framework.device_credentials(parser, cfg.build, cfg.device_section)
            add("framework_conf", bool(ips), f"{len(ips)} device(s) in conf: "
                + ", ".join(f"APV_{i}" for i in range(len(ips))))
            # Hub result parsing maps executor log lines to APV_<i> by conf order: pass IPs in original conf order
            # without reordering or guessing; include device_names in the same order when [comm] marks is present, else omit.
            conf = {"device_ips": list(ips)}
            names = framework.device_names(parser)
            if names:
                conf["device_names"] = names
            hosts = framework.host_listing(parser, len(ips))
            if hosts:
                conf["hosts"] = hosts
        except framework.FrameworkError as exc:
            add("framework_conf", False, str(exc))
            ips = []
        for index, ip in enumerate(ips):
            add(f"device_{index}_reachable", framework.device_reachable(ip), f"tcp/22 on device {index}")
        grammar: dict[str, Any] = {}
        rules_id: dict[str, Any] | None = None
        try:
            # One read gives the rules and the identity of those same bytes.
            grammar, rules_id = self._load_grammar()
            gates.load_patterns(grammar)
            declared = ", ".join(f"{k}={rules_id[k]}" for k in ("sha256", "id", "schema", "version") if k in rules_id)
            add("destructive_rules", True, f"from the server bundle ({declared})")
        except Exception as exc:  # noqa: BLE001
            add("destructive_rules", False, str(exc))
        probe_spec = (grammar.get("bed_probes") or {}).get("build") or {}
        reported = None
        builds: list[dict[str, Any]] = []
        login_bindings: list[bool] = []
        self._observed_builds.pop(lease["lease_id"], None)
        if ips and probe_spec.get("cmd") and probe_spec.get("extract"):
            self._set_stage('bed_busy')
            with self.state.bed_lock() as locked:
                if not locked:
                    add("device_build", False, "bed busy (a run is in progress)")
                else:
                    self._set_stage("probe")
                    for index in range(len(ips)):
                        out = self._device_probe(str(probe_spec["cmd"]), index)
                        self._progress.reached |= bool(out.get("reached_device"))
                        probe_extra = {
                            k: out[k] for k in ("truncated", "syntax_error", "note", "error", "output", "raw_output",
                                                "raw_output_encoding", "raw_output_base64", "tried_addresses",
                                                "address_used", "observed_serial", "expected_serial",
                                                "serial_check", "serial_verified")
                            if k in out
                        }
                        if (out.get("error") or out.get("truncated") or out.get("syntax_error")
                                or out.get("reached_device") is False):
                            builds.append({"device_index": index, "build": None,
                                           **({"device_name": names[index]} if index < len(names) else {})})
                            parts = [str(out[k]) for k in ("error", "note") if out.get(k)]
                            if out.get("syntax_error"):
                                parts.append("device reported syntax error")
                            if out.get("reached_device") is False:
                                parts.append("device was not reached")
                            detail = "; ".join(parts) or (
                                "device probe output truncated" if out.get("truncated") else "device probe failed")
                            add("device_build", False, detail, **probe_extra)
                            break
                        match = re.search(str(probe_spec["extract"]), out.get("output") or "")
                        if cfg.recovery and match and (out.get("reached_device") is not True or
                                re.compile(str(probe_spec["extract"])).search(out.get("output") or "", match.end())):
                            match = None
                        if match is None:
                            builds.append({"device_index": index, "build": None,
                                           **({"device_name": names[index]} if index < len(names) else {})})
                            add("device_build", False,
                                out.get("note") or "build not found in output", **probe_extra)
                            break
                        observed = mysql_safe_build(match.group(1).strip())
                        builds.append({"device_index": index, "build": observed,
                                       **({"device_name": names[index]} if index < len(names) else {})})
                        family = framework.credential_sections(parser, observed) == [
                            framework.device_section(parser, cfg.build, cfg.device_section)
                        ]
                        login_bindings.append(family)
                        asked = not build_checked or mysql_safe_build(str(wanted)) == observed
                        same_build = observed == builds[0]["build"]
                        add("device_build", family and asked and same_build,
                            f"device {index} reports {observed}"
                            + ("" if family else f", which the framework logs into with other credentials than the "
                               f"gateway's {cfg.build}")
                            + ("" if asked else f", not the client's {mysql_safe_build(str(wanted))}")
                            + ("" if same_build else f", unlike device 0's {builds[0]['build']}"),
                            **probe_extra)
                    if len(builds) == len(ips) and all(b["build"] and b["build"] == builds[0]["build"] for b in builds):
                        reported = builds[0]["build"]
                        if reported and all(c["ok"] for c in checks if c["check"] == "device_build"):
                            # The runner names its result table after the build the devices run.
                            self._observed_builds[lease["lease_id"]] = reported
        else:
            add("device_build", False, "no bed_probes.build in the bundle grammar")
        readings: list[dict[str, Any]] = []
        if resources:
            with self.state.bed_lock() as locked:
                if not locked:
                    raise ToolError("bed busy: a run is in progress")
                readings = self._read_services(resources)
            for reading in readings:
                add("service", _service_ready_for_dispatch(reading), reading["name"])
        out = {"ready": all(c["ok"] for c in checks), "checks": checks, "device_builds": builds,
               **({"services": readings} if resources else {}),
               "build_checked": build_checked, "device_count": len(ips),
               **({"device_build": reported} if reported else {}),
               "who": who,
               "stage":self._progress.stage,"reached_device":self._progress.reached}
        # Omit conf when unreadable: an empty array would masquerade as "read successfully, zero devices"
        if conf is not None:
            out["conf"] = conf
        # Likewise no rules_identity when the rules file cannot be read: absent is not an empty identity.
        if rules_id is not None:
            out["rules_identity"] = rules_id
        if cfg.recovery:
            goal = mysql_safe_build(cfg.recovery.image.rsplit(".", 1)[0])
            actual = tuple(row["build"] for row in builds)
            pending = [i for i, b in enumerate(actual) if b is not None and b != goal]
            bound = (not build_checked and len(ips) == len(actual) == len(login_bindings)
                     and all(login_bindings) and actual == cfg.recovery.builds
                     and goal in actual and bool(pending)
                     and not self.state.has_task_digest(INSTALL_MODULE, cfg.recovery.request_sha256)
                     and all(c["ok"] for c in checks if c["check"] != "device_build"))
            if bound:
                _, inventory = framework.upgrade_inventory(cfg)
                bound = all(c["ok"] for c in inventory)
            out["recovery"] = {"ready": bound, "pending": pending, "target": goal,
                               "request_sha256": cfg.recovery.request_sha256}
            if bound:
                self._recovery_lease = lease["lease_id"]
        return out

    # ── Test execution ────────────────────────────────────
    def case_submit(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        self._check_device_login()
        if self.cfg.recovery:
            raise ToolError("this gateway only accepts the registered installation recovery")
        try:
            data = base64.b64decode(str(args.get("xlsx_b64") or ""), validate=True)
        except (binascii.Error, ValueError):
            raise ToolError("xlsx_b64 is not valid base64") from None
        module = framework.safe(args.get("module") or self.cfg.default_module, "module")
        lease = self._lease(caller, args)
        self._set_stage("precheck")
        frozen = gates.freeze(data, framework_root=self.cfg.apv_src)
        if frozen.managed_execution is not None and not args.get("request_id"):
            raise ToolError("managed execution requires request_id")
        parser = framework.read_conf(self.cfg)
        framework.device_section(parser, self.cfg.build, self.cfg.device_section)
        device_count = len(framework.device_ips(parser))
        gates.check(frozen, grammar=self.grammar(), device_count=device_count)
        submit = framework.safe(frozen.autoids[0], "autoid")
        self._set_stage("bed_busy")
        fd = self.state.try_bed_lock()
        if fd is None:
            raise ToolError("bed busy: another run or device operation is in progress")
        try:
            # Freezing and loading rules can take tens of seconds: abort if the lease expired or changed hands meanwhile
            self._check_device_login()
            lease = self._lease(caller, args)
            self._set_stage("staging")
            task_id = f"cex_{random_secrets.token_hex(16)}"
            staged = framework.stage_case(self.cfg, module, submit, frozen.data, frozen.sha256, task_id)
            deliver_epoch = time.time()
            build = self._runner_build(lease)
            self.state.record_task(
                task_id=task_id, lease_id=lease["lease_id"], token=lease["token"],
                holder=caller.subject, module=module, autoid=submit, build=build,
                case_ids=list(frozen.autoids), xlsx_sha256=frozen.sha256,
                managed_execution=frozen.managed_execution,
                staging_dir=staged["staging_dir"], deliver_epoch=deliver_epoch,
                created_at=time.time(), request_id=args.get("request_id"))
            if args.get('request_id'):
                self.flush_request_audit()
            self._set_stage("launch")
            framework.write_stall_meta(
                self.cfg, task_id, staged["staging_dir"], list(frozen.autoids),
                frozen.max_declared_step_s, frozen.case_steps,
            )
            framework.launch_run(self.cfg, task_id, module, submit, build, fd)
        finally:
            os.close(fd)
        self.audit("case_submitted", subject=caller.subject, task_id=task_id,
                   sha256=frozen.sha256, cases=len(frozen.autoids))
        return {"task_id": task_id, "sha256": frozen.sha256, "bytes": frozen.size,
                "case_ids": list(frozen.autoids), "deliver_epoch": round(deliver_epoch, 6),
                "submit_autoid": submit, "module": module}

    def build_install(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        self._check_device_login()
        try:
            data = base64.b64decode(str(args.get("install_b64") or ""), validate=True)
            request = json.loads(data.decode("utf-8"))
        except (binascii.Error, ValueError, UnicodeDecodeError):
            raise ToolError("install_b64 is not base64 of a UTF-8 JSON request") from None
        if not isinstance(request, dict) or request.get("schema") != INSTALL_SCHEMA \
                or not {"schema", "build", "image"} <= set(request) <= {"schema", "build", "image", "attempt"}:
            raise ToolError(f"the install request is {{schema: '{INSTALL_SCHEMA}', build, image}} and an optional attempt")
        # The issuer dispatches the same bytes once; another try of the same build is a new request with its attempt.
        attempt = request.get("attempt")
        if attempt is not None and (type(attempt) is not int or not 1 <= attempt <= 1000):
            raise ToolError("attempt is which try this is: a whole number from 1 to 1000")
        build = framework.safe(request["build"], "build")
        image = str(request["image"])
        target = framework.image_version(image)
        if target is None:
            raise ToolError("image must be an image file name of letters, digits and . _ - ending .click or .array, "
                            "with a '-' before the build it carries")
        if target != build.replace("_", "."):
            raise ToolError(f"image {image} installs {target} (as the upgrade case reads it), not build {build}")
        digest = hashlib.sha256(data).hexdigest()
        lease = self._lease(caller, args)
        who = framework.read_who()
        self._set_stage("precheck")
        recovery = self.cfg.recovery
        if recovery and (attempt is None or attempt < 2 or image != recovery.image
                         or digest != recovery.request_sha256 or lease["lease_id"] != self._recovery_lease):
            raise ToolError("installation recovery does not match the request and current lease observations")
        cases, checks = framework.upgrade_inventory(self.cfg)
        problems = [check["error"] for check in checks if not check["ok"]]
        if problems:
            raise framework.FrameworkError("; ".join(problems))
        stage = framework.stage_request(self.cfg, image)
        self._set_stage("bed_busy")
        fd = self.state.try_bed_lock()
        if fd is None:
            raise ToolError("bed busy: another run or device operation is in progress")
        try:
            self._check_device_login()
            lease = self._lease(caller, args)
            if recovery:
                if self._recovery_lease != lease["lease_id"] or self.state.has_task_digest(INSTALL_MODULE, digest):
                    raise ToolError("installation recovery observations are no longer current")
                self._recovery_lease = None
            self._set_stage("staging")
            task_id = f"cex_{random_secrets.token_hex(16)}"
            staged = framework.stage_install(self.cfg, task_id, data, digest, cases)
            deliver_epoch = time.time()
            case_ids = [case for case, _ in cases]
            runner_build = mysql_safe_build(recovery.image.rsplit(".", 1)[0]) if recovery else self._runner_build(lease)
            self.state.record_task(
                task_id=task_id, lease_id=lease["lease_id"], token=lease["token"],
                holder=caller.subject, module=INSTALL_MODULE, autoid=case_ids[0], build=runner_build,
                case_ids=case_ids, xlsx_sha256=digest, staging_dir=staged["staging_dir"],
                deliver_epoch=deliver_epoch, created_at=time.time(), request_id=args.get("request_id"))
            if args.get('request_id'):
                self.flush_request_audit()
            self._set_stage("launch")
            framework.launch_install(self.cfg, task_id, cases, image, runner_build, fd, stage)
        finally:
            os.close(fd)
        self.audit("build_install_submitted", subject=caller.subject, task_id=task_id, sha256=digest,
                   image=image, cases=len(case_ids))
        return {"task_id": task_id, "sha256": digest, "bytes": len(data), "case_ids": case_ids,
                "deliver_epoch": round(deliver_epoch, 6), "submit_autoid": case_ids[0], "module": INSTALL_MODULE,
                "build": build, "image": image, "target_version": target, "cases": staged["cases"],
                **({"attempt": attempt} if attempt is not None else {}),
                "who": who,
                "image_staging": ({"host": stage["host"], "dir": stage["dir"], "source": stage["source"]}
                                  if stage is not None else None)}

    def _own_task(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        task = self.state.task(str(args.get("task_id") or ""))
        if task is None or task["holder"] != caller.subject:
            raise ToolError("unknown task_id (or not yours)")
        rid = self.state.task_request(task['task_id'])
        if rid:
            self.reconcile_request(rid,caller.subject)
        return task

    def case_status(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        task = self._own_task(caller, args)
        status = framework.read_status(self.cfg, task["task_id"])
        out: dict[str, Any] = {
            "task_id": task["task_id"], "state": status.get("state", "unknown"),
            "rc": status.get("rc"), "log_tail": status.get("log_tail", ""),
            **({"log_error": status["log_error"]} if "log_error" in status else {}),
            **({"note": RUNNER_LOST} if status.get("state") == "lost" else {}),
        }
        if out["state"] == "running":
            lease_st = self.state.status()
            out["lease_expired"] = (not lease_st.get("leased")) or (lease_st.get("lease_id") != task["lease_id"])
        return out

    def case_cancel(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        task = self._own_task(caller, args)
        reason = str(args.get("reason") or "").strip()
        stop = framework.cancel_task(self.cfg, task, cancelled_by=caller.subject, reason=reason)
        self.audit("case_cancelled", subject=caller.subject, task_id=task["task_id"],
                   reason=reason, case_id=stop.get("case_id"), row=stop.get("row"))
        return {
            "task_id": task["task_id"],
            "cancelled": True,
            "cancelled_by": stop["cancelled_by"],
            "cancelled_at": stop["cancelled_at"],
            "stop": stop,
        }

    def case_results(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        task = self._own_task(caller, args)
        identity = {'task_id':task['task_id'],'request_id':self.state.task_request(task['task_id']),
                    'ownership':'none', 'complete':False, 'xlsx_sha256':task['xlsx_sha256'],
                    'submitted_at': datetime.fromtimestamp(round(task['deliver_epoch'], 6), timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')}
        status = framework.read_status(self.cfg, task["task_id"])
        if status.get("state") == "lost":
            return {**identity, "channel": "runner_lost", "state": "lost",
                    "ownership_reason": "not_determined_runner_lost",
                    "next_action": "Have the operator recover this task's runner and dispatch evidence before determining report ownership",
                    "rc": None, "explanation": RUNNER_LOST}
        if status.get("state") != "done":
            return {**identity, "channel": "not_completed",
                    "ownership_reason": "not_determined_not_completed",
                    "next_action": "Poll case_status for this task until done or lost, then read case_results",
                    "state": status.get("state", "unknown")}
        stop = framework.read_stop(self.cfg, task["task_id"])
        ownership = framework.delivery_report_lookup(self.cfg,task['staging_dir'])
        base = ownership['base']
        run_dir = base.relative_to(self.cfg.apv_src / 'report').parts[0] if base else None
        queried = (framework.query_results(self.cfg,task['build'],task['case_ids'],run_dir=run_dir,
                    report_path=base.relative_to(self.cfg.apv_src).as_posix()) if base else {'results':{}})
        logs = framework.delivery_logs(base) if base else {}
        cases = []
        results = queried.get("results") or {}
        conflicts = queried.get("conflicts") or {}
        duplicate_rows = queried.get("duplicate_rows") or {}
        query_ok = (base is not None) and ("error" not in queried)
        for case_id in task["case_ids"]:
            log = logs.get(case_id) or {}
            verdict = results.get(case_id)
            pre_stop_db = None
            if stop is not None and query_ok:
                log_text = log.get("log", "")
                has_log_err = bool(log.get("log_error") or log.get("error"))
                case_dir_exists = (base / framework.safe(case_id, "case_id")).is_dir()
                is_stopped_case = (stop.get("case_id") == case_id)
                has_end_marker = (case_id in logs and not has_log_err and f"end case: {case_id}" in log_text)
                if is_stopped_case and not has_end_marker:
                    if case_id in results and results[case_id] is not None:
                        pre_stop_db = results[case_id]
                    verdict = "没有得出结论"
                elif case_id not in results:
                    started = (
                        is_stopped_case
                        or (case_id in logs and not has_log_err and (f"begin case: {case_id}" in log_text or bool(log_text.strip())))
                    )
                    if started:
                        verdict = "没有得出结论"
                    elif has_log_err or case_dir_exists:
                        verdict = None
                    else:
                        verdict = "未执行"
            case = {"case_id": case_id, "result": verdict,
                    "log_stale": bool(log.get("stale")), "log": log.get("log", "")}
            if pre_stop_db is not None:
                case["pre_stop_db_result"] = pre_stop_db
            if case_id not in logs:
                case["log_missing"] = True
            if log.get("log_truncated") or log.get("truncated"):
                case["log_truncated"] = True
            if log.get("log_error") or log.get("error"):
                case["log_error"] = log.get("log_error") or log.get("error")
            if case_id in conflicts:
                case["result_rows"] = conflicts[case_id]
            elif case_id in duplicate_rows:
                case["result_rows"] = duplicate_rows[case_id]
            # Failure analysis needs what the device replied: attach this run's device and trigger-host sessions to every case, including passing ones
            if base is not None:
                case["sessions"] = framework.case_sessions(base, case_id)
                if task["module"] == INSTALL_MODULE and framework.is_install_staging(self.cfg, task["staging_dir"]):
                    timeouts = framework.install_read_timeouts(case["sessions"])
                    if timeouts:
                        case["read_timeouts"] = timeouts
            cases.append(case)
        rc = status.get("rc")
        rc_abnormal = (
            stop is not None
            or type(rc) is not int
            or rc not in (0, 1)
            or (rc == 1 and not any(str(c["result"]).upper() in ("FAIL", "未通过") for c in cases))
        )
        log_incomplete = any(
            not c["log"] or c["log_stale"] or c.get("log_missing")
            or c.get("log_truncated") or c.get("log_error")
            for c in cases
        )
        if "error" in queried:
            channel = "query_error"
        elif conflicts:
            channel = "result_conflict"
        elif stop is not None:
            channel = "runner_error"
        elif any(c["result"] is None for c in cases):
            channel = "missing_after_done"
        elif rc_abnormal:
            channel = "runner_error"
        elif log_incomplete:
            channel = "incomplete_logs"
        else:
            channel = "ready"
        complete = (stop is None and channel == 'ready' and base is not None and bool(cases)
                    and len(cases) == len(set(task['case_ids']))
                    and all(str(c['result']).upper() in ('PASS', 'FAIL', 'INCONCLUSIVE', 'NOT_RUN', '通过', '未通过', '没有得出结论', '未执行')
                            and c['log'] and not c['log_stale'] for c in cases))
        explanation = None
        if stop is not None:
            if stop.get("reason") == "stall":
                explanation = (
                    f"runner stopped by stall watchdog after {stop.get('silent_seconds')}s with no log/session "
                    f"progress (threshold {stop.get('max_declared_step_s')}s + {stop.get('margin_s')}s); "
                    f"case_id={stop.get('case_id')}, row={stop.get('row')}, phase={stop.get('phase')}, "
                    f"traceback={stop.get('traceback_path')}"
                )
            elif stop.get("reason") == "cancelled":
                explanation = (
                    f"runner cancelled by {stop.get('cancelled_by')} at {stop.get('cancelled_at')}"
                    + (f": {stop.get('note')}" if stop.get("note") else "")
                )
        return {**identity, "complete":bool(complete),
                "ownership":"staging_directory" if base is not None else "none", "ownership_reason":ownership['reason'], "channel": channel, "rc": rc,
                "xlsx_sha256": task["xlsx_sha256"], "cases": cases, "run_dir": run_dir,
                "submit_autoid": task["autoid"], "module": task["module"],
                "report_dir": (base.relative_to(self.cfg.apv_src).as_posix()
                               if base is not None else None),
                "ignored_rows": queried.get("ignored_rows", 0),
                **({"stop": stop} if stop is not None else {}),
                **({"explanation": explanation} if explanation is not None else {}),
                **({"conflicts": conflicts} if conflicts else {}),
                **({"duplicate_rows": duplicate_rows} if duplicate_rows else {}),
                **({"runner_log_tail": status.get("log_tail", "")} if rc_abnormal else {}),
                **({"runner_log_error": status["log_error"]} if "log_error" in status else {}),
                **({'next_action':'Inspect this dispatch log, collector layout and owned result-store rows; ask the operator to restore retained evidence or report an ownership capability gap before a new request_id'}
                   if channel != 'ready' else {}),
                **({"query_error": queried["error"]} if "error" in queried else {})}

    # ── Read-only probes ──────────────────────────────────
    def probe_show(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        command = str(args.get("command") or "")
        stripped = command.strip()
        given = args.get("device_index")
        try:
            index = None if given is None else int(given or 0)
        except (TypeError, ValueError):
            raise ToolError("device_index must be a non-negative integer") from None
        if index is not None and index < 0:
            raise ToolError("device_index must be a non-negative integer")
        # The conf decides what an index means: its devices keep their indexes, and the bed hosts follow them in a
        # fixed order. A device is never shadowed by a host, and a host line never reaches a device.
        try:
            parser = framework.read_conf(self.cfg)
            device_count = len(framework.device_ips(parser))
        except framework.FrameworkError:
            # Without the conf an index cannot be told apart. The lease is checked first, as for every other refusal
            # of this tool, so that a caller who does not hold it is told nothing about the bed.
            self._lease(caller, args)
            self._set_stage("probe")
            raise
        target = probe_target(device_count, index, args.get("host"))
        if target.kind == "device":
            if (_CONTROL_RE.search(command) or not _PROBE_RE.match(stripped)
                    or command.count('"') % 2 or command.count("'") % 2):
                raise ToolError("probe_show takes one read-only line starting with show/get "
                                "(arguments limited to letters, digits, spaces and _ . , : / @ % + = * \" ' -)")
        else:
            if _CONTROL_RE.search(command) or not stripped:
                raise ToolError("probe_show takes one non-empty read-only line")
            problem = _readonly_linux_problem(stripped)
            if problem is not None:
                raise ToolError(f"probe_show read-only Linux check refused command: {problem}")
        self._lease(caller, args)
        self._set_stage('bed_busy')
        with self.state.bed_lock(shared=(target.kind == "host")) as locked:
            if not locked:
                raise ToolError("bed busy: another run or device operation is in progress")
            self._set_stage('probe')
            # A bed host is read with the framework's own host credentials, not a device login, so a refused
            # device login does not block it.
            result = (self._device_probe(stripped, target.index) if target.kind == "device"
                      else framework.host_probe(self.cfg, stripped, target.host, target.index))
        self._set_stage("probe")
        self._progress.reached = bool(result.get("reached_device"))
        if "error" in result:
            extra = {k: result[k] for k in ("raw_output", "raw_output_encoding", "raw_output_base64",
                                            "output", "note", "truncated", "syntax_error", "stderr", "host",
                                            "tried_addresses", "address_used", "observed_serial",
                                            "expected_serial", "serial_check")
                     if k in result}
            raise ToolError(f"probe failed: {result['error']}", extra=extra)
        # The answer says which target was read, taken from the resolved target and not from what the agent echoed, so
        # that a caller can check it against the one it meant.
        answer = dict(result)
        if target.index is not None:
            answer["device_index"] = target.index
        if target.kind == "device":
            names = framework.device_names(parser)
            if target.index < len(names):
                answer["device_name"] = names[target.index]
        else:
            answer["host"] = target.host
        return answer

    def bed_topology(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        from . import bed

        lease = self._lease(caller, args)
        self._set_stage("probe")
        self._check_device_login()
        framework.device_section(framework.read_conf(self.cfg), self.cfg.build, self.cfg.device_section)
        cache = self.cfg.state_dir / "bed_topology.json"
        # Standing services come from gateway config, not the probe cache, so config edits apply on the next call
        services = {"services": [{k: v for k, v in item.items() if k not in ("auth_ref", "device_index", "tls_ca_sha256", "clear_data", "provisioned_in_task", "upstream")} for item in self.cfg.bed_services]}
        if not args.get("refresh") and self._topology_lease == lease["lease_id"]:
            try:
                return {**json.loads(cache.read_text(encoding="utf-8")), **services}
            except (OSError, ValueError):
                pass
        def topology_probe(index):
            self._set_stage('probe')
            result = self._device_probe('show ip address', index)
            self._progress.reached |= bool(result.get('reached_device'))
            return result
        self._set_stage('bed_busy')
        with self.state.bed_lock() as locked:
            if not locked:
                raise ToolError("bed busy: a run is in progress")
            self._set_stage('probe')
            self._topology_lease = None
            try:
                result = bed.collect(
                    self.cfg,
                    hosts=lambda hosts: framework.bed_hosts(self.cfg, hosts),
                    probe_show_ip=topology_probe,
                    reachable=framework.device_reachable)
            except framework.FrameworkError as exc:
                raise ToolError(str(exc)) from None
            tmp = cache.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, cache)
            self._topology_lease = lease["lease_id"]
        self.audit("bed_topology", subject=caller.subject, sha256=result["sha256"],
                          devices=len(result["topology"].get("devices") or []))
        return {**result, **services}

    # ── Device initialization (two-step) ──────────────────
    def _init_plan(self, args: dict[str, Any]) -> dict[str, Any]:
        if not self.cfg.init_commands:
            raise ToolError("init_device.commands is empty in the gateway config")
        parser = framework.read_conf(self.cfg)
        ips = framework.device_ips(parser)
        if args.get("device_index") is not None:
            index = int(args["device_index"])
            if not 0 <= index < len(ips):
                raise ToolError(f"device_index {index} is not in the framework conf")
            indices = [index]
        else:
            count = len(ips)
            if args.get("device_count") is not None:
                # An explicit 0 or negative value is an error; never treat it as "all devices"
                count = int(args["device_count"])
                if count < 1:
                    raise ToolError(f"device_count must be at least 1, got {count} "
                                    "(omit it to initialize every device in the conf)")
            if count > len(ips) or count < 1:
                raise ToolError(f"device_count {count} exceeds the {len(ips)} device(s) in conf")
            indices = list(range(count))
        port_names = framework.ports(parser)
        devices: list[dict[str, Any]] = []
        for idx in indices:
            tty = self.cfg.tty_name.format(idx=idx)
            holders, holders_error = console.inspect_console_holders(tty)
            devices.append({
                "device": idx,
                "tty": tty,
                "commands": console.render_commands(
                    list(self.cfg.init_commands), idx, port_names),
                "holders": holders,
                **({"holders_error": holders_error} if holders_error is not None else {}),
            })
        return {
            "devices": devices,
            "notes": [
                "Only cu processes belonging to the gateway's own user can be seen.",
                "Device configuration mode cannot be read at prepare (nothing is sent to the device).",
                "Confirming allows 'conf ter force' if the device answers that somebody else is in configuration mode.",
            ],
        }

    def init_device(self, caller: Caller, args: dict[str, Any]) -> dict[str, Any]:
        step = args.get("step")
        if step not in ('prepare', 'confirm'):
            raise ToolError('step must be prepare or confirm')
        plan = self._init_plan(args) if step == 'prepare' else None
        if step == 'confirm' and not args.get('confirmation'):
            raise ToolError('confirmation is required; call init_device with step=prepare')
        lease = self._lease(caller, args)
        if step == "prepare":
            code = self.state.new_challenge(caller.subject, lease["lease_id"], plan)
            self.audit("init_prepared", subject=caller.subject,
                       devices=[d["device"] for d in plan["devices"]])
            return {"plan": plan, "confirmation": code, "expires_in_s": 300,
                    "next": "Show this plan to the user. Only after they approve, call "
                            "init_device with step=confirm and this confirmation code."}
        self._set_stage('admission')
        plan = self.state.consume_challenge(str(args.get("confirmation") or ""),
                                            caller.subject, lease["lease_id"])
        self._set_stage('initialization')
        parser = framework.read_conf(self.cfg)
        self._check_device_login()
        creds = framework.device_credentials(parser, self.cfg.build, self.cfg.device_section)
        results = []
        self._set_stage('bed_busy')
        with self.state.bed_lock() as locked:
            if not locked:
                raise ToolError("bed busy: a run is in progress")
            for device in plan["devices"]:
                argv = [part.format(tty=device["tty"]) for part in self.cfg.console_command]
                self._set_stage("initialization")
                outcome = console.init_one(
                    device["device"], console_argv=argv, tty=device["tty"],
                    hostname=creds.get("hostname") or "", user=creds["user"],
                    passwd=creds["passwd"], commands=device["commands"],
                    long_commands=self.cfg.init_long_commands,
                    step_timeout=self.cfg.init_step_timeout_s,
                    login_timeout=self.cfg.login_timeout_s,
                    allowed_holders=device.get("holders", []),
                    holders_error=device.get("holders_error"))
                self._set_stage("initialization")
                self._progress.reached |= outcome.reached_device
                results.append(outcome.as_dict())
        ok = sum(r["status"] == "ok" for r in results)
        self.audit("init_done", subject=caller.subject, ok=ok, total=len(results),
                   failed=[r["device"] for r in results if r["status"] != "ok"])
        return {"initialized": ok, "failed": len(results) - ok, "total": len(results),
                "details": results,"stage":self._progress.stage,"reached_device":self._progress.reached}


def load_gateway(config_path: Path) -> Gateway:
    from .config import load

    return Gateway(load(Path(config_path)))
