"""Audit log hash chain shared by the server and the gateway (standard library only).

Each line is a JSON record with `prev` equal to the SHA-256 of the previous line's raw bytes
(everything before the newline, including any hmac suffix). The first line uses 64 zeroes.
Editing or deleting any line breaks the next line's `prev`.
When the server has an instance key, it appends `\\thmac=<hex>` (HMAC-SHA256 over the JSON
before `\\t`) so someone without the key cannot recompute the chain.

A hash chain proves only that chained lines were not modified; it cannot prove the tail was
not truncated. Detecting truncation requires storing the latest hash elsewhere (for example,
periodically in an external system), which is not done here.

Legacy lines written before the upgrade have no `prev`. Verification allows them before the
chain starts; once the chain begins, every following line must link to it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from pathlib import Path
from typing import Any, Callable

GENESIS = "0" * 64
_HMAC_SEP = "\thmac="


def line_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _last_line(path: Path) -> str | None:
    try:
        with open(path, "rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            if size == 0:
                return None
            block = 4096
            data = b""
            pos = size
            while pos > 0:
                step = min(block, pos)
                pos -= step
                stream.seek(pos)
                data = stream.read(step) + data
                stripped = data.rstrip(b"\n")
                if b"\n" in stripped:
                    return stripped.rsplit(b"\n", 1)[1].decode("utf-8")
            return data.rstrip(b"\n").decode("utf-8") or None
    except FileNotFoundError:
        return None


class AuditChain:
    """Append-only audit writer. Thread-safe; only one process should write to a given file."""

    def __init__(self, path: Path, key: Callable[[], bytes | None] | bytes | None = None):
        self.path = Path(path)
        self._key = key
        self._lock = threading.Lock()
        last = _last_line(self.path)
        self._prev = line_hash(last) if last is not None else GENESIS

    def _current_key(self) -> bytes | None:
        return self._key() if callable(self._key) else self._key

    def append(self, record: dict[str, Any]) -> None:
        with self._lock:
            body = json.dumps({**record, "prev": self._prev}, ensure_ascii=False)
            key = self._current_key()
            raw = body + (_HMAC_SEP + hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
                          if key else "")
            try:
                with open(self.path, "a", encoding="utf-8") as stream:
                    stream.write(raw + "\n")
            except OSError:
                return
            self._prev = line_hash(raw)


def verify(path: Path, key: bytes | None = None) -> dict[str, Any]:
    """Verify line by line: the prev chain and (when key is given) hmac. Returns the 1-based line number of the first problem."""
    path = Path(path)
    if not path.is_file():
        return {"ok": True, "lines": 0, "chained": 0, "legacy": 0}
    prev: str | None = None
    chained = legacy = 0
    lines = path.read_text(encoding="utf-8").splitlines()
    for number, raw in enumerate(lines, start=1):
        body, sep, mac = raw.partition(_HMAC_SEP)
        if key is not None:
            if not sep:
                return {"ok": False, "line": number, "reason": "missing hmac"}
            expected = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, mac):
                return {"ok": False, "line": number, "reason": "hmac mismatch"}
        try:
            record = json.loads(body)
        except ValueError:
            return {"ok": False, "line": number, "reason": "not JSON"}
        link = record.get("prev") if isinstance(record, dict) else None
        if link is None:
            if chained:
                return {"ok": False, "line": number, "reason": "line without prev after the chain began"}
            legacy += 1
        else:
            want = GENESIS if prev is None else prev
            if link != want:
                return {"ok": False, "line": number, "reason": "prev does not match the previous line"}
            chained += 1
        prev = line_hash(raw)
    return {"ok": True, "lines": len(lines), "chained": chained, "legacy": legacy}
