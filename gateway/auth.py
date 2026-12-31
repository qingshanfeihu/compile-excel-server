"""The gateway has a single caller: the circle-hub worker. It authenticates with a static secret
(Authorization: Bearer), and the gateway checks its SHA-256 locally without calling back to any server.

- The digest file stores only the secret's SHA-256 (one 64-char hex line), mode 0600. Rotate by
  replacing the file contents; it reloads on mtime change without restarting the gateway.
- An optional previous run key comes from previous_secret_sha256_file. It overlaps the current
  key, is revoked immediately when deleted, is checked on every request without a restart, and
  does not grant admin scope.
- An optional admin key also carries jumphost:admin (for init_device); the hub uses it only for
  device initialization.
- The caller may send X-Circle-Hub-Actor to name who it acts for. It goes into audit logs and
  lease holders only; authorization stays on the hub.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import GatewayConfig

ACTOR_HEADER = "X-Circle-Hub-Actor"
RUN_SCOPES = frozenset({"jumphost:run"})
ADMIN_SCOPES = frozenset({"jumphost:run", "jumphost:admin"})
_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_ACTOR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@/-]{0,127}\Z")


class AuthError(RuntimeError):
    """Secret digest file is missing, has wrong permissions, or is not a SHA-256: gateway config error (503, not 401)."""


class ActorError(ValueError):
    """X-Circle-Hub-Actor is not a valid subject name."""


@dataclass
class Caller:
    subject: str
    scopes: frozenset[str]


def secret_digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


class SecretFile:
    """Secret digest file cached by file stat metadata."""

    def __init__(self, path: Path, *, optional: bool = False):
        self.path = Path(path)
        self.optional = optional
        self._cached: tuple[tuple[int, int, int, int], str] | None = None
        self._lock = threading.Lock()

    def digest(self) -> str | None:
        try:
            info = self.path.stat()
        except FileNotFoundError:
            if self.optional:
                return None  # Explicit removal revokes a cached previous key immediately.
            raise AuthError(f"密钥摘要文件不存在：{self.path}") from None
        except OSError:
            raise AuthError(f"密钥摘要文件不存在：{self.path}") from None
        if info.st_mode & 0o077:
            raise AuthError(f"密钥摘要文件权限必须是 0600：{self.path}")
        key = (info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size)
        with self._lock:
            if self._cached and self._cached[0] == key:
                return self._cached[1]
            try:
                text = self.path.read_text(encoding="utf-8").strip().lower()
            except FileNotFoundError:
                if self.optional:
                    return None
                raise AuthError(f"密钥摘要文件不存在：{self.path}") from None
            except (OSError, UnicodeError):
                raise AuthError(f"密钥摘要文件不可读：{self.path}") from None
            if not _HEX64.match(text):
                raise AuthError(f"密钥摘要文件内容必须是 64 位十六进制的 SHA-256：{self.path}")
            self._cached = (key, text)
            return text


def check_secret_file(path: Path) -> dict[str, Any]:
    """For cexg check: verify the file exists, has mode 0600, and contains a SHA-256. Prints no contents."""
    try:
        SecretFile(path).digest()
    except AuthError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "path": str(path)}


class StaticSecretAuth:
    def __init__(self, subject: str, secret_file: Path, admin_secret_file: Path | None = None,
                 previous_secret_file: Path | None = None):
        self.subject = subject
        self._run = SecretFile(secret_file)
        self._previous = SecretFile(previous_secret_file, optional=True) if previous_secret_file else None
        self._admin = SecretFile(admin_secret_file) if admin_secret_file else None

    @classmethod
    def from_config(cls, cfg: GatewayConfig) -> StaticSecretAuth:
        return cls(cfg.hub_subject, cfg.hub_secret_file, cfg.hub_admin_secret_file,
                   cfg.hub_previous_secret_file)

    def caller(self, bearer: str | None, actor: str | None = None) -> Caller | None:
        """Return the hub Caller if the bearer matches; otherwise None (401). Compare every slot without short-circuiting."""
        if not bearer:
            return None
        presented = secret_digest(bearer)
        current = self._run.digest()
        previous = self._previous.digest() if self._previous else None
        admin = self._admin.digest() if self._admin else None
        # Always compare every fixed-size candidate, even after a match. Missing slots
        # use a dummy digest whose comparison cannot grant a scope.
        current_match = hmac.compare_digest(presented, current)
        previous_match = hmac.compare_digest(presented, previous or '0' * 64)
        admin_match = hmac.compare_digest(presented, admin or '0' * 64)
        run_match = current_match | (previous_match & (previous is not None))
        scopes = RUN_SCOPES if run_match else None
        if admin_match & (admin is not None):
            scopes = ADMIN_SCOPES
        if scopes is None:
            return None
        subject = self.subject
        if actor:
            if not _ACTOR.match(actor):
                raise ActorError(actor)
            subject = f"{self.subject}/{actor}"
        return Caller(subject=subject, scopes=scopes)
