"""Gateway HTTP service: request/response subset of MCP streamable HTTP (POST /mcp, JSON-RPC 2.0), stdlib only.

- Every request requires `Authorization: Bearer <hub static secret>`, verified locally via SHA-256
  (gateway/auth.py) with no server callback. Optional X-Circle-Hub-Actor names who it acts for and
  enters audit logs and lease holders only.
- Non-loopback listeners require TLS (checked when loading config). TLS handshakes run per connection
  in its worker thread with a timeout so a silent TCP client in accept() cannot block the listener.
- GET /healthz needs no auth and returns only ok without leaking test-environment state.
"""

from __future__ import annotations

import json
import socket
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .auth import ACTOR_HEADER, ActorError, AuthError
from .tools import TOOL_SPECS, Caller, Gateway, ToolError

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "compile-excel-gateway", "version": "0.6.14"}
HANDSHAKE_TIMEOUT_S = 10.0
IDLE_TIMEOUT_S = 60.0


def _rpc_result(msg_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _rpc_error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def handle_rpc(gateway: Gateway, caller: Caller, message: Any) -> dict[str, Any] | None:
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _rpc_error(None, -32600, "invalid request")
    method = message.get("method")
    msg_id = message.get("id")
    params = {} if message.get("params") is None else message.get("params")
    if not isinstance(params, dict):
        return _rpc_error(msg_id, -32602, "params must be an object")
    if method == "initialize":
        requested = params.get("protocolVersion")
        return _rpc_result(msg_id, {"protocolVersion": requested or PROTOCOL_VERSION,
                                    "capabilities": {"tools": {"listChanged": False}},
                                    "serverInfo": SERVER_INFO})
    if method and str(method).startswith("notifications/"):
        return None
    if method == "ping":
        return _rpc_result(msg_id, {})
    if method == "tools/list":
        visible = [s for s in TOOL_SPECS if s["scope"] in caller.scopes]
        listing: dict[str, Any] = {"tools": [
            {"name": s["name"], "description": s["description"], "inputSchema": s["input_schema"],
             "annotations": {"readOnlyHint": s["read_only"]}} for s in visible]}
        # Name the rules file the gateway checks with; when it cannot be read the list is served without it.
        try:
            listing["_meta"] = {"rules_identity": gateway.rules_identity()}
        except (ToolError, OSError):
            pass
        return _rpc_result(msg_id, listing)
    if method == "tools/call":
        if not isinstance(params.get("name"), str):
            return _rpc_error(msg_id, -32602, "tools/call needs a tool name")
        call_args = {} if params.get("arguments") is None else params.get("arguments")
        if not isinstance(call_args, dict):
            return _rpc_error(msg_id, -32602, "arguments must be an object")
        try:
            outcome = gateway.call(caller, params["name"], call_args)
        except Exception as exc:  # noqa: BLE001 — tool boundary: return type only, details go to audit
            gateway.audit("tool_crashed", tool=params["name"], subject=caller.subject,
                          error=type(exc).__name__)
            outcome = {"ok": False, "error": f"internal error ({type(exc).__name__})"}
        return _rpc_result(msg_id, {
            "content": [{"type": "text", "text": json.dumps(outcome, ensure_ascii=False)}],
            "structuredContent": outcome, "isError": outcome.get("ok") is False})
    if msg_id is None:
        return None
    return _rpc_error(msg_id, -32601, f"method not found: {method}")


def make_handler(gateway: Gateway) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "cexg"
        sys_version = ""
        timeout = IDLE_TIMEOUT_S   # Drop idle or half-sent connections so they do not hold a thread forever

        def log_message(self, fmt: str, *args: Any) -> None:  # Do not print request lines (may contain path params) to stderr
            return

        def _send(self, status: int, body: dict[str, Any] | list | None,
                  headers: dict[str, str] | None = None) -> None:
            raw = b"" if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            if body is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send(200, {"ok": True, "service": "compile-excel-gateway"})
            else:
                self._send(404, {"error": "not found"})

        def _caller(self) -> Caller | None:
            header = self.headers.get("Authorization") or ""
            if not header.lower().startswith("bearer "):
                return None
            return gateway.auth.caller(header[7:].strip(), self.headers.get(ACTOR_HEADER))

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/mcp":
                self._send(404, {"error": "not found"})
                return
            try:
                caller = self._caller()
            except AuthError as exc:
                self._send(503, {"error": f"gateway auth is misconfigured: {exc}"})
                return
            except ActorError:
                self._send(400, {"error": f"bad {ACTOR_HEADER}"})
                return
            if caller is None or not caller.subject:
                self._send(401, {"error": "missing, invalid or expired bearer token"},
                           {"WWW-Authenticate": 'Bearer error="invalid_token"'})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0:
                self._send(400, {"error": "bad request body size"})
                return
            try:
                message = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeError, ValueError):
                self._send(400, _rpc_error(None, -32700, "parse error"))
                return
            if isinstance(message, list):
                replies = [r for r in (handle_rpc(gateway, caller, m) for m in message) if r]
                self._send(200, replies) if replies else self._send(202, None)
                return
            reply = handle_rpc(gateway, caller, message)
            self._send(200, reply) if reply is not None else self._send(202, None)

    return Handler


class GatewayHTTPServer(ThreadingHTTPServer):
    handshake_timeout = HANDSHAKE_TIMEOUT_S
    request_queue_size = max(128, getattr(socket, "SOMAXCONN", 128))

    def finish_request(self, request: Any, client_address: Any) -> None:
        """In each connection's worker thread: finish the TLS handshake within timeout, dropping only this connection on failure."""
        if isinstance(request, ssl.SSLSocket):
            request.settimeout(self.handshake_timeout)
            try:
                request.do_handshake()
            except OSError:   # timeout, garbage, or mid-handshake disconnect (ssl.SSLError is an OSError)
                return
        super().finish_request(request, client_address)


def build_server(gateway: Gateway) -> ThreadingHTTPServer:
    cfg = gateway.cfg
    httpd = GatewayHTTPServer((cfg.host, cfg.port), make_handler(gateway))
    if cfg.tls_cert and cfg.tls_key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(cfg.tls_cert), str(cfg.tls_key))
        # Do not handshake in accept(); defer it to finish_request (worker thread)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True,
                                           do_handshake_on_connect=False)
    return httpd
