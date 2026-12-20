"""网关 HTTP 服务：MCP streamable HTTP 的请求/应答子集（POST /mcp，JSON-RPC 2.0），只用标准库。

- 每个请求都要 `Authorization: Bearer <hub 的静态密钥>`，网关本地比对 SHA-256（gateway/auth.py），不回调
  任何服务端；可带 X-Circle-Hub-Actor 说明替谁执行，只进审计和租约持有人；
- 监听非回环地址时必须配 TLS（config 加载时已检查）；TLS 握手在每个连接自己的线程里做、带超时——
  放在 accept() 里做，一个只连不说话的 TCP 连接就能卡住整个监听；
- GET /healthz 不鉴权，只回 ok，不泄露任何床状态。
"""

from __future__ import annotations

import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .auth import ACTOR_HEADER, ActorError, AuthError
from .tools import TOOL_SPECS, Caller, Gateway, ToolError

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "compile-excel-gateway", "version": "0.6.12"}
# A workbook of MAX_XLSX_BYTES arrives base64-coded, a third larger, inside the JSON request, so the body
# limit stays twice the workbook limit (it was 64 MiB against 32 MiB).
MAX_BODY = 256 * 1024 * 1024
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
    params = message.get("params") or {}
    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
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
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return _rpc_error(msg_id, -32602, "tools/call needs a tool name")
        try:
            outcome = gateway.call(caller, params["name"], params.get("arguments") or {})
        except Exception as exc:  # noqa: BLE001 — 工具边界：只回类型，细节进审计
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
        timeout = IDLE_TIMEOUT_S   # 连上不发请求（或请求体发一半）的连接到点就断，不永远占一个线程

        def log_message(self, fmt: str, *args: Any) -> None:  # 不把请求行（可能含路径参数）打到 stderr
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
            if length <= 0 or length > MAX_BODY:
                self._send(413 if length > MAX_BODY else 400, {"error": "bad request body size"})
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

    def finish_request(self, request: Any, client_address: Any) -> None:
        """每个连接的工作线程里：先在超时内完成 TLS 握手，失败就只丢这一个连接。"""
        if isinstance(request, ssl.SSLSocket):
            request.settimeout(self.handshake_timeout)
            try:
                request.do_handshake()
            except OSError:   # 超时、对端乱发、半路断开（ssl.SSLError 也是 OSError）
                return
        super().finish_request(request, client_address)


def build_server(gateway: Gateway) -> ThreadingHTTPServer:
    cfg = gateway.cfg
    httpd = GatewayHTTPServer((cfg.host, cfg.port), make_handler(gateway))
    if cfg.tls_cert and cfg.tls_key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(cfg.tls_cert), str(cfg.tls_key))
        # accept() 不握手：握手挪到 finish_request（工作线程）里
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True,
                                           do_handshake_on_connect=False)
    return httpd
