"""Only a loopback resource owned by the test. No credentials or bed required."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
import pytest

from gateway.config import _services, ConfigError
from gateway.requirements import read_service


def test_registered_file_is_read_once_and_hashed():
    values = []
    data = b"fixture\r\n"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            values.append(self.path)
            self.send_response(200 if self.path == "/file" else 404)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            service = dict(name="test", host="fixture", ip="127.0.0.1", proto="http",
                           port=server.server_port, file={"path":"/file", "bytes":len(data),
                           "sha256":hashlib.sha256(data).hexdigest()})
            actual = read_service(_services([service])[0])
            assert actual["ok"] and actual["file"] == {k:service["file"][k] for k in ("sha256","bytes")}
            other = dict(service,file=dict(service["file"],sha256="0"*64))
            assert read_service(_services([other])[0])["ok"] is False
            missing = dict(service,file=dict(service["file"],path="/absent"))
            result = read_service(_services([missing])[0])
            assert result["status"] == 404 and result["available"] and result["ok"] is False
            assert values == ["/file","/file","/absent"]
            with pytest.raises(ConfigError):
                _services([dict(service,auth_ref="vault:fixture")])
            with pytest.raises(ConfigError):
                _services([dict(service,file=dict(service["file"],path="//elsewhere"))])
            assert read_service(dict(service,proto="https",auth_ref="vault:fixture"))["ok"] is None
            assert values == ["/file","/file","/absent"]
        finally:
            server.shutdown()
            thread.join()
