"""Authenticated loopback transfers with a private CA and an isolated test identity."""
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import secrets
import socket
import socketserver
import ssl
from threading import Thread
from types import SimpleNamespace

import pytest

from deploy.certs import ca_paths, issue
from gateway.config import _services, ConfigError
from gateway.requirements import read_service


ADDRESS = "127.0.0.1"
DATA = b"test transfer\r\n"


class Download(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", str(len(DATA)))
        self.end_headers()
        self.wfile.write(DATA)


class ProtectedDownload(socketserver.StreamRequestHandler):
    timeout = 5

    def answer(self, text):
        self.wfile.write(text.encode("ascii") + b"\r\n")

    def handle(self):
        self.answer("220 Fixture")
        server = self.server
        private = None
        logged_in = False
        with socket.socket() as passive:
            for _ in range(20):
                line = self.rfile.readline(512)
                if not line:
                    return
                verb, _, arg = line.rstrip(b"\r\n").partition(b" ")
                if verb == b"USER" and arg == b"reader":
                    if getattr(server, "public", False):
                        logged_in = True
                        self.answer("230 Accepted")
                    else:
                        self.answer("331 Password required")
                elif verb == b"PASS":
                    server.requests.append("login")
                    if arg != server.test_value:
                        self.answer("530 Refused")
                        return
                    logged_in = True
                    self.answer("230 Accepted")
                elif not logged_in:
                    return
                elif verb == b"PROT":
                    server.requests.append(arg)
                    private = arg == b"P"
                    self.answer("200 Accepted")
                elif verb == b"PWD":
                    self.answer('257 "/"')
                elif verb in (b"PBSZ", b"TYPE"):
                    self.answer("200 Accepted")
                elif verb == b"EPSV":
                    passive.bind((ADDRESS, 0))
                    passive.listen(1)
                    passive.settimeout(4)
                    self.answer("229 Passive (|||%d|)" % passive.getsockname()[1])
                elif verb == b"SIZE":
                    self.answer("213 %d" % len(DATA))
                elif verb == b"RETR" and arg in (b"sample", b"/sample") and private is not None:
                    self.answer("150 Transfer")
                    with passive.accept()[0] as channel:
                        channel.settimeout(4)
                        if private:
                            with server.context.wrap_socket(channel, server_side=True) as stream:
                                stream.sendall(DATA)
                                stream.unwrap().close()
                        else:
                            channel.sendall(DATA)
                    self.answer("226 Done")
                elif verb == b"QUIT":
                    self.answer("221 Closed")
                    return
                else:
                    self.answer("502 Unsupported")


@contextmanager
def endpoint(root, protocol, *, name=ADDRESS):
    cert, key = root / "cert.pem", root / "server.key"
    issue(root, [name], cert, key)
    ca = ca_paths(root)[0].read_bytes()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    server = (HTTPServer((ADDRESS, 0), Download) if protocol == "https"
              else socketserver.TCPServer((ADDRESS, 0), ProtectedDownload))
    server.requests = []
    server.test_value = secrets.token_hex(12).encode("ascii")
    server.context = tls
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    info = dict(path="/sample", bytes=len(DATA), sha256=hashlib.sha256(DATA).hexdigest())
    raw = dict(name="sample", ip=ADDRESS, port=server.server_port if protocol == "https" else server.server_address[1],
               proto=protocol, host="source", file=info, tls_ca_sha256=hashlib.sha256(ca).hexdigest())
    if protocol == "ftps":
        raw["auth_ref"] = "vault:example"
    service = _services([raw])[0]
    config = SimpleNamespace(sample_directory=root / "samples")
    binding = ["source", ADDRESS, raw["port"], protocol, raw.get("auth_ref"), "/sample"]
    pin = hashlib.sha256(json.dumps(binding, separators=(",", ":")).encode()).hexdigest()
    directory = config.sample_directory / "tls" / pin
    for folder in (config.sample_directory, directory.parent, directory):
        folder.mkdir(mode=0o700)
    (directory / "ca.pem").write_bytes(ca)
    (directory / "ca.pem").chmod(0o600)
    if protocol == "ftps":
        login = directory / "reader.netrc"
        login.write_bytes(b"machine " + ADDRESS.encode() + b" login reader password " + server.test_value + b"\n")
        login.chmod(0o600)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield config, service, server, directory
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("protocol", ["https", "ftps"])
def test_a_private_ca_still_requires_the_enrolled_host(tmp_path, protocol):
    with endpoint(tmp_path, protocol, name="different.invalid") as (cfg, service, server, _):
        assert read_service(service, cfg=cfg)["ok"] is None
        assert server.requests == []


@pytest.mark.parametrize("protocol", ["https", "ftps"])
def test_exact_source_ca_path_and_file(tmp_path, protocol):
    with endpoint(tmp_path, protocol) as (cfg, service, server, directory):
        other = dict(service, file=dict(service["file"], path="/different"))
        assert read_service(other, cfg=cfg)["ok"] is None
        assert read_service(dict(service, tls_ca_sha256="0" * 64), cfg=cfg)["ok"] is None
        assert not server.requests
        result = read_service(service, cfg=cfg)
        assert result["ok"] and result["file"]["sha256"] == service["file"]["sha256"]
        assert server.requests == (["/sample"] if protocol == "https" else ["login", b"P"])
        assert server.test_value.decode() not in json.dumps(result)
        assert read_service(dict(service, file=dict(service["file"], sha256="1" * 64)), cfg=cfg)["ok"] is False
        (directory / "ca.pem").chmod(0o644)
        assert read_service(service, cfg=cfg)["ok"] is None


def test_a_clear_data_channel_still_uses_a_protected_login(tmp_path):
    with endpoint(tmp_path, "ftps") as (cfg, service, server, folder):
        result = read_service(dict(service, clear_data=True), cfg=cfg)
        assert result["ok"] and result["authenticated"] and server.requests == ["login", b"C"]
        login = folder / "reader.netrc"
        login.chmod(0o644)
        assert read_service(service, cfg=cfg)["ok"] is None
        assert server.requests == ["login", b"C"]


def test_bad_login_has_one_attempt_and_no_authority_to_try_another(tmp_path):
    with endpoint(tmp_path, "ftps") as (cfg, service, server, folder):
        login = folder / "reader.netrc"
        entry = login.read_bytes()
        for malformed in (entry + entry, b"default login reader password synthetic\n",
                          entry.replace(ADDRESS.encode(), b"192.0.2.10")):
            login.write_bytes(malformed)
            assert read_service(service, cfg=cfg)["ok"] is None
        login.write_text("machine 127.0.0.1 login reader password synthetic\n")
        failed = read_service(service, cfg=cfg)
        assert failed.get("authenticated") is False and failed["ok"] is False
        assert server.requests == ["login"]


def test_transport_settings_are_scoped_to_registered_services():
    base = dict(proto="ftps", name="asset", host="source", ip="192.0.2.10", port=990,
                file=dict(path="/test", bytes=4, sha256="a" * 64), auth_ref="vault:example")
    for malformed in [dict(base, clear_data=1), dict(base, proto="https", clear_data=True),
                      dict(base, tls_ca_sha256=""), dict(base, proto="ftp", tls_ca_sha256="a" * 64),
                      {k:v for k,v in base.items() if k!="auth_ref"}, {k:v for k,v in base.items() if k!="file"}]:
        with pytest.raises(ConfigError):
            _services([malformed])


def test_an_open_server_is_not_evidence_of_authentication(tmp_path):
    with endpoint(tmp_path, "ftps") as (cfg, service, server, _):
        server.public = True
        result = read_service(service, cfg=cfg)
        assert result.get("authenticated") is not True and result["ok"] is None
        assert "login" not in server.requests
