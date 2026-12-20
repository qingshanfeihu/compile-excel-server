"""Optional sandbox services. Run as the unprivileged owner of a private test directory.

Every response is a pinned test artifact. No shell, arbitrary file lookup, upload, forwarding,
OS account login or file enumeration is part of the interface. Uses the framework's Paramiko.
"""
import argparse
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
from pathlib import Path
import secrets
import shlex
import socket
import socketserver
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler

try:
    import paramiko
except ImportError:
    paramiko = None

STREAM_CHUNK_BYTES = 65536
STREAM_WRITE_TIMEOUT = 15


def require(condition):
    if not condition:
        raise ValueError("invalid sandbox binding")


def scoped_address(value):
    addr = ipaddress.IPv4Address(value)
    require(addr.is_private and not addr.is_unspecified and not addr.is_multicast)
    return str(addr)


def private_directory(base):
    metadata = base.lstat()
    require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.geteuid() and
            not metadata.st_mode & 0o077)


def materialize(base, cfg):
    bind = scoped_address(cfg["bind"])
    os.umask(0o077)
    private_directory(base)
    host = base / "host-key"
    auth = base / "reader.netrc"
    require(not host.exists() and not auth.exists())
    key = paramiko.RSAKey.generate(3072)
    with host.open("x") as out:
        key.write_private_key(out)
    with auth.open("x") as out:
        out.write("machine %s login fixture password %s\n" % (bind, secrets.token_urlsafe(32)))
    with (base / "host.sha256").open("x") as out:
        out.write(hashlib.sha256(key.asbytes()).hexdigest() + "\n")
    client = base / "client-sandbox" / ".ssh"
    client.mkdir(parents=True, mode=0o700)
    public = "[%s]:%d %s %s\n" % (bind, cfg["scp"], key.get_name(), key.get_base64())
    with (client / "known_hosts").open("x") as out:
        out.write(public)
    cfg["known_hosts_sha256"] = hashlib.sha256(public.encode("ascii")).hexdigest()
    with (base / "fixture.initialized").open("x") as out:
        json.dump(cfg,out,sort_keys=True)
    os.replace(base / "fixture.initialized",base / "fixture.json")


def fixture_data(base, settings):
    data = {}
    for route, spec in settings["files"].items():
        require(route.startswith("/") and not route.startswith("//") and ".." not in route.split("/") and
                Path(spec["source"]).name == spec["source"] and spec["source"] not in ("", ".", ".."))
        src = base / "samples" / spec["source"]
        require(stat.S_ISREG(src.lstat().st_mode))
        raw = src.read_bytes()
        require(len(raw) == spec["bytes"] and hashlib.sha256(raw).hexdigest() == spec["sha256"])
        data[route] = raw
    return data


class Access(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, bind, port, clients, handler):
        self.clients = clients
        self.capacity = threading.BoundedSemaphore(8)
        require(type(port) is int and 1024 <= port <= 65535)
        super().__init__((bind, port), handler)

    def verify_request(self, request, client_address):
        request.settimeout(6)
        return client_address[0] in self.clients and self.capacity.acquire(False)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.capacity.release()

    def handle_error(self, request, client_address):
        # No connection payload, login name, or client-supplied path in the log.
        logging.warning("Incomplete fixture exchange")


class Telnet(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        # WILL ECHO. A peer may either accept or decline the option.
        client.sendall(b"\xff\xfb\x01")
        answer = b""
        for _ in range(4):
            answer += client.recv(128)
            if b"\xff\xfd\x01" in answer or b"\xff\xfe\x01" in answer:
                client.sendall(b"Test transfer complete\r\n")
                client.shutdown(socket.SHUT_WR)
                return
            if not answer:
                return


def http_handler(files, capture=None):
    digests = {
        route: (hashlib.sha256(data).hexdigest(), hashlib.sha256(data[:65536]).hexdigest())
        for route, data in files.items()
    }

    class Samples(BaseHTTPRequestHandler):
        def setup(self):
            self.accepted = time.monotonic_ns()
            super().setup()

        def log_message(self, *args):
            return

        def serve_file(self, body):
            payload = files.get(self.path)
            if capture is not None and body and payload is not None:
                try:
                    from accepted_connection import observe
                except ImportError:
                    from deploy.accepted_connection import observe
                observe(capture, self.connection, self.path, self.accepted)
            self.send_response(200 if payload is not None else 404)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(payload) if payload is not None else 0))
            self.send_header("Connection", "close")
            self.end_headers()
            if body and payload is not None:
                previous_timeout = self.connection.gettimeout()
                self.connection.settimeout(STREAM_WRITE_TIMEOUT)
                completed_write = False
                try:
                    with memoryview(payload) as view:
                        for offset in range(0, len(view), STREAM_CHUNK_BYTES):
                            self.wfile.write(view[offset:offset + STREAM_CHUNK_BYTES])
                    self.wfile.flush()
                    completed_write = True
                finally:
                    try:
                        self.connection.settimeout(previous_timeout)
                    except OSError:
                        pass
                if completed_write and capture is not None:
                    try:
                        from accepted_connection import observe_transfer
                    except ImportError:
                        from deploy.accepted_connection import observe_transfer
                    payload_sha, prefix_sha = digests[self.path]
                    observe_transfer(capture, self.connection, self.path, self.accepted,
                                     len(payload), payload_sha, prefix_sha)

        def do_GET(self):
            self.serve_file(True)

        def do_HEAD(self):
            self.serve_file(False)
    return Samples


def archive_handler(key, account, password, route, payload):
    name = Path(route).name
    require(name.isascii() and name and all(c.isalnum() or c in "-._" for c in name))

    class Archive(paramiko.SFTPServerInterface):
        def canonicalize(self, path):
            return route if path == route else "/"

        def stat(self, path):
            if path != route:
                return paramiko.SFTP_NO_SUCH_FILE
            item = paramiko.SFTPAttributes()
            item.st_size = len(payload)
            item.st_mode = stat.S_IFREG | 0o444
            item.st_mtime = item.st_atime = 0
            return item

        lstat = stat

        def open(self, path, flags, attr):
            if path != route or flags & (os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC | os.O_EXCL):
                return paramiko.SFTP_PERMISSION_DENIED
            handle = paramiko.SFTPHandle(flags)
            handle.readfile = io.BytesIO(payload)
            return handle

    class OnlySample(paramiko.ServerInterface):
        def __init__(self):
            self.begin = threading.Event()
            self.attempted = False
            self.sftp = False

        def check_channel_subsystem_request(self, channel, subsystem):
            if self.begin.is_set() or subsystem != "sftp":
                return False
            self.sftp = super().check_channel_subsystem_request(channel, subsystem)
            if self.sftp:
                self.begin.set()
            return self.sftp

        def get_allowed_auths(self, username):
            return "password"

        def check_auth_password(self, username, offered):
            if self.attempted:
                return paramiko.AUTH_FAILED
            self.attempted = True
            if hmac.compare_digest(username.encode(), account.encode()) and hmac.compare_digest(offered.encode(), password.encode()):
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED

        def check_channel_request(self, kind, chanid):
            if kind == "session" and chanid == 0:
                return paramiko.OPEN_SUCCEEDED
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_exec_request(self, channel, command):
            try:
                allowed = len(command) < 1024 and shlex.split(command.decode("ascii")) == ["scp", "-f", route]
            except (UnicodeError, ValueError):
                return False
            if not allowed or self.begin.is_set():
                return False
            self.begin.set()
            return True

    class ReadArchive(socketserver.BaseRequestHandler):
        def handle(self):
            server = OnlySample()
            transport = paramiko.Transport(self.request)
            try:
                transport.add_server_key(key)
                transport.set_subsystem_handler("sftp", paramiko.SFTPServer, Archive)
                transport.start_server(server=server)
                channel = transport.accept(7)
                if channel is None or not server.begin.wait(6):
                    return
                channel.settimeout(6)
                if server.sftp:
                    transport.join(15)
                    return
                if channel.recv(1) != b"\0":
                    return
                channel.sendall(("C0444 %d %s\n" % (len(payload), name)).encode("ascii"))
                if channel.recv(1) != b"\0":
                    return
                previous_timeout = channel.gettimeout()
                channel.settimeout(STREAM_WRITE_TIMEOUT)
                try:
                    with memoryview(payload) as view:
                        for offset in range(0, len(view), STREAM_CHUNK_BYTES):
                            channel.sendall(view[offset:offset + STREAM_CHUNK_BYTES])
                    channel.sendall(b"\0")
                finally:
                    try:
                        channel.settimeout(previous_timeout)
                    except OSError:
                        pass
                if channel.recv(1) == b"\0":
                    channel.send_exit_status(0)
                    channel.shutdown_write()
            finally:
                transport.close()
    return ReadArchive


def serve(base, cfg):
    from netrc import netrc
    ip = scoped_address(cfg["bind"])
    clients = {scoped_address(x) for x in cfg["clients"]}
    require(ip in clients)
    private_directory(base)
    private_directory(base / "samples")
    for f in ("host-key", "reader.netrc"):
        info = (base / f).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077)
    data = fixture_data(base, cfg)
    key = paramiko.RSAKey.from_private_key_file(str(base / "host-key"))
    require(hashlib.sha256(key.asbytes()).hexdigest() == (base / "host.sha256").read_text().strip())
    account, _, password = netrc(str(base / "reader.netrc")).authenticators(ip)
    route = cfg["archive"]
    require(route not in cfg.get("http_paths", []))
    hosts = [Access(ip, cfg["telnet"], clients, Telnet),
             Access(ip, cfg["scp"], clients, archive_handler(key, account, password, route, data[route]))]
    if "http" in cfg:
        entries = {p: data[p] for p in cfg["http_paths"]}
        entries["/health"] = b"ready\n"
        capture = None
        if cfg.get("capture_syn") is True:
            capture = base / "connection-readings"
            capture.mkdir(mode=0o700, exist_ok=True)
            private_directory(capture)
        server = Access(ip, cfg["http"], clients, http_handler(entries,capture))
        if capture:
            from accepted_connection import enable
            enable(server.socket)
        hosts.append(server)
    for host in hosts[1:]:
        threading.Thread(target=host.serve_forever, daemon=True).start()
    hosts[0].serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["initialize", "serve"])
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    private_directory(args.directory)
    parameters = json.loads((args.directory / "fixture.json").read_bytes())
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    if args.action == "initialize":
        materialize(args.directory,parameters)
    else:
        serve(args.directory,parameters)
