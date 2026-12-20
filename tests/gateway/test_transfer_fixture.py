"""Chunked streaming and timeout checks for deploy/transfer_fixture.py."""
from __future__ import annotations

import hashlib
import http.client
import socket
from threading import Thread
import types

from deploy import transfer_fixture as fixture


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_http_large_32mib_payload_round_trip():
    size = 32 * 1024 * 1024
    block = bytes(range(256)) * 256  # 65536 bytes
    payload = block * (size // len(block))
    assert len(payload) == size
    expected_sha = hashlib.sha256(payload).hexdigest()

    port = _free_tcp_port()
    server = fixture.Access("127.0.0.1", port, {"127.0.0.1"}, fixture.http_handler({"/large.txt": payload}))
    thread = Thread(target=server.serve_forever, daemon=True)
    with server:
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                conn.request("HEAD", "/large.txt")
                head = conn.getresponse()
                assert head.status == 200
                assert head.getheader("Content-Length") == str(size)
                assert head.read() == b""
            finally:
                conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                conn.request("GET", "/large.txt")
                resp = conn.getresponse()
                assert resp.status == 200
                assert resp.getheader("Content-Length") == str(size)
                digest = hashlib.sha256()
                total = 0
                while True:
                    part = resp.read(65536)
                    if not part:
                        break
                    total += len(part)
                    digest.update(part)
                assert total == size
                assert digest.hexdigest() == expected_sha
            finally:
                conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/absent")
                missing = conn.getresponse()
                assert missing.status == 404
                assert missing.read() == b""
            finally:
                conn.close()
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()


def test_http_streams_64k_slices_and_restores_header_timeout():
    payload = b"A" * (65536 * 3 + 8192)
    base_handler = fixture.http_handler({"/chunked.bin": payload})
    observed: dict[str, object] = {"writes": [], "before": None, "after": None}

    class RecordingSamples(base_handler):
        def serve_file(self, body):
            observed["before"] = self.connection.gettimeout()
            real_wfile = self.wfile

            class SpyWriter:
                def write(self_spy, data):
                    observed["writes"].append((len(data), self.connection.gettimeout()))
                    return real_wfile.write(data)

                def flush(self_spy):
                    return real_wfile.flush()

            self.wfile = SpyWriter()
            try:
                super().serve_file(body)
            finally:
                self.wfile = real_wfile
                observed["after"] = self.connection.gettimeout()

    port = _free_tcp_port()
    server = fixture.Access("127.0.0.1", port, {"127.0.0.1"}, RecordingSamples)
    thread = Thread(target=server.serve_forever, daemon=True)
    with server:
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.request("GET", "/chunked.bin")
                resp = conn.getresponse()
                body = resp.read()
                assert resp.status == 200
                assert body == payload
            finally:
                conn.close()
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()

    assert observed["before"] == 6
    assert observed["after"] == 6
    # First write(s) are HTTP headers under 6s; body slices are <= 65536 bytes under 15s timeout
    body_writes = [(n, t) for n, t in observed["writes"] if t == fixture.STREAM_WRITE_TIMEOUT]
    assert [n for n, _ in body_writes] == [65536, 65536, 65536, 8192]


def test_scp_streams_64k_slices_with_per_chunk_timeout(monkeypatch):
    payload = bytes(range(256)) * (65536 * 3 // 256) + b"tail-bytes"
    sent_chunks: list[tuple[bytes, float | None]] = []
    exit_statuses: list[int] = []
    shutdown_called: list[bool] = []

    class FakeChannel:
        def __init__(self):
            self._timeout: float | None = None
            self._acks = [b"\0", b"\0", b"\0"]

        def settimeout(self, value):
            self._timeout = value

        def gettimeout(self):
            return self._timeout

        def recv(self, n):
            return self._acks.pop(0) if self._acks else b""

        def sendall(self, data):
            sent_chunks.append((bytes(data), self._timeout))

        def send_exit_status(self, code):
            exit_statuses.append(code)

        def shutdown_write(self):
            shutdown_called.append(True)

    channel = FakeChannel()

    class FakeTransport:
        def __init__(self, req):
            self.req = req
            self.closed = False

        def add_server_key(self, key):
            pass

        def set_subsystem_handler(self, name, cls, iface):
            pass

        def start_server(self, server):
            server.begin.set()

        def accept(self, timeout):
            return channel

        def close(self):
            self.closed = True

    fake_paramiko = types.SimpleNamespace(
        SFTPServerInterface=object,
        ServerInterface=object,
        SFTPServer=object,
        Transport=FakeTransport,
        AUTH_FAILED=2,
        AUTH_SUCCESSFUL=0,
        OPEN_SUCCEEDED=0,
        OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED=1,
        SFTP_NO_SUCH_FILE=2,
        SFTP_PERMISSION_DENIED=3,
    )
    monkeypatch.setattr(fixture, "paramiko", fake_paramiko)

    handler_cls = fixture.archive_handler(object(), "fixture", "secret", "/samples/archive.tgz", payload)
    handler = handler_cls.__new__(handler_cls)
    handler.request = object()
    handler.handle()

    header, header_timeout = sent_chunks[0]
    assert header == ("C0444 %d archive.tgz\n" % len(payload)).encode("ascii")
    assert header_timeout == 6

    body_entries = sent_chunks[1:]
    assert all(timeout == fixture.STREAM_WRITE_TIMEOUT for _, timeout in body_entries)
    assert [len(chunk) for chunk, _ in body_entries] == [65536, 65536, 65536, len(b"tail-bytes"), 1]
    assert b"".join(chunk for chunk, _ in body_entries) == payload + b"\0"
    assert channel.gettimeout() == 6
    assert exit_statuses == [0]
    assert shutdown_called == [True]
