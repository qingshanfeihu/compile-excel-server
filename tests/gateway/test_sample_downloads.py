"""Round trip only synthetic samples through loopback and the gateway's actual reader."""
import ftplib
from hashlib import sha256
from io import BytesIO
import json
from netrc import netrc
import os
import socket
import struct
from threading import Thread
from types import SimpleNamespace
import pytest

from deploy.sample_downloads import TftpServer, initialize, servers
from gateway.config import ConfigError, _services
from gateway.requirements import read_service


def free_port(sock_type):
    with socket.socket(socket.AF_INET, sock_type) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture
def downloads(tmp_path):
    base = tmp_path / "downloads"
    base.mkdir(mode=0o700)
    cfg = SimpleNamespace(sample_directory=tmp_path)
    values = {"bind":"127.0.0.1", "clients":["127.0.0.1"], "host":"local"}
    items = {}
    for name, kind in (("ftp", socket.SOCK_STREAM), ("tftp", socket.SOCK_DGRAM)):
        data = (name.encode("ascii") + b"*").ljust(1024, b".")
        spec = dict(path="/" + name + ".txt", bytes=len(data), sha256=sha256(data).hexdigest())
        port = free_port(kind)
        auth = {"auth_ref":"vault:test.download"} if name == "ftp" else {}
        values[name] = dict(spec, port=port, **auth)
        sample = base / spec["path"][1:]
        sample.write_bytes(data)
        sample.chmod(0o600)
        items[name] = dict(name=name, proto=name, host="local", ip=values["bind"], port=port, file=spec, **auth)
    (base / "downloads.json").write_text(json.dumps(values))
    (base / "downloads.json").chmod(0o600)
    mask = os.umask(0o077)
    try:
        initialize(base)
    finally:
        os.umask(mask)
    running = servers(base)
    threads = [Thread(target=server.serve_forever, daemon=True) for server in running]
    for thread in threads:
        thread.start()
    try:
        yield base, cfg, items
    finally:
        for server in running:
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join()


def test_only_the_bound_file_can_be_measured(downloads):
    base, cfg, items = downloads
    for service in _services(list(items.values())):
        value = read_service(service, cfg=cfg)
        assert value["ok"] and value["available"]
        assert value.get("authenticated") is (True if service["proto"] == "ftp" else None)
        assert value["file"] == {k: service["file"][k] for k in ("bytes", "sha256")}
        changed = dict(service, file=dict(service["file"], sha256="f"*64))
        assert read_service(changed, cfg=cfg)["ok"] is False
        other = dict(service, file=dict(service["file"], path="/wrong"))
        assert read_service(other, cfg=cfg)["ok"] is None
        assert read_service(dict(service, host="elsewhere"), cfg=cfg)["ok"] is None
        with pytest.raises(ConfigError):
            _services([{k:v for k,v in service.items() if k != "file"}])
    assert read_service(dict(items["ftp"], auth_ref="vault:changed"), cfg=cfg)["ok"] is None
    with pytest.raises(ConfigError):
        _services([dict(items["tftp"], auth_ref="vault:test")])
    (base / "reader.netrc").chmod(0o644)
    assert read_service(items["ftp"], cfg=cfg)["ok"] is None


def test_ftp_rejects_upload_listing_and_other_files(downloads):
    base, _, items = downloads
    account, _, password = netrc(str(base / "reader.netrc")).authenticators("127.0.0.1")
    with ftplib.FTP(timeout=5) as client:
        client.connect("127.0.0.1", items["ftp"]["port"])
        client.login(account, password)
        for command in ("LIST", "RETR reader.netrc", "CWD ..", "STOR test", "DELE ftp.txt", "PORT 127,0,0,1,12,34"):
            with pytest.raises(ftplib.error_perm):
                client.sendcmd(command)
        sink = BytesIO()
        client.retrbinary("RETR ftp.txt", sink.write)
        assert sink.getvalue() == (base / "ftp.txt").read_bytes()


def test_tftp_does_not_publish_the_other_file(downloads):
    _, _, items = downloads
    port = items["tftp"]["port"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.sendto(b"\0\1ftp.txt\0octet\0", ("127.0.0.1", port))
        data, sender = client.recvfrom(1024)
        assert sender == ("127.0.0.1", port)
        assert data == b"\0\5\0\1absent\0"


def _tftp_get(port, request_bytes, *, stale_ack_once=False):
    received = bytearray()
    senders = set()
    expected_block = 1
    sent_stale = False
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.sendto(request_bytes, ("127.0.0.1", port))
        while True:
            packet, sender = client.recvfrom(1024)
            senders.add(sender)
            assert packet[:2] == b"\x00\x03", f"unexpected packet: {packet!r}"
            (block,) = struct.unpack("!H", packet[2:4])
            if stale_ack_once and not sent_stale and block == 1:
                sent_stale = True
                client.sendto(b"\x00\x04\x00\x00", sender)
                continue
            assert block == expected_block
            chunk = packet[4:]
            received.extend(chunk)
            client.sendto(b"\x00\x04" + packet[2:4], sender)
            expected_block += 1
            if len(chunk) < 512:
                break
    return bytes(received), senders


def test_tftp_concurrent_single_port_downloads_and_error_cleanup(downloads):
    base, _, items = downloads
    port = items["tftp"]["port"]
    expected = (base / "tftp.txt").read_bytes()
    requests = [
        (b"\x00\x01tftp.txt\x00octet\x00", False),
        (b"\x00\x01/tftp.txt\x00octet\x00", False),
        (b"\x00\x01tftp.txt\x00octet\x00tsize\x000\x00blksize\x001468\x00", False),
        (b"\x00\x01tftp.txt\x00OCTET\x00", True),
        (b"\x00\x01/tftp.txt\x00octet\x00", False),
        (b"\x00\x01tftp.txt\x00octet\x00", False),
    ]
    results = [None] * len(requests)
    errors = []

    def worker(idx, rrq, stale):
        try:
            results[idx] = _tftp_get(port, rrq, stale_ack_once=stale)
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append((idx, exc))

    threads = [Thread(target=worker, args=(i, rrq, stale)) for i, (rrq, stale) in enumerate(requests)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
        assert not thread.is_alive()

    assert not errors, errors
    for payload, senders in results:
        assert payload == expected
        assert senders == {("127.0.0.1", port)}

    # Client ERROR aborts active session and releases client_address + slot cleanly
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(0.5)
        client.sendto(b"\x00\x01tftp.txt\x00octet\x00", ("127.0.0.1", port))
        first, sender = client.recvfrom(1024)
        assert sender == ("127.0.0.1", port) and first[:4] == b"\x00\x03\x00\x01"
        client.sendto(b"\x00\x05\x00\x00abort\x00", sender)
        # Re-requesting from the same client socket succeeds once ERROR cleanup finishes
        restarted = bytearray()
        for attempt in range(5):
            client.sendto(b"\x00\x01tftp.txt\x00octet\x00", ("127.0.0.1", port))
            try:
                pkt, src = client.recvfrom(1024)
                break
            except socket.timeout:
                if attempt == 4:
                    raise
        client.settimeout(5)
        assert src == ("127.0.0.1", port) and pkt[:4] == b"\x00\x03\x00\x01"
        restarted.extend(pkt[4:])
        client.sendto(b"\x00\x04\x00\x01", src)
        for block in (2, 3):
            pkt, src = client.recvfrom(1024)
            assert src == ("127.0.0.1", port) and pkt[:4] == b"\x00\x03" + struct.pack("!H", block)
            restarted.extend(pkt[4:])
            client.sendto(b"\x00\x04" + struct.pack("!H", block), src)
        assert bytes(restarted) == expected


def test_tftp_drops_disallowed_client_ip():
    port = free_port(socket.SOCK_DGRAM)
    server = TftpServer("127.0.0.1", {"192.0.2.99"}, (port, b"/tftp.txt", b"secret-sample"))
    assert server.server_address == ("127.0.0.1", port)
    thread = Thread(target=server.serve_forever, daemon=True)
    with server:
        thread.start()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(0.3)
                client.sendto(b"\x00\x01tftp.txt\x00octet\x00", ("127.0.0.1", port))
                with pytest.raises(socket.timeout):
                    client.recvfrom(1024)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()
