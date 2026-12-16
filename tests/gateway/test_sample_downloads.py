"""Round trip only synthetic samples through loopback and the gateway's actual reader."""
import ftplib
from hashlib import sha256
from io import BytesIO
import json
from netrc import netrc
import os
import socket
from threading import Thread
from types import SimpleNamespace
import pytest

from deploy.sample_downloads import initialize, servers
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
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.sendto(b"\0\1ftp.txt\0octet\0", ("127.0.0.1", items["tftp"]["port"]))
        data, _ = client.recvfrom(1024)
        assert data[:4] == b"\0\5\0\1"
