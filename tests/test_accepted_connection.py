from hashlib import sha256
import json
from pathlib import Path
import socket
import struct
import sys
import time

import pytest

from deploy.accepted_connection import SynCapture, TransferCapture, enable, endpoints, observe, observe_transfer
from deploy.transfer_fixture import Access, http_handler
from gateway.agent.traffic import Traffic
import threading
import urllib.request


class Sample:
    def __init__(self, header):
        self.header = header
        self.inspected = 0

    def getpeername(self):
        return '192.0.2.8', 4567

    def getsockname(self):
        return '192.0.2.33', 8080

    def getsockopt(self, *args):
        self.inspected += 1
        return self.header


def sample():
    b = bytearray(40)
    b[0], b[9], b[32], b[33] = 0x45, 6, 0x50, 2
    b[12:16] = socket.inet_aton('192.0.2.8')
    b[16:20] = socket.inet_aton('192.0.2.33')
    struct.pack_into('!HH',b,20,4567,8080)
    return Sample(bytes(b))


def begin(root):
    capture = SynCapture(root, Traffic('192.0.2.8','192.0.2.33','tcp',8080,'egress'),
                         '/file','synthetic',9,'a'*64,Traffic,12)
    capture.start()
    return capture


def test_receipt_is_bound_to_one_accepted_socket_only(tmp_path):
    pair = sample()
    observe(tmp_path,pair,'/file',time.monotonic_ns())
    capture = begin(tmp_path)
    observe(tmp_path,pair,'/another',time.monotonic_ns())
    observe(tmp_path,pair,'/file',capture.scope['start']-1)
    assert pair.inspected == 0
    observe(tmp_path,pair,'/file',time.monotonic_ns())
    observed = capture.stop_and_save()
    assert observed.complete and observed.stopped and pair.inspected == 1
    assert observed.packets == [capture.target] and not (tmp_path/'active.json').exists()
    assert sha256(capture.path.read_bytes()).hexdigest() == observed.source
    assert bytes.fromhex(json.loads(capture.path.read_bytes())['syn']) == pair.header
    with pytest.raises(ValueError):
        begin(tmp_path)


def test_missing_and_ambiguous_requests_are_not_matches(tmp_path):
    missing = begin(tmp_path).stop_and_save()
    assert not missing.complete and missing.stopped and not missing.packets
    capture = begin(tmp_path)
    with pytest.raises(ValueError):
        begin(tmp_path)
    for _ in range(2):
        observe(tmp_path,sample(),'/file',time.monotonic_ns())
    ambiguous = capture.stop_and_save()
    assert not ambiguous.complete and not ambiguous.packets


def test_rejects_non_syn_unexpected_body_wrong_request_or_translated_source(tmp_path):
    packet = sample().header
    for wrong in (packet[:-1],packet+b'a',packet[:33]+b'\x12'+packet[34:]):
        with pytest.raises(ValueError):
            endpoints(wrong)
    with pytest.raises(ValueError):
        SynCapture(tmp_path,Traffic('192.0.2.8','192.0.2.33','tcp',8080,'egress','192.0.2.2'),
                   '/file','synthetic',8,'f'*64,Traffic,5)
    capture = begin(tmp_path)
    observe(tmp_path,sample(),'/file',time.monotonic_ns())
    replaced = json.loads(capture.path.read_bytes())
    replaced['row'] += 1
    capture.path.write_text(json.dumps(replaced))
    with pytest.raises(ValueError):
        capture.stop_and_save()
    assert not (tmp_path/'active.json').exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"),reason="Linux accepted socket TCP_SAVE_SYN")
def test_linux_receiver_uses_a_real_header_without_a_packet_socket(tmp_path):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        listener.listen()
        enable(listener)
        target = Traffic('127.0.0.1','127.0.0.1','tcp',listener.getsockname()[1],'egress')
        capture = SynCapture(tmp_path,target,'/sample','synthetic',7,'b'*64,Traffic,8)
        capture.start()
        with socket.create_connection(listener.getsockname(),timeout=3) as sender:
            conn,peer = listener.accept()
            with conn:
                assert peer == sender.getsockname()
                observe(tmp_path,conn,'/sample',time.monotonic_ns())
        observed = capture.stop_and_save()
        assert observed.complete and observed.packets == [target]


def test_transfer_capture_records_full_stream_and_rejects_early_disconnect(tmp_path):
    tmp_path.chmod(0o700)
    payload = (b"0123456789abcdef" * 4096) * 16  # 1 MiB chunked transfer
    payload_sha = sha256(payload).hexdigest()
    prefix_sha = sha256(payload[:65536]).hexdigest()
    # Far larger than the socket buffers of both sides, so a client that resets after its first read always
    # leaves the server mid-stream instead of the whole body having been queued before the reset arrives.
    aborted = b"0123456789abcdef" * (2 * 1024 * 1024)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = Access("127.0.0.1", port, {"127.0.0.1"}, http_handler({"/large.txt": payload, "/aborted.bin": aborted}, capture=tmp_path))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. Full download succeeds and emits correlated completion receipt
        cap = TransferCapture(
            tmp_path, "127.0.0.1", "127.0.0.1", port, "/large.txt",
            len(payload), payload_sha, "177591796263819392", 1, "c" * 64, 30,
        )
        cap.start()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/large.txt", timeout=10) as resp:
            got = resp.read()
        assert len(got) == len(payload)
        # The sample server writes the completion receipt on its own thread after the last chunk, so the client
        # can finish reading first. Stop the capture only once the server's receipt exists; the capture then
        # waits for the server's lock before reading it.
        deadline = time.monotonic() + 30
        while not cap.path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        obs = cap.stop_and_save()
        assert obs.complete is True and obs.stopped is True
        assert obs.bytes_sent == len(payload)
        assert obs.payload_sha256 == payload_sha
        assert obs.prefix_sha256 == prefix_sha
        assert obs.source == sha256(cap.path.read_bytes()).hexdigest()
        assert not (tmp_path / "active-transfer.json").exists()

        # 2. Mid-stream disconnect does NOT write a completion receipt
        cap2 = TransferCapture(
            tmp_path, "127.0.0.1", "127.0.0.1", port, "/aborted.bin",
            len(aborted), sha256(aborted).hexdigest(), "177591796263819392", 2, "d" * 64, 30,
        )
        cap2.start()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(b"GET /aborted.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            sock.recv(1024)
            # Abort connection early with SO_LINGER RST so server write fails
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        time.sleep(0.15)
        obs2 = cap2.stop_and_save()
        assert obs2.complete is False and obs2.stopped is True
        assert not (tmp_path / "active-transfer.json").exists()

        # 3. Concurrent SynCapture + TransferCapture use independent lock/active files without collision
        syn = SynCapture(tmp_path, Traffic("127.0.0.1", "127.0.0.1", "tcp", port, "egress"),
                         "/large.txt", "177591796263819392", 3, "e" * 64, Traffic, 30)
        tr = TransferCapture(
            tmp_path, "127.0.0.1", "127.0.0.1", port, "/large.txt",
            len(payload), payload_sha, "177591796263819392", 3, "e" * 64, 30,
        )
        syn.start()
        tr.start()
        assert (tmp_path / "active.json").exists() and (tmp_path / "active-transfer.json").exists()
        obs_tr = tr.stop_and_save()
        obs_syn = syn.stop_and_save()
        assert obs_tr.stopped is True and obs_syn.stopped is True
        assert not (tmp_path / "active.json").exists() and not (tmp_path / "active-transfer.json").exists()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
