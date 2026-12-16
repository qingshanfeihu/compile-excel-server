from hashlib import sha256
import json
from pathlib import Path
import socket
import struct
import sys
import time

import pytest

from deploy.accepted_connection import SynCapture, enable, endpoints, observe
from gateway.agent.traffic import Traffic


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
