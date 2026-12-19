"""Collect the initial packet of a single authorized test download on the accepting socket.

No packet socket, promiscuous interface, client credentials or payload are used.
Only an unambiguous matching GET between the call's start and stop can be reported.
"""
from contextlib import contextmanager
from hashlib import sha256
from ipaddress import IPv4Address
from pathlib import Path
from types import SimpleNamespace
import fcntl
import json
import os
import re
import socket
import stat
import struct
import sys
import time


def require(value):
    if not value:
        raise ValueError("unverified connection receipt")


def enable(listener):
    require(sys.platform.startswith("linux") and listener.family == socket.AF_INET)
    # Linux UAPI include/uapi/linux/tcp.h. Some Python builds lack these constants.
    option = getattr(socket, "TCP_SAVE_SYN", 27)
    listener.setsockopt(socket.IPPROTO_TCP, option, 1)
    require(listener.getsockopt(socket.IPPROTO_TCP, option) == 1)


def endpoints(packet):
    require(isinstance(packet, bytes) and 40 <= len(packet) <= 120 and packet[0] >> 4 == 4 and packet[9] == 6)
    tcp = (packet[0] & 15) * 4
    require(20 <= tcp <= 60 and len(packet) >= tcp + 20)
    tcp_header = (packet[tcp+12] >> 4) * 4
    require(20 <= tcp_header <= 60 and tcp + tcp_header == len(packet))
    require(packet[tcp+13] & 0x17 == 2)
    source_port, port = struct.unpack_from("!HH", packet, tcp)
    return (str(IPv4Address(packet[12:16])), source_port), (str(IPv4Address(packet[16:20])), port)


def identity(content):
    return sha256(content).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)+"\n").encode()


@contextmanager
def _exclusive_file(directory, lock_name, active_name):
    info = directory.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077)
    fd = os.open(directory/lock_name, os.O_NOFOLLOW | os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield directory/active_name
    finally:
        os.close(fd)


@contextmanager
def exclusive(directory):
    with _exclusive_file(directory, "receiver.lock", "active.json") as active:
        yield active


@contextmanager
def exclusive_transfer(directory):
    with _exclusive_file(directory, "transfer.lock", "active-transfer.json") as active:
        yield active


def publish(path, payload):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(payload)
        file.flush()
        os.fsync(file.fileno())


def observe(directory, connection, path, accepted):
    """Called by the sample server after routing the GET and before sending its response."""
    peer, local = connection.getpeername(), connection.getsockname()
    with exclusive(directory) as active:
        if not active.exists():
            return
        scope = json.loads(active.read_bytes())
        if (scope["source"],scope["destination"],scope["port"],scope["route"]) != (peer[0],local[0],local[1],path):
            return
        if not scope["start"] <= accepted <= time.monotonic_ns() <= scope["deadline"]:
            return
        identifier = scope["correlation"]
        require(re.fullmatch("[0-9a-f]{64}",identifier))
        header = connection.getsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_SAVED_SYN", 28), 256)
        require(endpoints(header) == (peer,local))
        record = dict(scope, accepted_ns=accepted, source_port=peer[1], sha256=identity(header),
                      syn=header.hex())
        fd = os.open(directory/(identifier+".jsonl"),os.O_WRONLY | os.O_NOFOLLOW | os.O_APPEND | os.O_CREAT,0o600)
        with os.fdopen(fd,"ab") as saved:
            saved.write(encoded(record))
            saved.flush()
            os.fsync(saved.fileno())


class SynCapture:
    def __init__(self, directory, target, route, item, row, correlation, traffic, timeout):
        self.base, self.target, self.traffic = Path(directory), target, traffic
        require(type(row) is int and row>0 and type(timeout) is int and 0 < timeout <= 600)
        require(re.fullmatch("[0-9a-f]{64}",correlation) and target.protocol == "tcp"
                and target.direction == "egress" and target.translated_source in (None, target.source))
        require(re.fullmatch(r"/[A-Za-z0-9._/-]{1,160}",route) and ".." not in route.split("/"))
        self.scope = dict(item=item,row=row,correlation=correlation,source=target.source,destination=target.destination,
                          port=target.port,route=route)
        self.path = self.base/(correlation+".jsonl")
        self.timeout = timeout
        self.started = False

    def start(self):
        with exclusive(self.base) as active:
            require(not self.started and not self.path.exists() and not active.exists())
            start = time.monotonic_ns()
            self.scope.update(start=start,deadline=start+self.timeout*1000000000)
            publish(active,encoded(self.scope))
            self.started = True

    def stop_and_save(self):
        with exclusive(self.base) as active:
            require(self.started and active.read_bytes()==encoded(self.scope))
            active.unlink()
            self.started=False
            end=time.monotonic_ns()
            result=SimpleNamespace(item=self.scope["item"],row=self.scope["row"],correlation=self.scope["correlation"],
                                   complete=False,stopped=True,packets=[],source=None)
            if not self.path.exists():
                return result
            require(not self.path.is_symlink() and self.path.stat().st_size <= 65536)
            content=self.path.read_bytes()
            result.source=identity(content)
            records=content.splitlines()
            if len(records)!=1:
                return result
            observed=json.loads(records[0])
            require(all(observed.get(k)==value for k,value in self.scope.items()))
            require(self.scope["start"] <= observed["accepted_ns"] <= min(end,self.scope["deadline"]))
            packet=bytes.fromhex(observed["syn"])
            require(identity(packet)==observed["sha256"])
            peer,local=endpoints(packet)
            require(peer==(self.target.source,observed["source_port"]) and local==(self.target.destination,self.target.port))
            if self.target.translated_source is not None:
                result.packets=[self.traffic(peer[0],local[0],"tcp",local[1],"egress",self.target.translated_source)]
            else:
                result.packets=[self.traffic(peer[0],local[0],"tcp",local[1],"egress")]
            result.complete=True
            return result


def observe_transfer(directory, connection, path, accepted, bytes_sent, payload_sha256, prefix_sha256):
    """Called by the sample server ONLY after streaming and flushing the full HTTP body."""
    peer, local = connection.getpeername(), connection.getsockname()
    completed = time.monotonic_ns()
    with exclusive_transfer(Path(directory)) as active:
        if not active.exists():
            return
        scope = json.loads(active.read_bytes())
        if (scope["source"], scope["destination"], scope["port"], scope["route"]) != (peer[0], local[0], local[1], path):
            return
        if not scope["start"] <= accepted <= completed <= scope["deadline"]:
            return
        identifier = scope["correlation"]
        require(re.fullmatch("[0-9a-f]{64}", identifier))
        require(type(bytes_sent) is int and bytes_sent >= 0)
        require(re.fullmatch("[0-9a-f]{64}", payload_sha256) and re.fullmatch("[0-9a-f]{64}", prefix_sha256))
        record = dict(scope, accepted_ns=accepted, completed_ns=completed, source_port=peer[1],
                      bytes_sent=bytes_sent, payload_sha256=payload_sha256, prefix_sha256=prefix_sha256)
        fd = os.open(Path(directory)/(identifier+".transfer.jsonl"),
                     os.O_WRONLY | os.O_NOFOLLOW | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "ab") as saved:
            saved.write(encoded(record))
            saved.flush()
            os.fsync(saved.fileno())


class TransferCapture:
    def __init__(self, directory, source_ip, destination_ip, port, route, expected_bytes,
                 expected_sha256, item, row, correlation, timeout):
        self.base = Path(directory)
        require(type(row) is int and row > 0 and type(timeout) is int and 0 < timeout <= 600)
        require(type(port) is int and 1 <= port <= 65535)
        require(type(expected_bytes) is int and expected_bytes > 0)
        require(re.fullmatch("[0-9a-f]{64}", correlation) and re.fullmatch("[0-9a-f]{64}", expected_sha256))
        require(re.fullmatch(r"/[A-Za-z0-9._/-]{1,160}", route) and ".." not in route.split("/"))
        src = str(IPv4Address(source_ip))
        dst = str(IPv4Address(destination_ip))
        self.scope = dict(item=item, row=row, correlation=correlation, source=src, destination=dst,
                          port=port, route=route, expected_bytes=expected_bytes, expected_sha256=expected_sha256)
        self.path = self.base/(correlation+".transfer.jsonl")
        self.timeout = timeout
        self.started = False

    def start(self):
        with exclusive_transfer(self.base) as active:
            require(not self.started and not self.path.exists() and not active.exists())
            start = time.monotonic_ns()
            self.scope.update(start=start, deadline=start+self.timeout*1000000000)
            publish(active, encoded(self.scope))
            self.started = True

    def stop_and_save(self):
        with exclusive_transfer(self.base) as active:
            require(self.started and active.read_bytes() == encoded(self.scope))
            active.unlink()
            self.started = False
            end = time.monotonic_ns()
            result = SimpleNamespace(item=self.scope["item"], row=self.scope["row"],
                                     correlation=self.scope["correlation"], complete=False, stopped=True,
                                     bytes_sent=None, payload_sha256=None, prefix_sha256=None, source=None)
            if not self.path.exists():
                return result
            require(not self.path.is_symlink() and self.path.stat().st_size <= 65536)
            content = self.path.read_bytes()
            result.source = identity(content)
            records = content.splitlines()
            if len(records) != 1:
                return result
            observed = json.loads(records[0])
            require(all(observed.get(k) == value for k, value in self.scope.items()))
            require(self.scope["start"] <= observed["accepted_ns"] <= observed["completed_ns"] <= min(end, self.scope["deadline"]))
            require(re.fullmatch("[0-9a-f]{64}", observed.get("prefix_sha256", "")))
            if (observed.get("bytes_sent") != self.scope["expected_bytes"]
                    or observed.get("payload_sha256") != self.scope["expected_sha256"]):
                return result
            result.bytes_sent = observed["bytes_sent"]
            result.payload_sha256 = observed["payload_sha256"]
            result.prefix_sha256 = observed["prefix_sha256"]
            result.complete = True
            return result
