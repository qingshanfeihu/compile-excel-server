"""Read-only sample downloads on an isolated IPv4 lab network, without system accounts."""
import argparse
import hashlib
import hmac
import ipaddress
import json
import netrc
import os
from pathlib import Path
import queue
import re
import secrets
import socket
import socketserver
import stat
import struct
import threading


def require(valid):
    if not valid:
        raise ValueError("invalid sample download registration")


def owned(path, directory=False):
    metadata = path.lstat()
    require((stat.S_ISDIR if directory else stat.S_ISREG)(metadata.st_mode)
            and metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o077)


def address(value):
    ip = ipaddress.IPv4Address(value)
    require(ip.is_private and not ip.is_unspecified and not ip.is_multicast)
    return str(ip)


def registration(base):
    owned(base, True)
    owned(base / "downloads.json")
    document = json.loads((base / "downloads.json").read_bytes())
    bind = address(document["bind"])
    clients = {address(ip) for ip in document["clients"]}
    require(bind in clients and len(clients) <= 32)
    settings = {}
    for transport in ("ftp", "tftp"):
        config = document[transport]
        path = config["path"]
        require(type(config["port"]) is int and 1024 <= config["port"] <= 65535)
        require(re.fullmatch(r"/[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}", path))
        file = base / path[1:]
        owned(file)
        require(file.stat().st_size <= 1024 * 1024)
        data = file.read_bytes()
        require(len(data) == config["bytes"] and hashlib.sha256(data).hexdigest() == config["sha256"])
        settings[transport] = (config["port"], path.encode("ascii"), data)
    return bind, clients, settings


def initialize(base):
    bind, _, _ = registration(base)
    with (base / "reader.netrc").open("x", encoding="ascii") as stream:
        stream.write("machine %s login sample password %s\n" % (bind, secrets.token_urlsafe(32)))


class Restricted:
    daemon_threads = True

    def __init__(self, bind, clients, setting, handler):
        self.clients = clients
        self.slots = threading.BoundedSemaphore(8)
        port, self.route, self.payload = setting
        super().__init__((bind, port), handler)

    def verify_request(self, request, client_address):
        return client_address[0] in self.clients and self.slots.acquire(False)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        except OSError:
            pass
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # A client may close either data channel at any time. Never log its input.
        pass


class ControlServer(Restricted, socketserver.ThreadingTCPServer):
    allow_reuse_address = True


class TftpServer:
    """Thread-safe single-port UDP TFTP multiplexer replying from its bound socket."""

    timeout = 3.0
    max_retransmits = 2
    queue_limit = 16

    def __init__(self, bind, clients, setting):
        self.clients = clients
        self.slots = threading.BoundedSemaphore(8)
        port, self.route, self.payload = setting
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.socket.bind((bind, port))
        except Exception:
            self.socket.close()
            raise
        self.server_address = self.socket.getsockname()
        self.sessions = {}
        self._sessions_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._stop = threading.Event()
        self._done = threading.Event()
        self._done.set()

    def _send(self, datagram, client_address):
        with self._send_lock:
            self.socket.sendto(datagram, client_address)

    def _serve_session(self, client_address, filename, inbox):
        try:
            if filename not in (self.route, self.route[1:]):
                self._send(b"\x00\x05\x00\x01absent\x00", client_address)
                return
            # Decline optional extensions by sending the first ordinary DATA block.
            for index in range(0, len(self.payload) + 1, 512):
                if self._stop.is_set():
                    return
                counter = struct.pack("!H", index // 512 + 1)
                datagram = b"\x00\x03" + counter + self.payload[index:index + 512]
                expected_ack = b"\x00\x04" + counter
                acked = False
                for _ in range(self.max_retransmits + 1):
                    if self._stop.is_set():
                        return
                    self._send(datagram, client_address)
                    try:
                        reply = inbox.get(timeout=self.timeout)
                    except queue.Empty:
                        continue
                    if reply is None or reply[:2] == b"\x00\x05":
                        return
                    if reply == expected_ack:
                        acked = True
                        break
                if not acked:
                    return
        except OSError:
            return
        finally:
            with self._sessions_lock:
                if self.sessions.get(client_address) is inbox:
                    self.sessions.pop(client_address, None)
            self.slots.release()

    def _dispatch(self, packet, client_address):
        if client_address[0] not in self.clients:
            return
        opcode = packet[:2]
        if opcode in (b"\x00\x04", b"\x00\x05"):
            with self._sessions_lock:
                inbox = self.sessions.get(client_address)
            if inbox is not None:
                try:
                    inbox.put_nowait(packet)
                except queue.Full:
                    pass
            return
        if opcode != b"\x00\x01" or not packet.endswith(b"\x00") or len(packet) > 512:
            return
        words = packet[2:-1].split(b"\x00")
        if len(words) < 2 or words[1].lower() != b"octet":
            return
        with self._sessions_lock:
            if self._stop.is_set() or client_address in self.sessions:
                return
            if not self.slots.acquire(False):
                return
            inbox = queue.Queue(maxsize=self.queue_limit)
            self.sessions[client_address] = inbox
        try:
            threading.Thread(
                target=self._serve_session,
                args=(client_address, words[0], inbox),
                daemon=True,
            ).start()
        except Exception:
            with self._sessions_lock:
                self.sessions.pop(client_address, None)
            self.slots.release()

    def serve_forever(self, poll_interval=0.2):
        self._done.clear()
        try:
            if self._stop.is_set():
                return
            try:
                self.socket.settimeout(poll_interval)
            except OSError:
                if self._stop.is_set():
                    return
                raise
            while not self._stop.is_set():
                try:
                    packet, client_address = self.socket.recvfrom(1024)
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop.is_set():
                        break
                    continue
                self._dispatch(packet, client_address)
        finally:
            self._done.set()

    def shutdown(self):
        self._stop.set()
        with self._sessions_lock:
            queues = list(self.sessions.values())
        for inbox in queues:
            try:
                inbox.put_nowait(None)
            except queue.Full:
                pass
        self._done.wait()

    def server_close(self):
        self._stop.set()
        self.socket.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.server_close()


class Ftp(socketserver.StreamRequestHandler):
    timeout = 8

    def reply(self, text):
        self.wfile.write(text.encode("ascii") + b"\r\n")

    def handle(self):
        username = None
        authenticated = False
        passive = None
        bind = self.server.server_address[0]
        self.reply("220 Sample downloads")
        try:
            for _ in range(32):
                raw = self.rfile.readline(514)
                if not raw.endswith(b"\r\n") or len(raw) > 512:
                    return
                verb, _, arg = raw[:-2].partition(b" ")
                verb = verb.upper()
                if verb == b"QUIT":
                    self.reply("221 Closing")
                    return
                if not authenticated:
                    if verb == b"USER" and username is None:
                        username = arg
                        self.reply("331 Password required")
                        continue
                    if (verb != b"PASS" or username is None or
                            not hmac.compare_digest(username, self.server.reader[0]) or
                            not hmac.compare_digest(arg, self.server.reader[1])):
                        self.reply("530 Login rejected")
                        return
                    authenticated = True
                    self.reply("230 Logged in")
                    continue
                if verb == b"PWD":
                    self.reply('257 "/"')
                elif verb == b"TYPE" and arg == b"I":
                    self.reply("200 Binary")
                elif verb in (b"EPSV", b"PASV") and not arg and passive is None:
                    passive = socket.socket()
                    passive.settimeout(6)
                    passive.bind((bind, 0))
                    passive.listen(1)
                    port = passive.getsockname()[1]
                    if verb == b"EPSV":
                        self.reply("229 Entering Extended Passive Mode (|||%d|)" % port)
                    else:
                        self.reply("227 Entering Passive Mode (%s,%d,%d)" % (bind.replace(".", ","), port//256, port%256))
                elif verb in (b"SIZE", b"RETR") and arg in (self.server.route, self.server.route[1:]):
                    if verb == b"SIZE":
                        self.reply("213 %d" % len(self.server.payload))
                    elif passive is None:
                        self.reply("425 Use passive mode")
                    else:
                        self.reply("150 Sending sample")
                        connection, client = passive.accept()
                        with connection:
                            if client[0] != self.client_address[0]:
                                return
                            connection.settimeout(5)
                            connection.sendall(self.server.payload)
                        self.reply("226 Complete")
                        return
                else:
                    self.reply("550 Unavailable")
        finally:
            if passive is not None:
                passive.close()


def servers(base):
    bind, clients, settings = registration(base)
    login = base / "reader.netrc"
    owned(login)
    account, _, password = netrc.netrc(str(login)).authenticators(bind)
    ftp = ControlServer(bind, clients, settings["ftp"], Ftp)
    ftp.reader = (account.encode("ascii"), password.encode("ascii"))
    try:
        return ftp, TftpServer(bind, clients, settings["tftp"])
    except Exception:
        ftp.server_close()
        raise


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("initialize", "serve"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.action == "initialize":
        initialize(args.directory)
    else:
        control, datagrams = servers(args.directory)
        with control, datagrams:
            threading.Thread(target=datagrams.serve_forever, daemon=True).start()
            control.serve_forever()
