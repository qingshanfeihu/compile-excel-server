"""Read-only sample downloads on an isolated IPv4 lab network, without system accounts."""
import argparse
import hashlib
import hmac
import ipaddress
import json
import netrc
import os
from pathlib import Path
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


class DatagramServer(Restricted, socketserver.ThreadingUDPServer):
    pass


class ControlServer(Restricted, socketserver.ThreadingTCPServer):
    allow_reuse_address = True


class Tftp(socketserver.BaseRequestHandler):
    def handle(self):
        request, _ = self.request
        if request[:2] != b"\0\1" or not request.endswith(b"\0") or len(request) > 512:
            return
        words = request[2:-1].split(b"\0")
        if len(words) < 2 or words[1].lower() != b"octet":
            return
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as data:
            data.bind((self.server.server_address[0], 0))
            data.settimeout(3)
            data.connect(self.client_address)
            route = self.server.route
            if words[0] not in (route, route[1:]):
                data.send(b"\0\5\0\1absent\0")
                return
            # Decline optional extensions by sending the first ordinary DATA block.
            for index in range(0, len(self.server.payload) + 1, 512):
                counter = struct.pack("!H", index // 512 + 1)
                data.send(b"\0\3" + counter + self.server.payload[index:index + 512])
                if data.recv(5) != b"\0\4" + counter:
                    return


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
        return ftp, DatagramServer(bind, clients, settings["tftp"], Tftp)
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
