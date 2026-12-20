"""probe_show on a bed host: one read-only Linux line, a pinned host key, and an index that never shadows a device."""

from __future__ import annotations

import json
import socket
import sys
import types
from hashlib import sha256

import pytest

from gateway import framework
from gateway.agent import jumphost_agent
from gateway.tools import _readonly_linux_problem

from test_gateway import ALICE, BOB, _lease

# The lines the read-only check of a bed host accepts and refuses. The gateway is the last gate, so a line that can
# write, execute, redirect or act on the host must be refused here whoever sends it.
ALLOWED = [
    'uname -sr; which curl nghttp h2load openssl tcpdump; ss -tlnp',
    'uname -sr',
    'id',
    'whoami',
    'hostname',
    'hostname -f',
    'uptime',
    'date',
    'date -u +%s',
    'free -m',
    'df -h',
    'df -h --total',
    'df --si',
    'du -sh /tmp',
    'ps aux',
    'ss -tlnp',
    'ss -s',
    'ss --summary',
    'netstat -tulpn',
    'arp -n',
    'which curl nghttp h2load openssl tcpdump',
    'cat /etc/os-release',
    'head -n 20 /etc/hosts',
    'tail -n 5 /etc/hosts',
    'ls -la /tmp',
    'stat /etc/hosts',
    'file /bin/sh',
    'file -bi /bin/sh',
    'file -m /usr/share/misc/magic /bin/sh',
    "grep -E '80|443' /etc/services",
    'egrep -i http /etc/services',
    'fgrep localhost /etc/hosts',
    'wc -l /etc/hosts',
    'ip addr show',
    'ip -6 route list',
    'ip -4 neigh',
    'ip link',
    'ip address',
    'ifconfig',
    'ifconfig eth0',
    'ifconfig -a',
    "sed -n '1,5p' /etc/hosts",
    "awk '{print $1}' /etc/hosts",
    'cut -d: -f1 /etc/passwd | sort | uniq -c | tr a-z A-Z',
    "find /etc -maxdepth 1 -name '*.conf'",
    'curl -V',
    'curl --version',
    'nghttp --version',
    'h2load --version',
    'openssl version',
    'openssl version -a',
    'openssl x509 -in /etc/ssl/cert.pem -noout -text -dates',
    "ss -tlnp 2>&1 | grep -E ':80|:443' | head -n 20",
    'ls /etc/nginx && cat /etc/nginx/nginx.conf | wc -l',
    'which nghttp || which curl',
]

FORBIDDEN = [
    '',
    '   ',
    'uname -a\nid',
    'echo "unclosed',
    'uname -a\\',
    'uname -a &',
    'cat /etc/hosts > /tmp/x',
    'uname -a >> /tmp/x',
    'ss -tlnp &> /tmp/x',
    'ss -tlnp 2>/tmp/err',
    'cat < /etc/hosts',
    'cat $(echo /etc/hosts)',
    'cat `echo /etc/hosts`',
    '(uname -a)',
    '{ uname -a; }',
    'uname -a # comment',
    'FOO=1 cat /etc/hosts',
    '/bin/cat /etc/hosts',
    'rm -rf /tmp/x',
    'mv /tmp/a /tmp/b',
    'cp /tmp/a /tmp/b',
    'dd if=/dev/zero of=/tmp/x',
    'cat /etc/hosts | tee /tmp/x',
    'chmod 777 /tmp/x',
    'chown root /tmp/x',
    'kill -9 1',
    'pkill python3',
    'killall nginx',
    'reboot',
    'shutdown -h now',
    'halt',
    'poweroff',
    'init 0',
    'systemctl restart nginx',
    'service nginx stop',
    'mount /dev/sda1 /mnt',
    'umount /mnt',
    'mkfs.ext4 /dev/sdb',
    'fdisk -l',
    'iptables -F',
    'ip6tables -F',
    'nft list ruleset',
    'tc qdisc del dev eth0 root',
    'sysctl -w net.ipv4.ip_forward=1',
    "python3 -c 'print(1)'",
    'python -V',
    "perl -e '1'",
    'sh -c id',
    'bash -c id',
    'su -',
    'sudo uname',
    'passwd',
    'useradd bob',
    "sed -i 's/a/b/' /tmp/f",
    "sed 's/a/b/' /tmp/f",
    "sed -n '1e id' /etc/hosts",
    "sed -n '1w /tmp/x' /etc/hosts",
    'awk \'BEGIN{system("id")}\'',
    'awk \'{print $1 > "/tmp/x"}\' /etc/hosts',
    'awk \'BEGIN{"id" | getline x}\'',
    'find /tmp -delete',
    'find /tmp -exec rm {} +',
    'find /tmp -ok echo {} ;',
    'find /tmp -fprint /tmp/x',
    'ip addr add 192.0.2.1/24 dev eth0',
    'ip route del default',
    'ip link set eth0 down',
    'ip neigh flush all',
    'ip netns list',
    'ifconfig eth0 192.0.2.1',
    'ifconfig eth0 down',
    'curl http://192.0.2.90/',
    'curl -V http://192.0.2.90/',
    'nghttp https://192.0.2.90/',
    'h2load https://192.0.2.90/',
    'openssl req -new',
    'openssl x509 -in cert.pem -out /tmp/x',
    'openssl x509 -in cert.pem -text',
    "date -s '2026-01-01'",
    'hostname evil',
    'sort -o /tmp/x /etc/hosts',
    'uniq /etc/hosts /tmp/out',
    'arp -d 192.0.2.1',
    'arp -s 192.0.2.1 00:11:22:33:44:55',
    'uname -a |',
    '| cat /etc/hosts',
    'uname -a;; id',
    "sed -n 's/a/b/e' /etc/hosts",
    "sed -n 's/a/b/gw /tmp/x' /etc/hosts",
    "sed -n '/x/w /tmp/x' /etc/hosts",
    "sed -n '$w /tmp/x' /etc/hosts",
    "sed -n '/x/e id' /etc/hosts",
    "sed -n '1r /etc/passwd' /etc/hosts",
    "sed -n -e '1R /etc/passwd' /etc/hosts",
    "sed -n -e 'p;1w /tmp/x' /etc/hosts",
    "sed --quiet --expression='2W /tmp/x' /etc/hosts",
    'ss -K',
    'ss -K dst 192.0.2.1',
    'ss --kill',
    'ss --ki',
    'ss -tlnpK',
    'file -C -m /tmp/x',
    'file --compile -m /tmp/x',
    'file --co -m /tmp/x',
    'df --sync',
    'df --sy',
    'uname -a \\\\',
]


def test_the_lines_that_only_read_are_accepted():
    for line in ALLOWED:
        assert _readonly_linux_problem(line) is None, line


def test_a_line_that_can_write_execute_redirect_or_act_is_refused():
    for line in FORBIDDEN:
        assert _readonly_linux_problem(line) is not None, line


HOSTS = "\n[env]\nclientc = 192.0.2.31\nclientd = 192.0.2.34\nserver213 = 192.0.2.213\n"


def _with_hosts(gw, ssh_ips=None):
    path = gw.cfg.conf_path
    text = path.read_text()
    if ssh_ips:
        text = text.replace("ssh_ips = 127.0.0.1, 127.0.0.2", "ssh_ips = " + ", ".join(ssh_ips))
    path.write_text(text + HOSTS)


def test_probe_show_reads_a_bed_host_beyond_the_devices(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _with_hosts(gw)
    lease = _lease(gw)
    sent = []

    def agent(_cfg, req, **kw):
        sent.append(req)
        return {"command": req["command"], "host": req["host"], "output": "Linux 5.15\n", "reached_device": True}
    monkeypatch.setattr(framework, "agent_call", agent)
    out = gw.call(ALICE, "probe_show", {**lease, "command": "  uname -sr  ", "device_index": 2})
    assert out["ok"] and out["output"] == "Linux 5.15\n" and out["host"] == "clientc"
    assert out["reached_device"] is True
    assert [(r["op"], r["host"], r["ip"], r["command"]) for r in sent] == [
        ("host_probe", "clientc", "192.0.2.31", "uname -sr")]
    assert sent[0]["pins"] == str(gw.cfg.state_dir / "bed_host_key_pins.json")
    assert sent[0]["apv_src"] == str(gw.cfg.apv_src)
    again = gw.call(ALICE, "probe_show", {**lease, "command": "ss -tlnp", "device_index": 7})
    assert again["ok"] and sent[1]["host"] == "server213" and sent[1]["ip"] == "192.0.2.213"


def test_a_long_host_line_is_passed_whole(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _with_hosts(gw)
    sent = []
    monkeypatch.setattr(framework, "agent_call", lambda _c, req, **kw: (
        sent.append(req["command"]) or {"output": "x", "host": req["host"]}))
    command = "cat " + " ".join(["/etc/hosts"] * 600)
    assert gw.call(ALICE, "probe_show", {**_lease(gw), "command": command, "device_index": 2})["ok"]
    assert sent == [command]


def test_a_line_for_one_kind_of_target_is_refused_by_the_other(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _with_hosts(gw)
    lease = _lease(gw)
    calls = []
    monkeypatch.setattr(framework, "agent_call", lambda *a, **kw: calls.append(a) or {"output": "x"})
    host_with_a_device_line = gw.call(ALICE, "probe_show", {**lease, "command": "show version", "device_index": 2})
    assert not host_with_a_device_line["ok"] and "read-only Linux check" in host_with_a_device_line["error"]
    device_with_a_host_line = gw.call(ALICE, "probe_show", {**lease, "command": "uname -sr", "device_index": 0})
    assert not device_with_a_host_line["ok"] and "show/get" in device_with_a_host_line["error"]
    writing = gw.call(ALICE, "probe_show", {**lease, "command": "sed -n '1w /tmp/x' /etc/hosts", "device_index": 2})
    assert not writing["ok"] and "read-only Linux check" in writing["error"]
    assert calls == []


def test_an_index_that_is_neither_a_device_nor_a_host_names_what_is_allowed(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _with_hosts(gw)
    lease = _lease(gw)
    monkeypatch.setattr(framework, "agent_call", lambda *a, **kw: {"output": "x"})
    for index in (10, 99):
        out = gw.call(ALICE, "probe_show", {**lease, "command": "uname", "device_index": index})
        assert not out["ok"]
        assert f"device_index {index}" in out["error"] and "0-1 (devices)" in out["error"]
        assert "2-9 (bed hosts)" in out["error"]
    path = gw.cfg.conf_path
    path.write_text(path.read_text().replace("clientd = 192.0.2.34\n", ""))
    missing = gw.call(ALICE, "probe_show", {**lease, "command": "uname", "device_index": 3})
    assert not missing["ok"] and "clientd" in missing["error"] and "[env]" in missing["error"]


def test_a_caller_without_the_lease_is_told_nothing_of_an_unreadable_conf(fake_env):
    gw = fake_env["gateway"]
    asked = {**_lease(gw), "command": "show version"}
    stranger = gw.call(BOB, "probe_show", asked)
    assert stranger["ok"] is False
    gw.cfg.conf_path.unlink()
    assert gw.call(BOB, "probe_show", asked) == stranger
    holder = gw.call(ALICE, "probe_show", asked)
    assert holder["ok"] is False and holder["stage"] == "probe" and holder["reached_device"] is False


def test_a_device_keeps_its_index_when_the_bed_has_more_than_two(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _with_hosts(gw, ssh_ips=["127.0.0.1", "127.0.0.2", "127.0.0.3"])
    lease = _lease(gw)
    reads = []
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: (
        reads.append((cmd, idx)) or {"command": cmd, "output": "ok", "reached_device": True}))
    monkeypatch.setattr(framework, "agent_call", lambda *a, **kw: pytest.fail("the third device is not a host"))
    assert gw.call(ALICE, "probe_show", {**lease, "command": "show version", "device_index": 2})["ok"]
    assert reads == [("show version", 2)]
    refused = gw.call(ALICE, "probe_show", {**lease, "command": "uname", "device_index": 2})
    assert not refused["ok"] and "show/get" in refused["error"]
    # The hosts begin after the three devices: index 3 is the second host of the fixed list.
    monkeypatch.setattr(framework, "agent_call", lambda _c, req, **kw: {"output": "x", "host": req["host"]})
    assert gw.call(ALICE, "probe_show", {**lease, "command": "uname", "device_index": 3})["host"] == "clientd"


def test_a_malformed_agent_reply_is_not_passed_on(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _with_hosts(gw)
    lease = _lease(gw)
    monkeypatch.setattr(framework, "agent_call", lambda *a, **kw: {"output": 5})
    out = gw.call(ALICE, "probe_show", {**lease, "command": "uname", "device_index": 2})
    assert not out["ok"] and "malformed host probe fields" in out["error"]


class FakeKey:
    def __init__(self, material):
        self.material = material

    def get_name(self):
        return "ssh-ed25519"

    def asbytes(self):
        return self.material


class FakeChannel:
    def __init__(self, chunks, errors):
        self.chunks, self.errors, self.ran = list(chunks), list(errors), []

    def settimeout(self, _seconds):
        pass

    def exec_command(self, command):
        self.ran.append(command)

    def recv_ready(self):
        return bool(self.chunks)

    def recv(self, _size):
        return self.chunks.pop(0)

    def recv_stderr_ready(self):
        return bool(self.errors)

    def recv_stderr(self, _size):
        return self.errors.pop(0)

    def exit_status_ready(self):
        return True


def _fake_paramiko(monkeypatch, *, key=b"key-1", chunks=(b"Linux 5.15\n",), errors=()):
    state = types.SimpleNamespace(logins=[], channel=FakeChannel(chunks, errors), closed=0)

    class Transport:
        def __init__(self, _sock):
            pass

        def start_client(self, timeout=None):
            pass

        def get_remote_server_key(self):
            return FakeKey(key)

        def auth_password(self, user, password):
            state.logins.append((user, password))

        def open_session(self, timeout=None):
            return state.channel

        def close(self):
            state.closed += 1
    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace(Transport=Transport))
    monkeypatch.setattr(socket, "create_connection", lambda address, timeout=None: object())
    return state


def _framework_with_a_host_login(tmp_path):
    lib = tmp_path / "apv" / "lib"
    lib.mkdir(parents=True)
    (lib / "ssh_server.py").write_text(
        "def login(client, host):\n    client.connect(hostname=host, username='bedhost', password='synthetic-secret')\n")
    return tmp_path / "apv"


def _host_request(apv, pins, command="uname -sr"):
    return {"op": "host_probe", "host": "clientc", "ip": "192.0.2.31", "command": command,
            "apv_src": str(apv), "pins": str(pins)}


def test_a_bed_host_key_is_pinned_at_the_first_login_and_a_changed_key_gets_no_login(tmp_path, monkeypatch):
    apv, pins = _framework_with_a_host_login(tmp_path), tmp_path / "pins.json"
    first = _fake_paramiko(monkeypatch, key=b"key-1")
    reply = jumphost_agent.op_host_probe(_host_request(apv, pins))
    assert reply == {"command": "uname -sr", "host": "clientc", "output": "Linux 5.15\n", "reached_device": True}
    assert first.logins == [("bedhost", "synthetic-secret")] and first.channel.ran == ["uname -sr"]
    assert json.loads(pins.read_text()) == {"192.0.2.31": "ssh-ed25519:" + sha256(b"key-1").hexdigest()}
    assert first.closed == 1
    same = _fake_paramiko(monkeypatch, key=b"key-1")
    assert jumphost_agent.op_host_probe(_host_request(apv, pins))["output"] == "Linux 5.15\n"
    assert len(same.logins) == 1
    changed = _fake_paramiko(monkeypatch, key=b"key-2")
    refused = jumphost_agent.op_host_probe(_host_request(apv, pins))
    assert refused == {"error": "host_key_mismatch", "host": "clientc", "reached_device": False}
    assert changed.logins == [] and changed.channel.ran == [] and changed.closed == 1
    assert json.loads(pins.read_text()) == {"192.0.2.31": "ssh-ed25519:" + sha256(b"key-1").hexdigest()}


def test_a_long_host_reply_is_read_whole_and_stderr_follows_stdout(tmp_path, monkeypatch):
    apv, pins = _framework_with_a_host_login(tmp_path), tmp_path / "pins.json"
    _fake_paramiko(monkeypatch, chunks=[b"a" * 65536] * 5)
    large = jumphost_agent.op_host_probe(_host_request(apv, pins))
    assert len(large["output"]) == 5 * 65536 and "truncated" not in large
    _fake_paramiko(monkeypatch, chunks=[b"out"], errors=[b"err\n"])
    both = jumphost_agent.op_host_probe(_host_request(apv, pins))
    assert both["output"] == "out\nerr\n" and "truncated" not in both
