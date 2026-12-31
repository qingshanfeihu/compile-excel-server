"""probe_show on a bed host: one read-only Linux line, a pinned host key, an index that never shadows a device, and a
host that follows the devices at an index of the bed or is named."""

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

from conftest import BUILD
from test_gateway import ALICE, BOB, _lease

# The lines the read-only check of a bed host accepts and refuses. The gateway is the last gate, so a line that can
# write, execute, redirect or act on the host must be refused here whoever sends it.
ALLOWED = [
    "sed --quiet --expression='1,5p' /etc/hosts",
    "sed --silent --expression '1p' /etc/hosts",
    "sed -ne'1p' /etc/hosts",
    "sed -n -- '1p' /etc/hosts",
    "awk --field-separator=: --source='{print $1}' /etc/passwd",
    "awk --field-separator : --source '{print $1}' /etc/passwd",
    "awk -F: '{print $1}' /etc/passwd",
    'date --date=now +%s',
    'date --date now +%s',
    'date -udnow +%s',
    'sort --key=1 /etc/hosts',
    'sort --key 1 /etc/hosts',
    'sort -nk1 /etc/hosts',
    'uniq --skip-fields=1 /etc/hosts',
    'uniq --skip-fields 1 /etc/hosts',
    'uniq -cf1 /etc/hosts',
    "grep --regexp='--output' /etc/hosts",
    'grep -- --output /etc/hosts',
    'cat -- --output',
    'ls --color=never /etc/hosts',
    'file --magic-file=/usr/share/misc/magic /bin/sh',
    'file --magic-file /usr/share/misc/magic /bin/sh',
    'ss --tcp --numeric',
    'df --no-sync --total',
    'arp --numeric',
    'openssl x509 -in /etc/ssl/cert.pem -noout -subject -nameopt RFC2253',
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
    'awk \'@include "/tmp/example"\'',
    'awk \'@load "example"\'',
    "sed -n '1w /tmp/example' -e p /etc/hosts",
    'sed -n --in=.bak p /etc/hosts',
    'sed -n --in-place=.bak p /etc/hosts',
    'sed --qui -n p /etc/hosts',
    'sed -n --ex p /etc/hosts',
    'sed -ni.bak p /etc/hosts',
    'sed -n --fil=/tmp/script /etc/hosts',
    'sed -n --file /tmp/script /etc/hosts',
    'sed -n --expression -- --in-place p /etc/hosts',
    'sort --out=/tmp/example /etc/hosts',
    'sort --output /tmp/example /etc/hosts',
    'sort -no/tmp/example /etc/hosts',
    'sort --compress-prog=/bin/false /etc/hosts',
    'sort --compress-program /bin/false /etc/hosts',
    'sort --ke=1 /etc/hosts',
    'date --s=now',
    'date --set now',
    'date -usnow',
    'date --da=now',
    'date --date -- --set now',
    'awk --fil=/tmp/example',
    'awk --file /tmp/example',
    'awk --incl=/tmp/example',
    'awk --load /tmp/example',
    'awk -bf/tmp/example',
    'awk -bl/tmp/example',
    'awk -Wfile=/tmp/example',
    "awk --dum=/tmp/example '{print $1}'",
    "awk --profile=/tmp/example '{print $1}'",
    'awk --field-separator -- --file /tmp/example',
    'arp --set=192.0.2.1',
    'arp --de=192.0.2.1',
    'arp --file=/tmp/example',
    'ss -D/tmp/example',
    'ss --diag=/tmp/example',
    'ss --di=/tmp/example',
    'ss -F -- -K',
    'file -m -- --compile /tmp/example',
    'file --magic-file -- -C /tmp/example',
    'file --co=/tmp/example',
    'df --syn',
    'uniq --skip-fields=1 /etc/hosts /tmp/example',
    'uniq -cf1 /etc/hosts /tmp/example',
    'uniq --skip-f=1 /etc/hosts',
    'openssl x509 --noout',
    'openssl x509 -in -noout',
    'openssl x509 -noout --out=/tmp/example',
    'ls --color=never --unknown',
    'grep --reg=foo /etc/hosts',
    'wc --lin /etc/hosts',
    'find /etc --unknown',
    'ip --foo addr show',
    'hostname --fq',
    'curl --ver',
    'nghttp --ver',
    'h2load --ver',
    'sed -n $OPTION p /etc/hosts',
    'sort "$OPTION" /etc/hosts',
    'sort --o* /etc/hosts',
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
    assert out["device_index"] == 2 and out["reached_device"] is True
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


# The hosts of the fixed order, each with an address of its own, and the number of devices as the bed has them.
FIXED_ORDER = ("clientc", "clientd", "cliente", "routera", "routerb", "server213", "server231", "server232")


def _bed(gw, devices=2, *, extra=(), marks=()):
    """A conf with this many devices that declares all eight hosts of the fixed order, then the extra hosts."""
    path = gw.cfg.conf_path
    text = path.read_text().replace("ssh_ips = 127.0.0.1, 127.0.0.2",
                                    "ssh_ips = " + ", ".join(f"127.0.0.{n}" for n in range(1, devices + 1)))
    if marks:
        text = text.replace("[comm]\n", "[comm]\nmarks = exec%%" + ",".join(marks) + "\n", 1)
    hosts = [f"{name} = 192.0.2.{20 + n}" for n, name in enumerate(FIXED_ORDER)]
    hosts += [f"{name} = 192.0.2.{60 + n}" for n, name in enumerate(extra)]
    path.write_text(text + "\n[env]\n" + "\n".join(hosts) + "\n")


def _hosts_agent(monkeypatch):
    """An agent that answers every host read and does not echo the host: the answer's host is the gateway's own."""
    sent = []

    def agent(_cfg, req, **kw):
        sent.append(req)
        return {"command": req["command"], "output": "Linux 5.15\n", "reached_device": True}
    monkeypatch.setattr(framework, "agent_call", agent)
    return sent


def _at(name):
    return name, f"192.0.2.{20 + FIXED_ORDER.index(name)}"


def test_with_two_devices_the_hosts_keep_the_indexes_2_to_9_that_callers_send(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _bed(gw, devices=2)
    lease, sent = _lease(gw), _hosts_agent(monkeypatch)
    for position, name in enumerate(FIXED_ORDER):
        out = gw.call(ALICE, "probe_show", {**lease, "command": "uname -sr", "device_index": 2 + position})
        assert out["ok"] and out["device_index"] == 2 + position and out["host"] == name, out
    assert [(r["host"], r["ip"]) for r in sent] == [_at(name) for name in FIXED_ORDER]


def test_with_three_devices_index_2_is_a_device_and_the_hosts_are_3_to_10(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _bed(gw, devices=3)
    lease, sent, reads = _lease(gw), _hosts_agent(monkeypatch), []
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: (
        reads.append((cmd, idx)) or {"command": cmd, "output": "ok", "reached_device": True}))
    device = gw.call(ALICE, "probe_show", {**lease, "command": "show version", "device_index": 2})
    assert device["ok"] and device["device_index"] == 2 and "host" not in device
    assert reads == [("show version", 2)] and sent == []
    refused = gw.call(ALICE, "probe_show", {**lease, "command": "uname", "device_index": 2})
    assert not refused["ok"] and "show/get" in refused["error"]
    for position, name in enumerate(FIXED_ORDER):
        for how in ({"device_index": 3 + position}, {"host": name}, {"host": name, "device_index": 3 + position}):
            out = gw.call(ALICE, "probe_show", {**lease, "command": "uname -sr", **how})
            assert out["ok"] and out["host"] == name and out["device_index"] == 3 + position, (how, out)
    # Each of the eight hosts was asked for three ways and reached at its own address every time.
    assert [(r["host"], r["ip"]) for r in sent] == [_at(name) for name in FIXED_ORDER for _ in range(3)]
    beyond = gw.call(ALICE, "probe_show", {**lease, "command": "uname", "device_index": 11})
    assert not beyond["ok"] and "0-2 (devices)" in beyond["error"] and "3-10 (bed hosts)" in beyond["error"]


@pytest.mark.parametrize("devices", [1, 2, 3, 4])
def test_a_host_name_reads_the_same_host_whatever_the_number_of_devices(fake_env, monkeypatch, devices):
    gw = fake_env["gateway"]
    _bed(gw, devices=devices)
    lease, sent = _lease(gw), _hosts_agent(monkeypatch)
    for name in FIXED_ORDER:
        out = gw.call(ALICE, "probe_show", {**lease, "command": "uname -sr", "host": name})
        assert out["ok"] and out["host"] == name and out["device_index"] == devices + FIXED_ORDER.index(name), out
    assert [(r["host"], r["ip"]) for r in sent] == [_at(name) for name in FIXED_ORDER]


@pytest.mark.parametrize("devices, asked, facts", [
    (3, {"host": "clientc", "device_index": 2}, ("device_index 2", "'clientc'", "device_index 3", "device 2")),
    (2, {"host": "clientd", "device_index": 2}, ("device_index 2", "'clientd'", "device_index 3", "'clientc'")),
    (2, {"host": "clientc", "device_index": 0}, ("device_index 0", "'clientc'", "device_index 2", "device 0")),
    (3, {"host": "server232", "device_index": 9}, ("device_index 9", "'server232'", "device_index 10", "'server231'")),
    (3, {"host": "clientc", "device_index": 11}, ("device_index 11", "'clientc'", "device_index 3", "no target")),
])
def test_an_index_and_a_name_that_disagree_are_refused_and_nothing_is_sent(fake_env, monkeypatch, devices, asked,
                                                                          facts):
    gw = fake_env["gateway"]
    _bed(gw, devices=devices)
    lease, calls = _lease(gw), []
    monkeypatch.setattr(framework, "agent_call", lambda *a, **kw: calls.append(a) or {"output": "x"})
    monkeypatch.setattr(framework, "probe", lambda *a: calls.append(a) or {"output": "x"})
    out = gw.call(ALICE, "probe_show", {**lease, "command": "uname", **asked})
    assert not out["ok"] and out["stage"] == "admission" and out["reached_device"] is False
    # The refusal names the position of both, what was received, what each is on this bed and what is allowed.
    for fact in facts:
        assert fact in out["error"], (fact, out["error"])
    assert calls == []


def test_a_host_the_conf_declares_beyond_the_fixed_order_is_read_by_name_alone(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _bed(gw, devices=3, extra=("clientf",))
    lease, sent = _lease(gw), _hosts_agent(monkeypatch)
    out = gw.call(ALICE, "probe_show", {**lease, "command": "uname -sr", "host": "clientf"})
    assert out["ok"] and out["host"] == "clientf" and "device_index" not in out
    assert [(r["host"], r["ip"]) for r in sent] == [("clientf", "192.0.2.60")]
    refused = gw.call(ALICE, "probe_show", {**lease, "command": "uname -sr", "host": "clientf", "device_index": 11})
    assert not refused["ok"] and "device_index 11" in refused["error"] and "'clientf'" in refused["error"]
    assert len(sent) == 1


@pytest.mark.parametrize("name", ["", "apv0", "ClientC", " clientc", "server999", "server231"])
def test_a_name_that_is_no_declared_host_is_refused_with_the_names_the_conf_declares(fake_env, monkeypatch, name):
    gw = fake_env["gateway"]
    _with_hosts(gw)   # declares clientc, clientd and server213
    lease, calls = _lease(gw), []
    monkeypatch.setattr(framework, "agent_call", lambda *a, **kw: calls.append(a) or {"output": "x"})
    out = gw.call(ALICE, "probe_show", {**lease, "command": "uname", "host": name})
    assert not out["ok"] and out["stage"] == "probe" and out["reached_device"] is False
    assert repr(name) in out["error"] and "clientc, clientd, server213" in out["error"], out["error"]
    assert calls == []


def test_a_host_that_is_not_a_string_is_refused(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _bed(gw)
    lease = _lease(gw)
    monkeypatch.setattr(framework, "agent_call", lambda *a, **kw: pytest.fail("nothing is sent for a bad host"))
    for bad in (3, True, ["clientc"], {"name": "clientc"}):
        out = gw.call(ALICE, "probe_show", {**lease, "command": "uname", "host": bad})
        assert not out["ok"] and "host must be a string" in out["error"] and out["stage"] == "admission", bad


def test_a_device_answer_says_its_index_and_the_name_the_conf_gives_it(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _bed(gw, devices=3, marks=("APV0", "APV1"))   # the conf names the first two devices only
    lease = _lease(gw)
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
        "command": cmd, "output": "ok", "reached_device": True})
    for asked, index, name in (({}, 0, "APV0"), ({"device_index": 1}, 1, "APV1"), ({"device_index": 2}, 2, None)):
        out = gw.call(ALICE, "probe_show", {**lease, "command": "show version", **asked})
        assert out["ok"] and out["device_index"] == index and out.get("device_name") == name, out
        assert ("device_name" in out) is (name is not None)


def test_env_prepare_says_the_index_and_name_of_each_device_and_host_it_read(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    _bed(gw, devices=3, extra=("clientf",), marks=("APV0", "APV1", "APV2"))
    lease, sent = _lease(gw), _hosts_agent(monkeypatch)
    monkeypatch.setattr(framework, "device_reachable", lambda ip, **_: True)
    reads = []
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: (
        reads.append(idx) or {"output": f"Software Version : {BUILD}\n", "command": cmd, "reached_device": True}))
    out = gw.call(ALICE, "env_prepare", lease)
    assert out["ok"] and out["ready"], out
    assert [(row["device_index"], row["device_name"]) for row in out["device_builds"]] == [
        (0, "APV0"), (1, "APV1"), (2, "APV2")]
    assert out["conf"]["hosts"] == [{"device_index": 3 + n, "name": name} for n, name in enumerate(FIXED_ORDER)] + [
        {"name": "clientf"}]
    # A caller that takes the listing finds each host where the listing puts it.
    for entry in out["conf"]["hosts"]:
        asked = {"device_index": entry["device_index"]} if "device_index" in entry else {"host": entry["name"]}
        answer = gw.call(ALICE, "probe_show", {**lease, "command": "uname -sr", **asked})
        assert answer["ok"] and answer["host"] == entry["name"], (entry, answer)
        assert answer.get("device_index") == entry.get("device_index")


def test_the_host_listing_follows_the_fixed_order_and_not_the_order_the_conf_lists_them_in(fake_env, monkeypatch):
    gw = fake_env["gateway"]
    path = gw.cfg.conf_path
    lease = _lease(gw)
    monkeypatch.setattr(framework, "device_reachable", lambda ip, **_: True)
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {"output": f"Software Version : {BUILD}\n"})
    plain = gw.call(ALICE, "env_prepare", lease)
    assert "hosts" not in plain["conf"], "a conf without [env] has no host listing"
    assert all("device_name" not in row for row in plain["device_builds"]), "a conf without marks names no device"
    path.write_text(path.read_text() + "\n[env]\nserver213 = 192.0.2.213\nzzz = 192.0.2.90\nclientc = 192.0.2.31\n"
                    "empty =\n")
    out = gw.call(ALICE, "env_prepare", lease)
    assert out["conf"]["hosts"] == [{"device_index": 2, "name": "clientc"}, {"device_index": 7, "name": "server213"},
                                    {"name": "zzz"}]


def test_a_request_a_deployed_caller_sends_still_fits_the_published_schema():
    from gateway.tools import TOOL_SPECS
    schema = next(spec for spec in TOOL_SPECS if spec["name"] == "probe_show")["input_schema"]
    sent = {"lease_id": "l", "token": 1, "command": "show version", "device_index": 1}
    assert set(schema["required"]) <= set(sent) and set(sent) <= set(schema["properties"])
    assert schema["additionalProperties"] is False and "host" not in schema["required"]
    assert schema["properties"]["host"]["type"] == "string"
    assert not {"minLength", "maxLength", "maximum", "exclusiveMaximum"} & set(schema["properties"]["host"])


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
    assert reply == {"command": "uname -sr", "host": "clientc", "output": "Linux 5.15\n", "stdout": "Linux 5.15\n", "stderr": "", "exit_code": None, "reached_device": True}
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
