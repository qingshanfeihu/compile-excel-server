"""Only a loopback resource owned by the test. No credentials or bed required."""
import hashlib
import base64
from dataclasses import replace
import json
import socket
import re
from types import SimpleNamespace
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
import pytest

from gateway.config import _services, ConfigError
from gateway.requirements import read_service
from gateway.framework import _file_frame
from gateway.agent.jumphost_agent import _response_digest
from gateway.requirements import _recorded_rejection
from test_gateway import ALICE, _lease


def test_registered_file_is_read_once_and_hashed():
    values = []
    data = b"fixture\r\n"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            values.append(self.path)
            self.send_response(200 if self.path == "/file" else 404)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            service = dict(name="test", host="fixture", ip="127.0.0.1", proto="http",
                           port=server.server_port, file={"path":"/file", "bytes":len(data),
                           "sha256":hashlib.sha256(data).hexdigest()})
            actual = read_service(_services([service])[0])
            assert actual["ok"] and actual["file"] == {k:service["file"][k] for k in ("sha256","bytes")}
            other = dict(service,file=dict(service["file"],sha256="0"*64))
            assert read_service(_services([other])[0])["ok"] is False
            missing = dict(service,file=dict(service["file"],path="/absent"))
            result = read_service(_services([missing])[0])
            assert result["status"] == 404 and result["available"] and result["ok"] is False
            assert values == ["/file","/file","/absent"]
            with pytest.raises(ConfigError):
                _services([dict(service,auth_ref="vault:fixture")])
            with pytest.raises(ConfigError):
                _services([dict(service,file=dict(service["file"],path="//elsewhere"))])
            assert read_service(dict(service,proto="https",auth_ref="vault:fixture"))["ok"] is None
            assert values == ["/file","/file","/absent"]
        finally:
            server.shutdown()
            thread.join()


def test_telnet_needs_negotiation_not_just_an_open_listener():
    for greeting, expected in [(b"SSH", None), (b"\xff\xfb\x01", True)]:
        with socket.socket() as server:
            server.bind(("127.0.0.1",0))
            server.listen(1)
            received = []

            def run():
                conn,_ = server.accept()
                with conn:
                    conn.settimeout(3)
                    conn.sendall(greeting)
                    received.append(conn.recv(3))

            task = Thread(target=run,daemon=True)
            task.start()
            service = dict(host="test",ip="127.0.0.1",port=server.getsockname()[1],name="terminal",proto="telnet")
            result = read_service(_services([service])[0])
            task.join()
            assert result["ok"] is expected
            assert received == ([b"\xff\xfe\x01"] if expected else [b""])


def test_device_files_and_gateway_samples_never_substitute_for_each_other(tmp_path):
    tmp_path.chmod(0o700)
    folder=tmp_path/"samples"
    folder.mkdir(mode=0o700)
    content = b"sample"
    local = folder/"resource.txt"
    local.write_bytes(content)
    cfg = SimpleNamespace(sample_directory=tmp_path)
    wanted = dict(path="/resource.txt",bytes=6,sha256=hashlib.sha256(content).hexdigest())
    registered = dict(name="sample",host="client",ip="192.0.2.8",proto="file",port=0,file=wanted)
    (tmp_path/"fixture.json").write_text(json.dumps({
        "host":"client", "bind":"192.0.2.8","files":{"/resource.txt":{"source":"resource.txt"}}}))
    assert read_service(_services([registered])[0], cfg=cfg)["ok"] is True
    for bad in (dict(host="device"),dict(ip="192.0.2.9"),dict(device_index=0)):
        assert read_service(_services([{**registered,**bad}])[0],cfg=cfg)["ok"] is None
    local.unlink()
    assert read_service(registered,cfg=cfg)["status"]==404
    local.symlink_to(tmp_path/"fixture.json")
    assert read_service(registered,cfg=cfg)["ok"] is None
    for bad in (dict(port=1),dict(device_index=True),dict(proto="scp",port=2222),
                dict(auth_ref="vault:sample"),dict(file={**wanted,"path":"/../other"})):
        with pytest.raises(ConfigError):
            _services([{**registered,**bad}])


def test_file_precheck_rejects_display_text_partial_frames_and_changed_echo():
    cmd='curl "file:///sample.txt --silent --show-error --max-filesize 4096"'
    raw=cmd.encode()+b"\r\nsample \r\nexample#"
    reply=dict(reached_device=True,command=cmd,raw_output_base64=base64.b64encode(raw),output="different")
    assert _file_frame(cmd,reply) == dict(path="/sample.txt",bytes=7,sha256=hashlib.sha256(b"sample ").hexdigest())
    for bad in (dict(truncated=True),dict(command="other"),dict(raw_output_base64=None),
                dict(raw_output_base64=base64.b64encode(raw[:-1])),
                dict(raw_output_base64=base64.b64encode(raw.replace(b"sample ",b"sample\r\n "))),
                dict(authentication_failed=True)):
        assert _file_frame(cmd, {**reply, **bad}) is None


def test_named_only_read_needs_a_lease_and_never_claims_run_readiness(fake_env):
    gw=fake_env["gateway"]
    plan=dict(name="file",host="test",ip="192.0.2.5",port=0,proto="file",
              file={"path":"/a","bytes":1,"sha256":"a"*64})
    gw.cfg=replace(gw.cfg,bed_services=_services([plan]))
    read=dict(services=["file","unknown"],services_only=True)
    assert not gw.call(ALICE,"env_prepare",read)["ok"]
    lease=_lease(gw)
    actual=gw.call(ALICE,"env_prepare",{**lease,**read})
    assert actual["ok"] and "ready" not in actual and "device_builds" not in actual
    assert actual["services"][0]["ok"] is None and actual["services"][1]["registered"] is False
    for wrong in ({"services":[]},{"services":["file","file"]},{"device_build":"unexpected"},{"services_only":1}):
        assert not gw.call(ALICE,"env_prepare",{**lease,**read,**wrong})["ok"]


def test_ssh_transfers_bind_each_protocol_separately_and_require_an_exact_resource():
    archive = dict(host="files",ip="192.0.2.44",port=2222,auth_ref="vault:archive",
                   file=dict(path="/sample.gz",bytes=19,sha256="c"*64))
    entries = _services([dict(archive,name=protocol,proto=protocol) for protocol in ("scp","sftp")])
    checks = [read_service(entry) for entry in entries]
    assert len({r["binding_sha256"] for r in checks}) == 2
    assert all(r["ok"] is None for r in checks)
    for entry in entries:
        for missing in ("auth_ref","file"):
            with pytest.raises(ConfigError):
                _services([{k:v for k,v in entry.items() if k!=missing}])


def test_only_a_single_complete_registered_response_establishes_a_protocol_rejection():
    command, text = "verified read", "Synthetic reader does not implement local transfer."
    prompt=re.compile(r"(?:^|[\r\n])test-host#[ \t]*$")
    frame=command+"\r\n"+text+"\r\ntest-host# "
    digest=hashlib.sha256(text.encode()).hexdigest()
    assert _response_digest(command,frame,prompt,True)==digest
    for raw in (frame.replace(text, text+" "), frame.replace(text,text+"\n"+text),
                frame.replace(text,"prefix "+text), frame.replace(text, text+"\nother"),
                frame.replace(text,"\ufffd"), frame.replace("test-host#","wrong#")):
        assert _response_digest(command,raw,prompt,True)!=digest
    assert _response_digest(command,frame,prompt,False) is None
    service={"proto":"file","file":{"sha256":"b"*64}}
    result={"reached_device":True,"response_sha256":digest}
    declaration={"response_sha256":digest,"source":"src:"+"c"*64,"applications":["file"]}
    assert _recorded_rejection([declaration],service,result)==declaration
    for invalid in ([],[declaration,declaration],None,[{**declaration,"applications":["other"]}],
                    [{**declaration,"source":None}],[{**declaration,"applications":["file","file"]}]):
        assert _recorded_rejection(invalid,service,result) is None
    for patch in ({"truncated":True},{"syntax_error":True},{"reached_device":False},{"authentication_failed":True},
                  {"error":"unknown"},{"response_sha256":"0"*64}):
        assert _recorded_rejection([declaration],service,{**result,**patch}) is None
    assert _recorded_rejection([declaration],{**service,"file":{"sha256":digest}},result) is None


def test_registered_multiline_refusal_requires_the_entire_frame_and_never_an_extra_line():
    prompt=re.compile(r"(?:^|[\r\n])\[test box\]#[ \t]*$")
    command="read fixture"
    target="Example protocol unavailable.\nRead cancelled."
    checksum=hashlib.sha256(target.encode()).hexdigest()
    frame="\r\n[test box]#"+command+"\r\r\n"+target.replace("\n","\r\n")+"\r\n\r\n[test box]#"
    assert _response_digest(command,frame,prompt,True)==checksum
    assert _response_digest(command,frame,prompt,False) is None
    for change in (" Read cancelled.", "Read cancelled.\r\nextra", "", "Read cancelled.\r\n."):
        assert _response_digest(command,frame.replace("Read cancelled.",change),prompt,True)!=checksum
