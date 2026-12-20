"""Check the operator sample service using loopback only and the framework interpreter."""
import hashlib
import importlib.util
import logging
import os
from pathlib import Path
import socket
import subprocess
import tempfile
from threading import Thread

spec = importlib.util.spec_from_file_location("fixtures", Path(__file__).with_name("transfer_fixture.py"))
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
ssh = fixtures.paramiko


def main():
    os.umask(0o077)
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    host = "127.0.0.1"
    with tempfile.TemporaryDirectory() as workspace:
        folder = Path(workspace)
        with socket.socket() as sock:
            sock.bind((host,0))
            port = sock.getsockname()[1]
        fixtures.materialize(folder, {"bind":host, "scp":port})
        from netrc import netrc
        reader = folder / "reader.netrc"
        account, _, secret = netrc(str(reader)).authenticators(host)
        key = ssh.RSAKey.from_private_key_file(str(folder / "host-key"))
        route, payload = "/samples/archive.tgz", b"sample\x00payload\n"
        server = fixtures.Access(host, port, {host}, fixtures.archive_handler(key,account,secret,route,payload))
        with server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                outcomes = []
                for protocol in ("sftp","scp"):
                    home = str(folder / "client-sandbox")
                    op = subprocess.run(["/usr/bin/curl", "-q", "--noproxy", "*", "--silent",
                                         "--max-time","10","--netrc-file",str(reader),
                                         "%s://%s:%s%s" % (protocol, host, port, route)],
                                        env={"PATH":"/usr/bin:/bin","HOME":home,"CURL_HOME":home},cwd=folder,
                                        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15)
                    if op.returncode or op.stdout != payload:
                        raise RuntimeError("transfer mismatch %s %s" % (protocol, op.returncode))
                    outcomes.append(hashlib.sha256(op.stdout).digest())
                if len(set(outcomes))!=1:
                    raise RuntimeError("different sample bytes")
                client=ssh.SSHClient()
                client.load_host_keys(str(folder/"client-sandbox"/".ssh"/"known_hosts"))
                try:
                    client.connect(host,port,account,secret,allow_agent=False,look_for_keys=False,timeout=4)
                    with client.open_sftp() as handles:
                        with handles.open(route,"r") as sample:
                            assert sample.read()==payload
                        for path,mode in [(route,"w"),("/other","r"),("/samples/../other","r"),(route,"a")]:
                            try:
                                handles.open(path,mode)
                            except OSError:
                                continue
                            raise RuntimeError("unauthorized open")
                        try:
                            handles.listdir("/")
                        except OSError:
                            pass
                        else:
                            raise RuntimeError("unexpected directory listing")
                finally:
                    client.close()
            finally:
                server.shutdown()
                worker.join()
        print("verified distinct transfers of one archive and five refusals")


if __name__=="__main__":
    main()
