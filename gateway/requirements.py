"""Read only operator-registered services. No workbook controls an endpoint or login."""
from __future__ import annotations

import ftplib
import hashlib
import json
import http.client
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
from typing import Any


def _telnet(service, result):
    # Only negotiate the option offered by the peer. No login or terminal input.
    with socket.create_connection((service["ip"], service["port"]), timeout=5) as client:
        greeting = client.recv(3, socket.MSG_WAITALL)
        if len(greeting) != 3 or greeting[0] != 255 or greeting[1] not in (251, 253):
            return result
        answer = 254 if greeting[1] == 251 else 252
        client.sendall(bytes([255, answer, greeting[2]]))
        return dict(result, available=True, ok=True, negotiated=True)


def _approved_root(cfg):
    base = cfg.sample_directory if cfg else None
    if base is None:
        return None
    metadata = base.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
        return None
    return base


def _measure(result, data, target):
    file = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return dict(result, available=True, file=file, ok=all(file[k] == target[k] for k in file))


def _site_ca(service, result, cfg):
    root = _approved_root(cfg)
    if root is None or not service.get("tls_ca_sha256"):
        return None
    directory = root / "tls" / result["binding_sha256"]
    ca = directory / "ca.pem"
    for path in (directory.parent, directory, ca):
        info = path.lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            return None
        if path == ca:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
                return None
        elif not stat.S_ISDIR(info.st_mode):
            return None
    return ca if hashlib.sha256(ca.read_bytes()).hexdigest() == service["tls_ca_sha256"] else None


class _ImplicitTLS(ftplib.FTP_TLS):
    """A passive data transfer must use the verified control peer."""

    def makepasv(self):
        return ftplib.parse229(self.sendcmd("EPSV"), self.sock.getpeername())


def _ftps(service, result, cfg):
    # The registration owns a private trust root and one test account for this exact endpoint.
    ca = _site_ca(service, result, cfg)
    target = service["file"]
    if ca is None or target["bytes"] > 1024 * 1024 or not service.get("auth_ref"):
        return result
    login = ca.parent / "reader.netrc"
    info = login.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4096
            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        return result
    # Accept only the single-machine form produced for the test service. No default or second account.
    entry = login.read_bytes().split()
    if (len(entry) != 6 or entry[:3] != [b"machine", service["ip"].encode("ascii"), b"login"]
            or entry[4] != b"password" or not all(re.fullmatch(rb"[a-zA-Z0-9_.-]{1,192}", entry[i]) for i in (3, 5))):
        return result
    address = service["ip"]
    context = ssl.create_default_context(cafile=str(ca))
    client = _ImplicitTLS(timeout=8, context=context)
    data = bytearray()

    def receive(chunk):
        if len(data) + len(chunk) > target["bytes"]:
            result.update(ok=False, bytes_at_least=len(data) + len(chunk))
            raise ValueError("sample exceeds its registered length")
        data.extend(chunk)

    try:
        with socket.create_connection((address, service["port"]), timeout=8) as raw:
            client.host, client.port, client.af = address, service["port"], raw.family
            client.sock = context.wrap_socket(raw, server_hostname=address)
            client.file = client.sock.makefile("r", encoding="ascii")
            if client.getresp()[:3] != "220":
                return result
            result["available"] = True
            # A public listener accepting USER without a challenge has not checked this account.
            if client.sendcmd("USER " + entry[3].decode("ascii"))[:3] != "331":
                return result
            if client.sendcmd("PASS " + entry[5].decode("ascii"))[:3] != "230":
                return result
            result["authenticated"] = True
            if service.get("clear_data") is True:
                client.voidcmd("PBSZ 0")
                client.prot_c()
            else:
                client.prot_p()
            reply = client.retrbinary("RETR " + target["path"], receive)
            return _measure(result, data, target) if reply[:3] == "226" else result
    except ftplib.error_perm as error:
        if str(error)[:3] == "530" and not result.get("authenticated"):
            return dict(result, available=True, authenticated=False, ok=False)
        return result
    except (ftplib.Error, EOFError):
        return result
    finally:
        client.close()


def _download(service, result, cfg):
    # The FTP account is generated solely for this unprivileged local test service.
    root = _approved_root(cfg)
    if not root:
        return result
    base = root / "downloads"
    protocol = service["proto"]
    paths = [base, base / "downloads.json"]
    if protocol == "ftp":
        paths.append(base / "reader.netrc")
    for path in paths:
        info = path.lstat()
        if (not (stat.S_ISDIR if path == base else stat.S_ISREG)(info.st_mode)
                or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            return result
    fixture = json.loads((base / "downloads.json").read_bytes())
    target = service["file"]
    endpoint = fixture[protocol]
    if (service["host"] != fixture["host"] or service["ip"] != fixture["bind"] or
            service["port"] != endpoint["port"] or service.get("auth_ref") != endpoint.get("auth_ref") or
            target["path"] != endpoint["path"] or target["bytes"] > 1024 * 1024):
        return result
    args = ["/usr/bin/curl", "-q", "--silent", "--noproxy", "*", "--max-time", "12", "--proto", "=" + protocol,
            "--max-filesize", "1048576"]
    if protocol == "ftp":
        args += ["--ftp-skip-pasv-ip", "--netrc-file", str(base / "reader.netrc")]
    args.append("%s://%s:%d%s" % (protocol, service["ip"], service["port"], target["path"]))
    transfer = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env={"PATH": "/usr/bin:/bin", "HOME": str(base)}, timeout=16, check=False)
    if transfer.returncode == 67 and protocol == "ftp":
        return dict(result, available=True, authenticated=False, ok=False)
    if transfer.returncode == 68 and protocol == "tftp":
        return dict(result, available=True, status=404, ok=False)
    if transfer.returncode:
        return result
    if protocol == "ftp":
        result["authenticated"] = True
    return _measure(result, transfer.stdout, target)


def _sample(service, result, cfg):
    base = _approved_root(cfg)
    if base is None:
        return result
    current = json.loads((base / "fixture.json").read_bytes())
    target = service["file"]
    if (service["ip"] != current["bind"] or service["host"] != current["host"] or
            target["path"] not in current["files"]):
        return result
    declared = current["files"][target["path"]]
    if service["proto"] == "file":
        sample = declared["source"]
        if Path(sample).name != sample or sample in ("", ".", ".."):
            return result
        # Never use a path from the workbook, or read an appliance file on the console.
        if not stat.S_ISDIR((base / "samples").lstat().st_mode):
            return result
        try:
            with os.fdopen(os.open(base / "samples" / sample, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
                if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                    return result
                return _measure(result, file.read(target["bytes"] + 1), target)
        except FileNotFoundError:
            return dict(result, available=True, status=404, ok=False)
    if (service["auth_ref"] != current["archive_auth_ref"] or service["port"] != current["scp"] or
            target["path"] != current["archive"] or target["bytes"] > 64 * 1024**2):
        return result
    # The credential and pinned host key belong exclusively to this private read-only fixture.
    home = base / "client-sandbox"
    login = base / "reader.netrc"
    known = home / ".ssh" / "known_hosts"
    for path in (login, known):
        attrs = path.lstat()
        if (not stat.S_ISREG(attrs.st_mode) or attrs.st_uid != os.geteuid() or attrs.st_mode & 0o077 or
                not path.resolve().is_relative_to(base.resolve())):
            return result
    if hashlib.sha256(known.read_bytes()).hexdigest() != current["known_hosts_sha256"]:
        return result
    addr = service["ip"] if ":" not in service["ip"] else "[" + service["ip"] + "]"
    protocol = service["proto"]
    if protocol not in ("scp", "sftp"):
        return result
    download = subprocess.run(
        ["/usr/bin/curl", "-q", "--silent", "--noproxy", "*", "--max-time", "15",
         "--max-filesize", str(target["bytes"]), "--proto", "=" + protocol, "--netrc-file", str(login),
         "%s://%s:%d%s" % (protocol, addr, service["port"], target["path"])],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "HOME": str(home), "CURL_HOME": str(home)}, timeout=20, check=False)
    if download.returncode == 67:
        return dict(result, available=True, authenticated=False, ok=False)
    if download.returncode:
        return result
    return _measure(dict(result, authenticated=True), download.stdout, target)


def _recorded_rejection(bindings, service, reply):
    """A product profile may bind an entire response to an explicit protocol refusal."""
    digest = reply.get("response_sha256")
    if (not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest) or
            digest == service['file']['sha256'] or not isinstance(bindings, list) or
            reply.get("reached_device") is not True or any(reply.get(k) for k in
                ("truncated", "syntax_error", "authentication_failed", "error"))):
        return None
    matches = [b for b in bindings if isinstance(b,dict) and b.get('response_sha256') == digest]
    if len(matches) != 1:
        return None
    declaration = matches[0]
    protocols, source = declaration.get("applications"), declaration.get("source")
    if (not isinstance(protocols, list) or not 1 <= len(protocols) <= 32 or
            any(not isinstance(p,str) or not re.fullmatch(r'[a-z][a-z0-9_.-]{0,63}',p) for p in protocols)
            or len(set(protocols)) != len(protocols) or service["proto"] not in protocols or
            not isinstance(source,str) or not re.fullmatch("src:[a-f0-9]{64}",source)):
        return None
    return {"response_sha256":digest,"source":source,"applications":protocols}


def _device_file(service, result, cfg, probe):
    # A device-local artifact needs the device's own reader, never a directory on the jump host.
    from . import framework
    base = _approved_root(cfg)
    if base is None or probe is None:
        return result
    profile = json.loads((base / "fixture.json").read_bytes())
    permitted = profile.get("device_files", [])
    binding = {k: service[k] for k in ("device_index", "host", "ip", "file")}
    if binding not in permitted:
        return result
    device = service["device_index"]
    ips = framework.device_ips(framework.read_conf(cfg))
    if device >= len(ips) or ips[device] != service["ip"]:
        return result
    result = dict(result, source_device=service["host"], client_read=False, file_read=False)
    response = probe('curl "--version"', device)
    if response.get("error") or response.get("truncated") or not response.get("reached_device"):
        return result
    result["client_read"] = True
    result["client_syntax_error"] = response.get("syntax_error") is True
    lines = response.get("output","").splitlines()
    protocols = [m[1].split() for line in lines if (m := re.fullmatch(r"Protocols: ([a-z0-9]+(?: [a-z0-9]+)*) *", line.strip()))]
    if len(protocols) == 1 and any(re.fullmatch(r"curl [0-9]+\.[0-9]+(?:\.[0-9]+)? .*", l) for l in lines):
        result = dict(result, client_protocols=protocols[0], source_device=service["host"])
        if "file" not in protocols[0]:
            return dict(result, ok=False, client_supports_protocol=False)
    # Only a purpose-bound, complete file reading can establish a byte match.
    target = service["file"]
    if (not re.fullmatch(r"/[A-Za-z0-9_./-]{1,150}", target["path"]) or
            any(part in ("", ".", "..") for part in target["path"][1:].split("/")) or target["bytes"] > 4096):
        return result
    # Keep the registered file request unchanged. The agent caps the terminal frame instead.
    command = 'curl "file://' + target["path"] + '"'
    reply = probe(command, device)
    result["file_command_sha256"] = hashlib.sha256(command.encode("utf-8")).hexdigest()
    result.update(file_read=reply.get('reached_device') is True, file_truncated=reply.get('truncated') is True,
                  file_syntax_error=reply.get('syntax_error') is True)
    if (not reply.get("reached_device") or reply.get("truncated") or reply.get("error") or reply.get("syntax_error")):
        return result
    if "response_sha256" in reply:
        result["response_sha256"] = reply["response_sha256"]
        result["response_lines"] = reply.get("response_lines", [])
    denied = _recorded_rejection(profile.get("file_rejections"), service, reply)
    if denied is not None:
        return dict(result, available=False, ok=False, client_rejection=denied)
    # A terminal rendering is not a byte receipt. Keep it unknown if the adapter did not
    # independently observe the exact size and digest, or the file's absence.
    evidence = reply.get("file_observation")
    if not isinstance(evidence, dict) or evidence.get("path") != target["path"]:
        return result
    if evidence.get("absent") is True:
        return dict(result, available=True, status=404, ok=False)
    if (type(evidence.get("bytes")) is not int or evidence["bytes"] < 0 or
            not re.fullmatch(r"[a-f0-9]{64}",str(evidence.get("sha256","")))):
        return result
    file = {k:evidence[k] for k in ("bytes","sha256")}
    if not all(file[k] == target[k] for k in file):
        return result
    return dict(result, available=True, file=file, ok=True)


def valid_upstream_target(service: dict[str, Any], target: dict[str, Any] | None) -> bool:
    if (not isinstance(target, dict) or not target.get("name")
            or target.get("name") == service.get("name")
            or target.get("provisioned_in_task") is True):
        return False
    if "file" in service:
        upstream_file = target.get("file")
        if (not isinstance(upstream_file, dict)
                or upstream_file.get("bytes") != service["file"].get("bytes")
                or upstream_file.get("sha256") != service["file"].get("sha256")):
            return False
    return True


def read_service(service: dict[str, Any], authorize=None, *, cfg=None, device_probe=None,
                 upstream_reader=None) -> dict[str, Any]:
    # Do not follow redirects or repeat an authentication attempt. The endpoint, file and
    # optional credential reference come from the local bed configuration, never the caller.
    binding = [service["host"], service["ip"], service["port"], service["proto"],
               service.get("auth_ref"), service.get("file", {}).get("path")]
    encoded = json.dumps(binding,ensure_ascii=False,separators=(",", ":")).encode("utf-8")
    result = {"name": service["name"], "available": None, "ok": None,
              "binding_sha256": hashlib.sha256(encoded).hexdigest()}
    if service.get("provisioned_in_task") is True:
        result["provisioned_in_task"] = True
        upstream_name = service.get("upstream")
        if not isinstance(upstream_name, str) or not upstream_name or upstream_name == service.get("name"):
            return result
        if upstream_reader is not None:
            upstream_reading = upstream_reader(upstream_name)
        else:
            bed_services = getattr(cfg, "bed_services", ()) if cfg is not None else ()
            target_service = next((s for s in bed_services if isinstance(s, dict) and s.get("name") == upstream_name), None)
            if not valid_upstream_target(service, target_service):
                return result
            upstream_reading = read_service(target_service, authorize, cfg=cfg, device_probe=device_probe)
        if isinstance(upstream_reading, dict):
            result["upstream"] = upstream_reading
        return result
    protocol = service["proto"]
    target = service.get("file")
    connection = None
    try:
        if protocol == "telnet":
            return _telnet(service, result)
        if protocol in ("ftp", "tftp"):
            return _download(service, result, cfg)
        if protocol == "ftps":
            return _ftps(service, result, cfg)
        if protocol == "file" and "device_index" in service:
            return _device_file(service, result, cfg, device_probe)
        if protocol in ("file", "scp", "sftp"):
            return _sample(service, result, cfg)
        if protocol == "tcp":
            with socket.create_connection((service["ip"], service["port"]), timeout=5):
                return {**result, "available": True, "ok": True}
        if protocol not in ("http", "https"):
            return result
        headers = {"Accept-Encoding": "identity"}
        if "auth_ref" in service:
            if authorize is None or protocol != "https":
                return result
            headers["Authorization"] = authorize(service["auth_ref"])
        if protocol == "https" and "tls_ca_sha256" in service:
            ca = _site_ca(service, result, cfg)
            if ca is None:
                return result
            context = ssl.create_default_context(cafile=str(ca))
            connection = http.client.HTTPSConnection(service["ip"], service["port"], timeout=10, context=context)
        else:
            client = http.client.HTTPSConnection if protocol == "https" else http.client.HTTPConnection
            connection = client(service["ip"], service["port"], timeout=10)
        connection.request("GET" if target else "HEAD", target["path"] if target else service.get("probe_path", "/"), headers=headers)
        response = connection.getresponse()
        result.update(available=True, status=response.status)
        if "auth_ref" in service:
            if response.status in (401, 403):
                return {**result, "authenticated": False, "ok": False}
            if 200 <= response.status < 300:
                result["authenticated"] = True
        if not 200 <= response.status < 300:
            return {**result, "ok": False if response.status in (401, 403, 404, 410) else None}
        if target:
            if response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity":
                return result
            size, checksum = 0, hashlib.sha256()
            while True:
                chunk = response.read(min(65536, target["bytes"] + 1 - size))
                if not chunk:
                    break
                size += len(chunk)
                if size > target["bytes"]:
                    return {**result, "ok": False, "bytes_at_least": size}
                checksum.update(chunk)
            if response.length not in (None, 0):
                return result
            result["file"] = {"bytes": size, "sha256": checksum.hexdigest()}
            return {**result, "ok": size == target["bytes"] and checksum.hexdigest() == target["sha256"]}
        return {**result, "ok": True}
    except ConnectionRefusedError:
        return {**result, "available": False, "ok": False}
    except (OSError, http.client.HTTPException, ValueError, KeyError, OverflowError, subprocess.TimeoutExpired):
        return result
    finally:
        if connection is not None:
            connection.close()
