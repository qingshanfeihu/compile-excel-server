"""Read only operator-registered services. No workbook controls an endpoint or login."""
from __future__ import annotations

import hashlib
import json
import http.client
import socket
from typing import Any


def read_service(service: dict[str, Any], authorize=None) -> dict[str, Any]:
    # Do not follow redirects or repeat an authentication attempt. The endpoint, file and
    # optional credential reference come from the local bed configuration, never the caller.
    binding = [service["host"], service["ip"], service["port"], service["proto"],
               service.get("auth_ref"), service.get("file", {}).get("path")]
    encoded = json.dumps(binding,ensure_ascii=False,separators=(",", ":")).encode("utf-8")
    result = {"name": service["name"], "available": None, "ok": None,
              "binding_sha256": hashlib.sha256(encoded).hexdigest()}
    protocol = service["proto"]
    target = service.get("file")
    connection = None
    try:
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
        client = http.client.HTTPSConnection if protocol == "https" else http.client.HTTPConnection
        connection = client(service["ip"], service["port"], timeout=10)
        connection.request("GET" if target else "HEAD", target["path"] if target else "/", headers=headers)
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
    except (OSError, http.client.HTTPException, ValueError, KeyError):
        return result
    finally:
        if connection is not None:
            connection.close()
