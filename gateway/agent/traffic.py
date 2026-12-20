"""Bracket a single authorized request with a local, operator-owned capture provider."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
from dataclasses import dataclass
from ipaddress import ip_address


@dataclass(frozen=True)
class Traffic:
    source: str
    destination: str
    protocol: str
    port: int
    direction: str
    translated_source: str | None = None

    def digest(self):
        fields = [str(ip_address(self.source)), str(ip_address(self.destination)), self.protocol,
                  self.port, self.direction, str(ip_address(self.translated_source)) if self.translated_source else None]
        return hashlib.sha256(json.dumps(fields, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()

    def matches(self, packet):
        if type(packet) is not Traffic or type(packet.port) is not int:
            return False
        return (ip_address(packet.source) == ip_address(self.source)
                and ip_address(packet.destination) == ip_address(self.destination)
                and packet.protocol == self.protocol and 0 < packet.port == self.port <= 65535
                and packet.direction == self.direction
                and (self.translated_source is None or packet.translated_source is not None
                     and ip_address(packet.translated_source) == ip_address(self.translated_source)))


@contextmanager
def capture_request(provider, *, item, row, correlation, device, expected_flow=None):
    """The provider owns the interface, filters, destination and authorization. No shell input."""
    facts = {}
    if expected_flow is not None:
        target = provider.target(item, row)
        if type(target) is not Traffic or target.digest() != expected_flow:
            raise ValueError('the capture scope differs from this request')
    capture = provider.open_capture(item=item, row=row, correlation=correlation)
    try:
        capture.start()
        yield facts
    finally:
        try:
            saved = capture.stop_and_save()
            if saved.correlation != correlation or saved.item != item or saved.row != row:
                raise ValueError('the capture does not belong to this call')
            stored = provider.record_capture(saved)
            if stored is True and getattr(saved, 'stopped', None) is True:
                facts['capture_stopped'] = True
            if expected_flow is not None and stored is True and saved.complete is True:
                matched = [p for p in saved.packets if target.matches(p)]
                facts['flow_found'] = bool(matched)
                if matched:
                    facts['flow_sha256'] = matched[0].digest()
        except Exception:
            provider.stop_device(device)
            raise
