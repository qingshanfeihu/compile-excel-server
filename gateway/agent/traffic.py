"""Bracket a single authorized request with a local, operator-owned capture provider."""
from __future__ import annotations

from contextlib import contextmanager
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
def capture_request(provider, *, item, row, correlation, device):
    """The provider owns the interface, filters, destination and authorization. No shell input."""
    capture = provider.open_capture(item=item, row=row, correlation=correlation)
    try:
        capture.start()
        yield
    finally:
        try:
            saved = capture.stop_and_save()
            if saved.correlation != correlation or saved.item != item or saved.row != row:
                raise ValueError('抓包与本次调用不符')
            provider.record_capture(saved)
        except Exception:
            provider.stop_device(device)
            raise
