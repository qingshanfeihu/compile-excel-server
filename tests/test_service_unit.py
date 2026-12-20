"""The systemd unit that ships with the gateway: it comes back after any exit and leaves running cases alone."""

from __future__ import annotations

import configparser
from pathlib import Path

UNIT = Path(__file__).resolve().parents[1] / "gateway" / "cexg.service.example"


def _service() -> dict[str, str]:
    parser = configparser.ConfigParser(interpolation=None, strict=False, delimiters=("=",))
    parser.optionxform = str
    parser.read_string(UNIT.read_text(encoding="utf-8"))
    return dict(parser["Service"])


def test_the_shipped_unit_restarts_after_any_exit_and_keeps_runners_alive():
    service = _service()
    # An exit by SIGTERM counts as clean for systemd, so only Restart=always starts the gateway again after a kill.
    assert service["Restart"] == "always"
    assert float(service["RestartSec"]) > 0
    # The runners are children of the gateway in one cgroup; a restart must not take them down.
    assert service["KillMode"] == "process"
