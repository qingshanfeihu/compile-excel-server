"""Minimal pytest plugin loaded by the gateway runner (-p cexg_watchdog_hook) to record the
pytest Python PID and register a SIGUSR1 faulthandler stack-trace dump for stall diagnosis.
Python 3.8+ compatible; does not touch any framework files under lib/.
"""

import atexit
import faulthandler
import os
import signal

_TB_HANDLE = None
_TB_PATH = None
_OWNER_PID = None


def _cleanup_empty_traceback():
    global _TB_HANDLE, _TB_PATH
    if _OWNER_PID is None or os.getpid() != _OWNER_PID:
        return
    handle = _TB_HANDLE
    path = _TB_PATH
    _TB_HANDLE = None
    _TB_PATH = None
    if hasattr(signal, "SIGUSR1"):
        try:
            faulthandler.unregister(signal.SIGUSR1)
        except (OSError, ValueError):
            pass
    if handle is not None:
        try:
            handle.close()
        except OSError:
            pass
    if path:
        try:
            if os.path.isfile(path) and os.path.getsize(path) == 0:
                os.unlink(path)
        except OSError:
            pass


def _install():
    global _TB_HANDLE, _TB_PATH, _OWNER_PID
    _OWNER_PID = os.getpid()
    pid_path = os.environ.get("CEXG_PYPID_FILE")
    tb_path = os.environ.get("CEXG_TRACEBACK_FILE")
    if pid_path:
        tmp_path = "%s.tmp.%d" % (pid_path, os.getpid())
        try:
            with open(tmp_path, "w", encoding="utf-8") as fh:
                fh.write(str(os.getpid()))
                fh.flush()
            os.replace(tmp_path, pid_path)
        except OSError:
            try:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
            except OSError:
                pass
    if tb_path and hasattr(signal, "SIGUSR1"):
        try:
            _TB_HANDLE = open(tb_path, "w", encoding="utf-8")
            _TB_PATH = tb_path
            faulthandler.register(signal.SIGUSR1, file=_TB_HANDLE, all_threads=True, chain=False)
            atexit.register(_cleanup_empty_traceback)
        except OSError:
            pass


_install()
