"""RED -> GREEN regressions for 20261231-5 (gateway side):
1) Remove self-imposed MAX_ROWS=20000, MAX_COLUMNS=64, MAX_XLSX_BYTES=128MiB, MAX_BODY=256MiB,
   and ZIP size/ratio caps; stream-read workbooks and enforce ONLY Excel external limits
   (1,048,576 rows, 16,384 columns, 32,767 chars/cell) with messages naming Excel.
2) Remove GNU timeout total-run wall-clock cap; add PYTHONUNBUFFERED=1 + SIGUSR1 faulthandler.
3) Stall watchdog: kill ONLY on provable zero log/session progress past (max_declared_step_s + margin_s),
   dump Python stack trace via SIGUSR1, keep finished cases, mark unfinished cases 未执行,
   reuse existing state/channel fields without adding a new state.
4) Explicit case_cancel(task_id) recording who/when; lease expiry reports without auto-killing.
"""

from __future__ import annotations

import base64
import io
import json
import os
import signal
import sys
import textwrap
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from openpyxl import load_workbook

from gateway import framework, gates, service
from gateway.tools import Caller
from tests.gateway.conftest import RUN_TOKEN, TEMPLATE, make_workbook


def _wait_done(gw, caller, task_id, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        st = gw.call(caller, "case_status", {"task_id": task_id})
        if st.get("state") in ("done", "lost"):
            return st
        time.sleep(0.1)
    raise AssertionError(f"task {task_id} did not finish within {timeout}s")


def _build_large_row_xlsx(row_count: int, *, cell_text: str = 'show version', extra_col: int | None = None) -> bytes:
    """Construct a valid Excel contract workbook with `row_count` rows directly in XML so the test runs in <2s."""
    base = TEMPLATE.read_bytes()
    with zipfile.ZipFile(io.BytesIO(base), "r") as zin:
        sheet_xml = zin.read("xl/worksheets/sheet1.xml").decode("utf-8")
        # Extract prefix up to end of header row (row 29) and suffix after </sheetData>.
        marker = "</row>"
        # Find row 29 end in sheet1.xml
        r29_idx = sheet_xml.index('<row r="29"')
        r29_end = sheet_xml.index(marker, r29_idx) + len(marker)
        sd_end = sheet_xml.index("</sheetData>", r29_end)
        prefix = sheet_xml[:r29_end]
        suffix = sheet_xml[sd_end:]

        # Replace dimension ref so openpyxl sees the full sheet dimensions.
        import re
        prefix = re.sub(r'<dimension ref="[^"]+"', f'<dimension ref="A1:I{row_count}"', prefix, count=1)

        parts = [prefix]
        # Row 30: one real executable case row
        parts.append(
            '<row r="30">'
            '<c r="A30" t="inlineStr"><is><t>202612310000000001</t></is></c>'
            '<c r="B30" t="inlineStr"><is><t>P1</t></is></c>'
            '<c r="C30" t="n"><v>2</v></c>'
            '<c r="D30" t="inlineStr"><is><t>步1</t></is></c>'
            '<c r="E30" t="inlineStr"><is><t>APV_0</t></is></c>'
            '<c r="F30" t="inlineStr"><is><t>cmd_enable</t></is></c>'
            f'<c r="G30" t="inlineStr"><is><t>{cell_text}</t></is></c>'
            '</row>'
        )
        # Rows 31..row_count-1: empty formatted rows (also creates >500x zip compression ratio!)
        for r in range(31, row_count):
            parts.append(f'<row r="{r}"><c r="A{r}" t="n"/></row>')
        # Last row: optional far column or closing sentinel
        if extra_col is not None:
            from openpyxl.utils import get_column_letter
            col_l = get_column_letter(extra_col)
            parts.append(f'<row r="{row_count}"><c r="{col_l}{row_count}" t="n"/></row>')
        else:
            parts.append(
                f'<row r="{row_count}">'
                f'<c r="A{row_count}" t="inlineStr"><is><t>999999999999999</t></is></c>'
                f'<c r="B{row_count}" t="inlineStr"><is><t>P9</t></is></c>'
                f'<c r="C{row_count}" t="n"><v>2</v></c>'
                f'<c r="D{row_count}" t="inlineStr"><is><t>sentinel</t></is></c>'
                f'<c r="E{row_count}" t="inlineStr"><is><t>time</t></is></c>'
                f'<c r="F{row_count}" t="inlineStr"><is><t>sleep</t></is></c>'
                f'<c r="G{row_count}" t="inlineStr"><is><t>1</t></is></c>'
                '</row>'
            )
        parts.append(suffix)
        new_sheet = "".join(parts).encode("utf-8")

        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                if info.filename == "xl/worksheets/sheet1.xml":
                    zout.writestr(info, new_sheet)
                else:
                    zout.writestr(info, zin.read(info.filename))
        return out.getvalue()


# ── 1. Remove self-imposed row/col/byte/body/zip caps; keep Excel external limits ──

def test_1_streaming_freeze_accepts_over_20000_rows_over_64_cols_and_high_zip_ratio():
    assert not hasattr(gates, "MAX_ROWS"), "self-imposed MAX_ROWS must be removed"
    assert not hasattr(gates, "MAX_COLUMNS"), "self-imposed MAX_COLUMNS must be removed"
    assert not hasattr(gates, "MAX_XLSX_BYTES"), "self-imposed MAX_XLSX_BYTES must be removed"
    assert not hasattr(service, "MAX_BODY"), "self-imposed MAX_BODY must be removed"

    # 25,000 rows + high compression ratio (also put an empty cell in column 70 > old MAX_COLUMNS=64)
    big_xlsx = _build_large_row_xlsx(25_000, extra_col=None)
    # Add a huge highly-compressible dummy member (>500x ratio) to prove zip compression-ratio cap is gone
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(big_xlsx), "r") as zin, zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            zout.writestr(info, zin.read(info.filename))
        zout.writestr("docProps/highly_compressible.txt", b"A" * (6 * 1024 * 1024))
    payload = buf.getvalue()
    # Verify compression ratio > 500x
    with zipfile.ZipFile(io.BytesIO(payload), "r") as zchk:
        ci = zchk.getinfo("docProps/highly_compressible.txt")
        assert ci.file_size > ci.compress_size * 500

    frozen = gates.freeze(payload)
    assert frozen.autoids == ("202612310000000001",)
    assert frozen.devices == (("APV_0", "执行!E30"),)

    # Also >64 columns (column 80, blank so no J+ value error) must pass (Excel allows 16,384 cols)
    wide_xlsx = _build_large_row_xlsx(35, extra_col=80)
    assert gates.freeze(wide_xlsx).autoids == ("202612310000000001",)


def test_2_streaming_freeze_still_catches_structural_and_excel_external_limits(tmp_path):
    # Excel external limit: cell text > 32,767 chars rejected with message naming Excel
    ok_32767 = _build_large_row_xlsx(32, cell_text="x" * 32767)
    assert gates.freeze(ok_32767).autoids == ("202612310000000001",)

    bad_32768 = _build_large_row_xlsx(32, cell_text="x" * 32768)
    with pytest.raises(gates.GateError) as ei:
        gates.freeze(bad_32768)
    assert "Excel" in str(ei.value) and ("32,767" in str(ei.value) or "32767" in str(ei.value))

    # Excel external limit: > 1,048,576 rows rejected with message naming Excel (simulated via row r="1048577")
    base = TEMPLATE.read_bytes()
    with zipfile.ZipFile(io.BytesIO(base), "r") as zin:
        sxml = zin.read("xl/worksheets/sheet1.xml").decode("utf-8")
        sxml = sxml.replace("</sheetData>", '<row r="1048577"><c r="A1048577" t="n"/></row></sheetData>')
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                zout.writestr(info, sxml.encode("utf-8") if info.filename == "xl/worksheets/sheet1.xml" else zin.read(info.filename))
    with pytest.raises(gates.GateError) as ei_row:
        gates.freeze(out.getvalue())
    assert "Excel" in str(ei_row.value) and ("1,048,576" in str(ei_row.value) or "1048576" in str(ei_row.value))

    # Excel external limit: > 16,384 columns rejected with message naming Excel (col XFE = 16385)
    with zipfile.ZipFile(io.BytesIO(base), "r") as zin:
        sxml = zin.read("xl/worksheets/sheet1.xml").decode("utf-8")
        sxml = sxml.replace("</sheetData>", '<row r="5001"><c r="XFE5001" t="n"/></row></sheetData>')
        out_col = io.BytesIO()
        with zipfile.ZipFile(out_col, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                zout.writestr(info, sxml.encode("utf-8") if info.filename == "xl/worksheets/sheet1.xml" else zin.read(info.filename))
    with pytest.raises(gates.GateError) as ei_col:
        gates.freeze(out_col.getvalue())
    assert "Excel" in str(ei_col.value) and ("16,384" in str(ei_col.value) or "16384" in str(ei_col.value))

    # Structural security checks still enforced in streaming mode: merged cells, formulas, col J+, path traversal
    wb_path = tmp_path / "merged.xlsx"
    make_workbook(wb_path, [("202612310000000001", "APV_0", "cmd_enable", "show version")])
    wb = load_workbook(wb_path)
    ws = wb.worksheets[0]
    ws.merge_cells("D30:E30")
    wb.save(wb_path)
    wb.close()
    with pytest.raises(gates.GateError, match="merged cells"):
        gates.freeze(wb_path.read_bytes())

    wb_f = tmp_path / "formula.xlsx"
    make_workbook(wb_f, [("202612310000000001", "APV_0", "cmd_enable", "=SUM(1,2)")])
    with pytest.raises(gates.GateError, match="formula"):
        gates.freeze(wb_f.read_bytes())

    # Path traversal in zip still blocked
    bad_zip = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(base), "r") as zin, zipfile.ZipFile(bad_zip, "w") as zout:
        for info in zin.infolist():
            zout.writestr(info, zin.read(info.filename))
        zout.writestr("../escape.txt", b"x")
    with pytest.raises(gates.GateError, match="outside the archive|malformed"):
        gates.freeze(bad_zip.getvalue())


# ── 2. No GNU timeout wrapper; PYTHONUNBUFFERED=1 + faulthandler SIGUSR1 ──

def test_3_launch_has_no_timeout_wrapper_and_enables_unbuffered_and_faulthandler(fake_env, tmp_path):
    gw = fake_env["gateway"]
    caller = Caller(subject="hub", scopes=frozenset({"jumphost:run"}))
    lease = gw.call(caller, "lease_acquire", {})
    xlsx = make_workbook(tmp_path / "ok.xlsx", [
        ("202612310000000001", "APV_0", "cmd_enable", "show version"),
    ])
    sub = gw.call(caller, "case_submit", {
        "lease_id": lease["lease_id"], "token": lease["token"],
        "xlsx_b64": base64.b64encode(xlsx).decode(),
    })
    assert sub["ok"] is True, sub
    _wait_done(gw, caller, sub["task_id"])
    paths = framework.task_paths(gw.cfg, sub["task_id"])
    runner_text = paths["runner"].read_text(encoding="utf-8")
    assert "timeout --kill-after" not in runner_text
    assert "PYTHONUNBUFFERED=1" in runner_text
    assert "-m pytest -p cexg_watchdog_hook" in runner_text
    assert "CEXG_TRACEBACK_FILE=" in runner_text
    hook_src = (framework.AGENT.parent / "cexg_watchdog_hook.py").read_text(encoding="utf-8")
    assert "faulthandler" in hook_src and "SIGUSR1" in hook_src


def _kill_task_pgid(gw, task_id):
    proc_file = framework.task_paths(gw.cfg, task_id)["process"]
    try:
        info = json.loads(proc_file.read_text(encoding="utf-8"))
        os.killpg(int(info["pgid"]), signal.SIGKILL)
    except (OSError, ValueError, KeyError):
        pass


# ── 3. Stall watchdog: kills genuine hang with stack trace, preserves finished, marks rest 未执行 ──

def test_4_stall_watchdog_dumps_stack_stops_hang_keeps_finished_and_marks_rest_not_run(fake_env, tmp_path, monkeypatch):
    apv = fake_env["apv"]
    # Replace fake test_xlsx with a deterministic script matching conftest layout:
    # Case 1 finishes PASS + writes closed log + fake_results.json;
    # Case 2 logs begin + step2 then hangs silently for 15s; Case 3 never runs.
    (apv / "lib" / "test_xlsx.py").write_text(textwrap.dedent('''\
        import json, os, re, time
        from pathlib import Path
        from openpyxl import load_workbook

        def _split_parameter_parts(t): return [t]
        def _unquote_parameter(v): return v.strip().strip('"').strip("'")
        def get_parameter(d): return [d], {}
        def _raw_call_arguments(d, m=""): return [d], {}

        def test_case(request):
            here = Path(__file__).parent
            root = Path(os.getcwd())
            build = request.config.getoption("--build")
            module = here.parent.name[len("ist_staging_"):]
            delivery = here.parent.parent.name
            prefix = delivery + "/" if delivery.startswith("cex_") else ""
            run = "run-%d-%s" % (time.time_ns(), build)
            base_rel = "report/%s/%s/%sist_staging_%s/%s/test_xlsx/case.xlsx" % (run, module, prefix, module, here.name)
            wb = load_workbook(here / "case.xlsx", data_only=True)
            ws = wb.worksheets[0]
            ids = []
            for row in ws.iter_rows(values_only=True):
                v = str(row[0]).strip() if row and row[0] is not None else ""
                if re.fullmatch(r"\\d{12,24}", v) and v != "999999999999999" and v not in ids:
                    ids.append(v)
            wb.close()
            # Case 1: finishes cleanly and writes result DB
            c1 = ids[0]
            rel1 = base_rel + "/" + c1
            (root / rel1).mkdir(parents=True, exist_ok=True)
            (root / rel1 / f"{c1}.txt").write_text(
                f"2026-12-31 13:00:00 #######   begin case: {c1}\\n"
                f"2026-12-31 13:00:00 #######   step2: 步1\\n"
                f"######################      PASS      ####################\\n"
                f"#######   end case: {c1}\\n",
                encoding="utf-8",
            )
            (root / rel1 / "apv_127.0.0.1.txt").write_text("APV#show version\\nOK\\nAPV#\\n", encoding="utf-8")
            db = root / "fake_results.json"
            rows = json.loads(db.read_text(encoding="utf-8")) if db.exists() else []
            rows.append({"table": build, "case_id": c1, "sub_module": "ist_staging_" + module,
                         "result": "PASS", "url": "http://jumphost/test/fw/" + rel1 + "/"})
            db.write_text(json.dumps(rows), encoding="utf-8")
            # Case 2: opens log, writes step2, then hangs silently!
            c2 = ids[1]
            rel2 = base_rel + "/" + c2
            (root / rel2).mkdir(parents=True, exist_ok=True)
            with (root / rel2 / f"{c2}.txt").open("w", encoding="utf-8") as fh:
                fh.write(f"2026-12-31 13:00:02 #######   begin case: {c2}\\n")
                fh.write(f"2026-12-31 13:00:02 #######   step2: 卡死步骤\\n")
                fh.flush()
            time.sleep(15)
    '''), encoding="utf-8")

    # Tighten watchdog poll & margin for fast deterministic test (default step timeout floor -> 1s, margin -> 1s)
    monkeypatch.setattr(framework, "DEFAULT_STEP_TIMEOUT_S", 1.0)
    monkeypatch.setattr(framework, "STALL_MARGIN_S", 1.0)
    monkeypatch.setattr(framework, "WATCHDOG_POLL_S", 0.2)

    gw = fake_env["gateway"]
    caller = Caller(subject="hub", scopes=frozenset({"jumphost:run"}))
    lease = gw.call(caller, "lease_acquire", {})
    xlsx = make_workbook(tmp_path / "hang.xlsx", [
        ("202612310000000001", "APV_0", "cmd_enable", "show version"),
        ("202612310000000002", "APV_0", "cmd_enable", "show version"),
        ("202612310000000003", "APV_0", "cmd_enable", "show version"),
    ])
    # Set exact step description on case 2 so row mapping matches cleanly
    wb = load_workbook(io.BytesIO(xlsx))
    ws = wb.worksheets[0]
    for r in range(30, ws.max_row + 1):
        if str(ws.cell(r, 1).value or "").strip() == "202612310000000002":
            ws.cell(r, 4).value = "卡死步骤"
            c2_row = r
            break
    buf = io.BytesIO()
    wb.save(buf)
    wb.close()

    sub = gw.call(caller, "case_submit", {
        "lease_id": lease["lease_id"], "token": lease["token"],
        "xlsx_b64": base64.b64encode(buf.getvalue()).decode(),
    })
    assert sub["ok"] is True, sub
    try:
        st = _wait_done(gw, caller, sub["task_id"], timeout=10.0)
        # Must keep existing state vocabulary ("done"), no new state!
        assert st["state"] == "done" and st["rc"] not in (0, 1)

        res = gw.call(caller, "case_results", {"task_id": sub["task_id"]})
        assert res["ok"] is True
        assert res["channel"] == "runner_error"
        assert res.get("stop", {}).get("reason") == "stall"
        assert res["stop"]["case_id"] == "202612310000000002"
        assert res["stop"]["row"] == c2_row
        assert res["stop"]["max_declared_step_s"] >= 1.0
        assert res["stop"]["silent_seconds"] >= 2.0
        tb_path = Path(res["stop"]["traceback_path"])
        assert tb_path.is_file() and "test_case" in tb_path.read_text(encoding="utf-8")
        assert res["stop"].get("last_log_path") and Path(res["stop"]["last_log_path"]).is_file()

        by_id = {c["case_id"]: c for c in res["cases"]}
        assert by_id["202612310000000001"]["result"] == "PASS"
        # Case 2 already started (begin case + step2) before stalling -> truthful 没有得出结论 (not 未执行)
        assert by_id["202612310000000002"]["result"] == "没有得出结论"
        # Case 3 genuinely never started -> 未执行
        assert by_id["202612310000000003"]["result"] == "未执行"
    finally:
        _kill_task_pgid(gw, sub["task_id"])


# ── 4. Slow declared step & steady progress must NEVER be killed ──

def test_5_watchdog_does_not_kill_declared_slow_step_or_steady_progress(fake_env, tmp_path, monkeypatch):
    apv = fake_env["apv"]
    (apv / "lib" / "test_xlsx.py").write_text(textwrap.dedent('''\
        import json, os, re, time
        from pathlib import Path
        from openpyxl import load_workbook

        def _split_parameter_parts(t): return [t]
        def _unquote_parameter(v): return v.strip().strip('"').strip("'")
        def get_parameter(d): return [d], {}
        def _raw_call_arguments(d, m=""): return [d], {}

        def test_case(request):
            here = Path(__file__).parent
            root = Path(os.getcwd())
            build = request.config.getoption("--build")
            module = here.parent.name[len("ist_staging_"):]
            delivery = here.parent.parent.name
            prefix = delivery + "/" if delivery.startswith("cex_") else ""
            run = "run-%d-%s" % (time.time_ns(), build)
            base_rel = "report/%s/%s/%sist_staging_%s/%s/test_xlsx/case.xlsx" % (run, module, prefix, module, here.name)
            wb = load_workbook(here / "case.xlsx", data_only=True)
            ws = wb.worksheets[0]
            ids = []
            for row in ws.iter_rows(values_only=True):
                v = str(row[0]).strip() if row and row[0] is not None else ""
                if re.fullmatch(r"\\d{12,24}", v) and v != "999999999999999" and v not in ids:
                    ids.append(v)
            wb.close()
            c1 = ids[0]
            rel1 = base_rel + "/" + c1
            (root / rel1).mkdir(parents=True, exist_ok=True)
            log_p = root / rel1 / f"{c1}.txt"
            with log_p.open("w", encoding="utf-8") as fh:
                fh.write(f"2026-12-31 13:00:00 #######   begin case: {c1}\\n"); fh.flush()
                # Silent for 2.5s (allowed because Excel declared time.sleep(3)!)
                time.sleep(2.5)
                # Then steady progress every 0.4s for 2.4s (total 4.9s > 3 + 1 = 4s!)
                for i in range(6):
                    fh.write(f"2026-12-31 13:00:0{i+3} #######   step2: tick {i}\\n"); fh.flush()
                    time.sleep(0.4)
                fh.write(f"######################      PASS      ####################\\n")
                fh.write(f"#######   end case: {c1}\\n"); fh.flush()
            db = root / "fake_results.json"
            db.write_text(json.dumps([{"table": build, "case_id": c1, "sub_module": "ist_staging_" + module,
                                       "result": "PASS", "url": "http://jumphost/test/fw/" + rel1 + "/"}]),
                          encoding="utf-8")
    '''), encoding="utf-8")

    monkeypatch.setattr(framework, "DEFAULT_STEP_TIMEOUT_S", 1.0)
    monkeypatch.setattr(framework, "STALL_MARGIN_S", 1.0)
    monkeypatch.setattr(framework, "WATCHDOG_POLL_S", 0.2)

    gw = fake_env["gateway"]
    caller = Caller(subject="hub", scopes=frozenset({"jumphost:run"}))
    lease = gw.call(caller, "lease_acquire", {})
    xlsx = make_workbook(tmp_path / "slow_ok.xlsx", [
        ("202612310000000001", "time", "sleep", "3"),
    ])
    sub = gw.call(caller, "case_submit", {
        "lease_id": lease["lease_id"], "token": lease["token"],
        "xlsx_b64": base64.b64encode(xlsx).decode(),
    })
    assert sub["ok"] is True, sub
    try:
        st = _wait_done(gw, caller, sub["task_id"], timeout=15.0)
        assert st["state"] == "done" and st["rc"] == 0
        res = gw.call(caller, "case_results", {"task_id": sub["task_id"]})
        assert res["complete"] is True and res["cases"][0]["result"] == "PASS"
        assert "stop" not in res
    finally:
        _kill_task_pgid(gw, sub["task_id"])


# ── 5. Explicit case_cancel & lease expiry reports without auto-killing ──

def test_6_explicit_case_cancel_and_lease_expiry_does_not_kill_runner(fake_env, tmp_path, monkeypatch):
    apv = fake_env["apv"]
    (apv / "lib" / "test_xlsx.py").write_text(textwrap.dedent('''\
        import json, os, re, time
        from pathlib import Path
        from openpyxl import load_workbook

        def _split_parameter_parts(t): return [t]
        def _unquote_parameter(v): return v.strip().strip('"').strip("'")
        def get_parameter(d): return [d], {}
        def _raw_call_arguments(d, m=""): return [d], {}

        def test_case(request):
            here = Path(__file__).parent
            root = Path(os.getcwd())
            build = request.config.getoption("--build")
            module = here.parent.name[len("ist_staging_"):]
            delivery = here.parent.parent.name
            prefix = delivery + "/" if delivery.startswith("cex_") else ""
            run = "run-%d-%s" % (time.time_ns(), build)
            base_rel = "report/%s/%s/%sist_staging_%s/%s/test_xlsx/case.xlsx" % (run, module, prefix, module, here.name)
            wb = load_workbook(here / "case.xlsx", data_only=True)
            ws = wb.worksheets[0]
            ids = []
            for row in ws.iter_rows(values_only=True):
                v = str(row[0]).strip() if row and row[0] is not None else ""
                if re.fullmatch(r"\\d{12,24}", v) and v != "999999999999999" and v not in ids:
                    ids.append(v)
            wb.close()
            c1 = ids[0]
            rel1 = base_rel + "/" + c1
            (root / rel1).mkdir(parents=True, exist_ok=True)
            (root / rel1 / f"{c1}.txt").write_text(
                f"2026-12-31 13:00:00 #######   begin case: {c1}\\n"
                f"######################      PASS      ####################\\n"
                f"#######   end case: {c1}\\n", encoding="utf-8")
            db = root / "fake_results.json"
            db.write_text(json.dumps([{"table": build, "case_id": c1, "sub_module": "ist_staging_" + module,
                                       "result": "PASS", "url": "http://jumphost/test/fw/" + rel1 + "/"}]),
                          encoding="utf-8")
            c2 = ids[1]
            rel2 = base_rel + "/" + c2
            (root / rel2).mkdir(parents=True, exist_ok=True)
            with (root / rel2 / f"{c2}.txt").open("w", encoding="utf-8") as fh:
                fh.write(f"2026-12-31 13:00:02 #######   begin case: {c2}\\n"); fh.flush()
                for i in range(40):
                    fh.write(f"2026-12-31 13:00:03 alive {i}\\n"); fh.flush()
                    time.sleep(0.3)
    '''), encoding="utf-8")

    gw = fake_env["gateway"]
    gw.state.lease_ttl_s = 4  # expire lease shortly after submit to prove no auto-kill!
    caller = Caller(subject="operator-a", scopes=frozenset({"jumphost:run"}))
    xlsx = make_workbook(tmp_path / "cancel.xlsx", [
        ("202612310000000001", "APV_0", "cmd_enable", "show version"),
        ("202612310000000002", "APV_0", "cmd_enable", "show version"),
        ("202612310000000003", "APV_0", "cmd_enable", "show version"),
    ])
    lease = gw.call(caller, "lease_acquire", {})
    sub = gw.call(caller, "case_submit", {
        "lease_id": lease["lease_id"], "token": lease["token"],
        "xlsx_b64": base64.b64encode(xlsx).decode(),
    })
    assert sub["ok"] is True, sub
    try:
        # Wait past lease expiry (4s): runner must STILL be running AND case_status discloses lease_expired=True
        time.sleep(4.5)
        st_mid = gw.call(caller, "case_status", {"task_id": sub["task_id"]})
        assert st_mid["state"] == "running"
        assert st_mid.get("lease_expired") is True

        # Now explicitly cancel via case_cancel
        cancel = gw.call(caller, "case_cancel", {"task_id": sub["task_id"], "reason": "operator stop"})
        assert cancel["ok"] is True
        assert cancel["cancelled_by"] == "operator-a"
        assert cancel["cancelled_at"].endswith("Z")

        st_end = _wait_done(gw, caller, sub["task_id"], timeout=10.0)
        assert st_end["state"] == "done"

        res = gw.call(caller, "case_results", {"task_id": sub["task_id"]})
        assert res["ok"] is True
        assert res["stop"]["reason"] == "cancelled"
        assert res["stop"]["cancelled_by"] == "operator-a"
        by_id = {c["case_id"]: c for c in res["cases"]}
        assert by_id["202612310000000001"]["result"] == "PASS"
        assert by_id["202612310000000002"]["result"] == "没有得出结论"
        assert by_id["202612310000000003"]["result"] == "未执行"
    finally:
        _kill_task_pgid(gw, sub["task_id"])


# ── 6. Matrix 539: remove run_max_s from GatewayConfig and prune.py ──

def test_7_matrix_539_removes_run_max_s_from_config_and_prune(fake_env):
    from gateway import config, prune
    assert not hasattr(config.GatewayConfig, "run_max_s")
    cfg = config.load(fake_env["config"])
    assert not hasattr(cfg, "run_max_s")
    plan = prune.collect(cfg, days=1)
    assert plan["days"] == 1
    with pytest.raises(prune.PruneError):
        prune.collect(cfg, days=0.5)


# ── 7. Matrix 1419: op_host_probe and op_hosts wait for eof_received after exit_status_ready ──

def test_8_matrix_1419_host_probe_and_hosts_wait_for_eof_after_exit_status_ready(tmp_path, monkeypatch):
    import socket
    import types
    from gateway.agent import jumphost_agent

    apv_src = tmp_path / "apv"
    (apv_src / "lib").mkdir(parents=True)
    (apv_src / "lib" / "ssh_server.py").write_text(
        'def go(c): c.connect(username="root", password="pw")\n', encoding="utf-8"
    )
    pins = tmp_path / "pins.json"

    class FakeKey:
        def get_name(self): return "ssh-ed25519"
        def asbytes(self): return b"PIN_KEY_1419"

    class LateDataChan:
        """Simulates SSH server sending exit-status BEFORE the final stdout/stderr packets and CHANNEL_EOF."""
        def __init__(self, out_payload: bytes, err_payload: bytes):
            self._ticks = 0
            self._out_payload = out_payload
            self._err_payload = err_payload
            self._out_delivered = False
            self._err_delivered = False
            self.eof_received = False

        def settimeout(self, t): pass
        def exec_command(self, cmd): pass

        def _advance(self):
            self._ticks += 1
            if self._ticks >= 3 and not self._out_delivered:
                self._out_delivered = True
                self._err_delivered = True
                self.eof_received = True

        def exit_status_ready(self):
            self._advance()
            return True

        def recv_ready(self):
            return self._out_delivered and bool(self._out_payload)

        def recv(self, n):
            chunk, self._out_payload = self._out_payload, b""
            return chunk

        def recv_stderr_ready(self):
            return self._err_delivered and bool(self._err_payload)

        def recv_stderr(self, n):
            chunk, self._err_payload = self._err_payload, b""
            return chunk

        def recv_exit_status(self):
            return 0

    current_payload = {"out": b"late-stdout-line\n", "err": b"late-stderr-line\n"}

    class FakeTransport:
        def __init__(self, sock): pass
        def start_client(self, timeout=10): pass
        def get_remote_server_key(self): return FakeKey()
        def auth_password(self, u, p): pass
        def open_session(self, timeout=10):
            return LateDataChan(current_payload["out"], current_payload["err"])
        def close(self): pass

    monkeypatch.setitem(sys.modules, "paramiko", types.SimpleNamespace(Transport=FakeTransport))
    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=10: object())

    res = jumphost_agent.op_host_probe({
        "host": "clientc", "ip": "192.0.2.31", "command": "echo late",
        "apv_src": str(apv_src), "pins": str(pins),
    })
    assert res.get("exit_code") == 0
    assert res.get("stdout") == "late-stdout-line\n"
    assert res.get("stderr") == "late-stderr-line\n"
    assert not res.get("truncated")

    current_payload["out"] = b"2: ens192 inet 192.0.2.31/24\n"
    current_payload["err"] = b""
    hosts_res = jumphost_agent.op_hosts({
        "hosts": {"clientc": "192.0.2.31"},
        "apv_src": str(apv_src), "pins": str(pins),
    })
    assert hosts_res["hosts"]["clientc"]["stdout"] == "2: ens192 inet 192.0.2.31/24\n"
    assert hosts_res["hosts"]["clientc"]["exit_code"] == 0


# ── 8. G1: Forged <dimension>, r-less <c> column overflow, duplicate/out-of-order rows ──

def test_9_g1_forged_dimension_and_rless_cells_and_duplicate_rows_are_rejected(tmp_path):
    import re
    # (a) Forged <dimension ref="A1:I29"/> hiding row 30+ destructive command, formula, col J+
    xlsx = make_workbook(tmp_path / "forged_dim.xlsx", [
        ("202612310000000001", "APV_0", "cmd_config", "reboot"),
    ])
    wb = load_workbook(io.BytesIO(xlsx))
    ws = wb.worksheets[0]
    ws["J30"] = "hidden_col_j"
    ws["G31"] = "=1+1"
    buf = io.BytesIO()
    wb.save(buf)
    wb.close()
    with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zin:
        sxml = zin.read("xl/worksheets/sheet1.xml").decode("utf-8")
        sxml = re.sub(r"<dimension [^/>]+/>", '<dimension ref="A1:I29"/>', sxml)
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                zout.writestr(info, sxml.encode("utf-8") if info.filename == "xl/worksheets/sheet1.xml" else zin.read(info.filename))
    with pytest.raises(gates.GateError) as ei:
        gates.freeze(out.getvalue())
    msg = str(ei.value)
    assert "formula" in msg and "column J or beyond" in msg

    # Forged dimension hiding destructive command on row 30 still caught by freeze + check
    xlsx_dest = make_workbook(tmp_path / "forged_dest.xlsx", [
        ("202612310000000001", "APV_0", "cmd_config", "reboot"),
    ])
    with zipfile.ZipFile(io.BytesIO(xlsx_dest), "r") as zin:
        sxml = zin.read("xl/worksheets/sheet1.xml").decode("utf-8")
        sxml = re.sub(r"<dimension [^/>]+/>", '<dimension ref="A1:I29"/>', sxml)
        out2 = io.BytesIO()
        with zipfile.ZipFile(out2, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                zout.writestr(info, sxml.encode("utf-8") if info.filename == "xl/worksheets/sheet1.xml" else zin.read(info.filename))
    frozen_dest = gates.freeze(out2.getvalue())
    assert any("reboot" in line for _, line in frozen_dest.command_lines)

    # (b) 16,385 <c> elements without r= attribute must be rejected by Excel 16,384 column limit
    base = TEMPLATE.read_bytes()
    with zipfile.ZipFile(io.BytesIO(base), "r") as zin:
        sxml = zin.read("xl/worksheets/sheet1.xml").decode("utf-8")
        rless = '<row r="5001">' + ('<c t="n"/>' * 16385) + "</row></sheetData>"
        sxml = sxml.replace("</sheetData>", rless)
        out_rless = io.BytesIO()
        with zipfile.ZipFile(out_rless, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                zout.writestr(info, sxml.encode("utf-8") if info.filename == "xl/worksheets/sheet1.xml" else zin.read(info.filename))
    with pytest.raises(gates.GateError) as ei_rless:
        gates.freeze(out_rless.getvalue())
    assert "Excel" in str(ei_rless.value) and "16,384" in str(ei_rless.value)

    # (c) Duplicate / out-of-order row numbers rejected
    with zipfile.ZipFile(io.BytesIO(base), "r") as zin:
        sxml = zin.read("xl/worksheets/sheet1.xml").decode("utf-8")
        sxml = sxml.replace("</sheetData>", '<row r="30"><c r="A30" t="n"/></row></sheetData>')
        out_dup = io.BytesIO()
        with zipfile.ZipFile(out_dup, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                zout.writestr(info, sxml.encode("utf-8") if info.filename == "xl/worksheets/sheet1.xml" else zin.read(info.filename))
    with pytest.raises(gates.GateError) as ei_dup:
        gates.freeze(out_dup.getvalue())
    assert "duplicate or out-of-order row" in str(ei_dup.value)


# ── 9. G2: DB error or ambiguous/missing report base after stop never fabricates 未执行 ──

def test_10_g2_query_error_or_missing_base_after_stop_leaves_verdict_none(fake_env, tmp_path, monkeypatch):
    gw = fake_env["gateway"]
    caller = Caller(subject="hub", scopes=frozenset({"jumphost:run"}))
    lease = gw.call(caller, "lease_acquire", {})
    xlsx = make_workbook(tmp_path / "g2.xlsx", [
        ("202612310000000001", "APV_0", "cmd_enable", "show version"),
        ("202612310000000002", "APV_0", "cmd_enable", "show version"),
    ])
    sub = gw.call(caller, "case_submit", {
        "lease_id": lease["lease_id"], "token": lease["token"],
        "xlsx_b64": base64.b64encode(xlsx).decode(),
    })
    assert sub["ok"] is True
    tid = sub["task_id"]
    _wait_done(gw, caller, tid, timeout=15.0)
    paths = framework.task_paths(gw.cfg, tid)
    paths["stop"].write_text(json.dumps({"reason": "stall", "case_id": "202612310000000002", "row": None}), encoding="utf-8")

    # (a) DB error -> verdicts must stay None (never fabricated as 未执行)
    monkeypatch.setattr(framework, "query_results", lambda *a, **kw: {"error": "mysql unreachable", "results": {}})
    res_err = gw.call(caller, "case_results", {"task_id": tid})
    assert res_err["channel"] == "query_error"
    assert all(c["result"] is None for c in res_err["cases"])

    # (b) Ambiguous/missing report base -> verdicts must stay None
    monkeypatch.setattr(framework, "delivery_report_lookup", lambda *a, **kw: {"base": None, "reason": "ambiguous_reports"})
    res_amb = gw.call(caller, "case_results", {"task_id": tid})
    assert all(c["result"] is None for c in res_amb["cases"])


# ── 10. G3: Stack dump pgid/0-byte check, stop completion re-check, _pos_float & stage_progress ──

def test_11_g3_watchdog_safety_guards_and_pos_float_and_progress(fake_env, tmp_path, monkeypatch):
    import fcntl
    import math
    from gateway import state as gw_state

    # G3c: _pos_float rejects inf/nan/1e309 and parses quoted / seconds= forms
    assert gates._pos_float("inf") == 0.0
    assert gates._pos_float("-inf") == 0.0
    assert gates._pos_float("nan") == 0.0
    assert gates._pos_float("1e309") == 0.0
    assert gates._pos_float('"600"') == 600.0
    assert gates._pos_float("'45.5'") == 45.5
    parsers = gates._load_framework_parsers(None)
    assert gates._declared_step_seconds("time", "sleep", '"600"', parsers) == 600.0
    assert gates._declared_step_seconds("time", "sleep", "seconds=420", parsers) == 420.0
    assert gates._declared_step_seconds("time", "sleep", "1e309", parsers) == 0.0
    assert math.isfinite(gates._declared_step_seconds("APV_0", "repeat_read", "show x, times=1e308, timeout=10", parsers))

    # G3b: _dump_python_stack refuses mismatched pgid and refuses returning 0-byte traceback
    cfg = fake_env["gateway"].cfg
    tid = "cex_" + "a" * 32
    paths = framework.task_paths(cfg, tid)
    paths["pypid"].write_text(str(os.getpid()), encoding="utf-8")
    paths["traceback"].write_text("", encoding="utf-8")  # 0-byte file
    killed = []
    monkeypatch.setattr(os, "kill", lambda pid, sig: killed.append((pid, sig)))
    # Wrong pgid -> must NOT send SIGUSR1 and must return None
    assert framework._dump_python_stack(paths, expected_pgid=os.getpgid(os.getpid()) + 999999, wait_s=0.1) is None
    assert killed == []
    # Right pgid, but traceback stays 0 bytes -> must return None (NOT 0-byte path)
    assert framework._dump_python_stack(paths, expected_pgid=os.getpgid(os.getpid()), wait_s=0.15) is None
    assert len(killed) == 1

    # G3a: _stop_running_task re-checks status.json after _dump_python_stack -> finished task is NOT overwritten
    tid2 = "cex_" + "b" * 32
    p2 = framework.task_paths(cfg, tid2)
    p2["status"].write_text(json.dumps({"task_id": tid2, "state": "running", "started_at": 1}), encoding="utf-8")
    p2["process"].write_text(json.dumps({"pid": 999999, "pgid": 999999}), encoding="utf-8")
    alive_fd = os.open(p2["alive"], os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(alive_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        def fake_dump(paths_arg, expected_pgid=None, wait_s=2.0):
            p2["status"].write_text(json.dumps({"task_id": tid2, "state": "done", "rc": 0, "finished_at": 2}), encoding="utf-8")
            return None
        monkeypatch.setattr(framework, "_dump_python_stack", fake_dump)
        written, outcome = framework._stop_running_task(cfg, tid2, {"reason": "stall"}, dump_stack=True)
        assert written is None and outcome == "finished_during_dump"
        assert not p2["stop"].exists()
        assert json.loads(p2["status"].read_text(encoding="utf-8"))["rc"] == 0

        # G3a part 2: missing process.json (pgid is None) while .alive is held -> must NOT write state="done"
        p2["status"].write_text(json.dumps({"task_id": tid2, "state": "running", "started_at": 1}), encoding="utf-8")
        p2["process"].unlink()
        written2, outcome2 = framework._stop_running_task(cfg, tid2, {"reason": "cancelled"}, dump_stack=False)
        assert written2 is None and outcome2 == "unknown_pgid_still_alive"
        assert not p2["stop"].exists()
        assert json.loads(p2["status"].read_text(encoding="utf-8"))["state"] == "running"
    finally:
        os.close(alive_fd)

    # G3c: _task_activity_fingerprint sees stage_progress updates & ambiguous report dirs
    tid3 = "cex_" + "c" * 32
    p3 = framework.task_paths(cfg, tid3)
    stg = cfg.staging_parent / tid3 / "ist_install"
    stg.mkdir(parents=True, exist_ok=True)
    fp1 = framework._task_activity_fingerprint(cfg, tid3, str(stg))
    p3["stage_progress"].write_text('{"phase":"fetch","bytes":1048576}', encoding="utf-8")
    fp2 = framework._task_activity_fingerprint(cfg, tid3, str(stg))
    assert fp2 != fp1

    # C1 cross-repo: StateStore.finish_managed supports explicit skipped_items subset cleanly
    st_store = gw_state.StateStore(tmp_path / "managed_state", lease_ttl_s=600)
    lease = st_store.acquire("alice")
    reqs = {
        "1001": [{"row": 30, "object": "APV_0", "method": "cmd_enable"}],
        "1002": [{"row": 31, "object": "APV_0", "method": "cmd_enable"}],
    }
    st_store.record_task(
        task_id="cex_" + "d" * 32, lease_id=lease["lease_id"], token=lease["token"],
        holder="alice", module="m", autoid="1001", build="B1", case_ids=["1001", "1002"],
        xlsx_sha256="w" * 64, staging_dir=str(tmp_path), deliver_epoch=1.0, created_at=1.0,
        request_id="req-skip-1", managed_execution={"contract": "c" * 64, "requirements": reqs},
    )
    st_store.begin_managed("cex_" + "d" * 32, "c" * 64, "w" * 64, tmp_path)
    for phase in ("started", "sent", "restored"):
        assert st_store.record_managed_step("cex_" + "d" * 32, 31, phase, "d" * 64) is True
    assert st_store.finish_managed("cex_" + "d" * 32, "r" * 64) is False
    assert st_store.finish_managed("cex_" + "d" * 32, "r" * 64, skipped_items=["9999"]) is False
    assert st_store.finish_managed("cex_" + "d" * 32, "r" * 64, skipped_items=["1001", "1002"]) is False
    # Valid skipped subset -> True and persists receipt
    assert st_store.finish_managed("cex_" + "d" * 32, "r" * 64, skipped_items="1001") is False  # bare str rejected
    assert st_store.finish_managed("cex_" + "d" * 32, "r" * 64, skipped_items=["1001"]) is True
    assert st_store.managed_execution("cex_" + "d" * 32)["receipt"] == "r" * 64


# ── 11. R2-1 / R2-2 / R2-3 regressions ──

def test_12_r2_null_db_row_fork_traceback_and_nested_nonascii_xml(fake_env, tmp_path, monkeypatch):
    # R2-1: explicit MySQL NULL row (case_id in results with value None) is NOT overwritten as 未执行 / 没有得出结论
    gw = fake_env["gateway"]
    caller = Caller(subject="hub", scopes=frozenset({"jumphost:run"}))
    lease = gw.call(caller, "lease_acquire", {})
    xlsx = make_workbook(tmp_path / "r2_null.xlsx", [
        ("202612310000000001", "APV_0", "cmd_enable", "show version"),
        ("202612310000000002", "APV_0", "cmd_enable", "show version"),
    ])
    sub = gw.call(caller, "case_submit", {
        "lease_id": lease["lease_id"], "token": lease["token"],
        "xlsx_b64": base64.b64encode(xlsx).decode(),
    })
    tid = sub["task_id"]
    _wait_done(gw, caller, tid, timeout=15.0)
    paths = framework.task_paths(gw.cfg, tid)
    paths["stop"].write_text(json.dumps({"reason": "stall", "case_id": "202612310000000002", "row": None}), encoding="utf-8")
    monkeypatch.setattr(framework, "query_results", lambda *a, **kw: {
        "results": {"202612310000000001": None}, "ignored_rows": 0,
    })
    res = gw.call(caller, "case_results", {"task_id": tid})
    by_id = {c["case_id"]: c for c in res["cases"]}
    assert by_id["202612310000000001"]["result"] is None
    assert by_id["202612310000000002"]["result"] == "没有得出结论"

    # Live 100 Proof 4 regression: framework test_xlsx.py:48 pre-inserts a MySQL row at `begin case`
    # carrying the prior case's result before any step runs; when stopped mid-case without `end case`,
    # stop.case_id MUST be reported as inconclusive (and disclose pre_stop_db_result), never pass.
    monkeypatch.setattr(framework, "query_results", lambda *a, **kw: {
        "results": {"202612310000000001": "pass", "202612310000000002": "pass"}, "ignored_rows": 0,
    })
    # (a) When case 2 actually wrote `end case: 202612310000000002`, completed verdict is preserved.
    res_done = gw.call(caller, "case_results", {"task_id": tid})
    assert {c["case_id"]: c["result"] for c in res_done["cases"]}["202612310000000002"] == "pass"
    # (b) When case 2 stalled mid-step (no `end case:` in its log), pre-inserted MySQL 'pass' is overridden.
    c2_log = next((fake_env["apv"] / "report").rglob("202612310000000002.txt"))
    c2_log.write_text("2026-12-31 16:50:03 #######   step2: stalled mid-case\n", encoding="utf-8")
    res_pre = gw.call(caller, "case_results", {"task_id": tid})
    by_id_pre = {c["case_id"]: c for c in res_pre["cases"]}
    assert by_id_pre["202612310000000001"]["result"] == "pass"
    assert by_id_pre["202612310000000002"]["result"] == "没有得出结论"
    assert by_id_pre["202612310000000002"]["pre_stop_db_result"] == "pass"

    # R2-2: forked child exiting must NOT unlink parent's 0-byte traceback file
    from gateway.agent import cexg_watchdog_hook as hook
    tb = tmp_path / "parent.traceback.txt"
    tb.write_text("", encoding="utf-8")
    orig_owner, orig_path, orig_handle = hook._OWNER_PID, hook._TB_PATH, hook._TB_HANDLE
    try:
        hook._OWNER_PID = os.getpid() + 12345  # simulate child PID != owner PID
        hook._TB_PATH = str(tb)
        hook._TB_HANDLE = None
        hook._cleanup_empty_traceback()
        assert tb.exists(), "non-owner forked child must not delete parent's traceback file"
        hook._OWNER_PID = os.getpid()
        hook._cleanup_empty_traceback()
        assert not tb.exists(), "owner process cleans up 0-byte traceback on exit"
    finally:
        hook._OWNER_PID, hook._TB_PATH, hook._TB_HANDLE = orig_owner, orig_path, orig_handle

    # R2-3: nested <row>, <c> outside <row>, and non-ASCII superscript digits raise GateError (never raw ValueError)
    base = TEMPLATE.read_bytes()
    for bad_snippet, expect_sub in [
        ('<row r="5001"><row r="5002"><c r="A5002" t="n"/></row></row>', "nested <row>"),
        ('<c r="A5001" t="n"/>', "outside <row>"),
        ('<row r="²"><c r="A1" t="n"/></row>', "invalid row number"),
        ('<row r="5001"><c r="A²" t="n"/></row>', "malformed cell reference"),
    ]:
        with zipfile.ZipFile(io.BytesIO(base), "r") as zin:
            sxml = zin.read("xl/worksheets/sheet1.xml").decode("utf-8")
            sxml = sxml.replace("</sheetData>", bad_snippet + "</sheetData>")
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                for info in zin.infolist():
                    zout.writestr(info, sxml.encode("utf-8") if info.filename == "xl/worksheets/sheet1.xml" else zin.read(info.filename))
        with pytest.raises(gates.GateError) as ei:
            gates.freeze(out.getvalue())
        assert expect_sub in str(ei.value)


def test_13_load_framework_parsers_ignores_unused_pytest_import(tmp_path):
    """Live bug caught on a synthetic jump host: gateway Python 3.12 venv has no pytest, but framework lib/test_xlsx.py
    imports pytest at top-level only for def test_xlsx(), not for its pure parameter parsers."""
    fw = tmp_path / "fw_no_pytest"
    (fw / "lib").mkdir(parents=True)
    (fw / "lib" / "test_xlsx.py").write_text(textwrap.dedent('''\
        import nonexistent_pytest_pkg_for_test_13
        import re

        def _split_parameter_parts(text):
            return [p.strip() for p in text.split(",") if p.strip()]

        def _unquote_parameter(val):
            s = val.strip()
            if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
                return s[1:-1].strip()
            return s

        def _keyword_split(part):
            if "=" not in part:
                return None
            k, v = part.split("=", 1)
            return (k.strip(), v.strip()) if re.match(r"^[A-Za-z_]\\w*$", k.strip()) else None

        def get_parameter(text):
            args, kw = [], {}
            for p in _split_parameter_parts(text):
                kv = _keyword_split(p)
                if kv is None:
                    args.append(_unquote_parameter(p))
                else:
                    v = _unquote_parameter(kv[1])
                    kw[kv[0]] = int(v) if v.isdigit() else v
            return args, kw

        def _raw_call_arguments(raw, method):
            if method in ("execute", "cmds_config"):
                return [str(raw)], {}
            return get_parameter(str(raw))

        def test_xlsx():
            return nonexistent_pytest_pkg_for_test_13.fail("never executed by gateway")
    '''), encoding="utf-8")
    wb = make_workbook(tmp_path / "ok.xlsx", [("202612310000000001", "APV_0", "cmd_enable", "show version")])
    frozen = gates.freeze(wb, framework_root=fw)
    assert frozen.autoids == ("202612310000000001",)

    # Negative check: if a required parser function ITSELF references a missing module -> still fails closed!
    fw_bad = tmp_path / "fw_parser_uses_missing"
    (fw_bad / "lib").mkdir(parents=True)
    (fw_bad / "lib" / "test_xlsx.py").write_text(textwrap.dedent('''\
        import nonexistent_parser_dep_for_test_13
        def _split_parameter_parts(text):
            return nonexistent_parser_dep_for_test_13.split(text)
        def _unquote_parameter(v): return v
        def get_parameter(t): return _split_parameter_parts(t), {}
        def _raw_call_arguments(t, m): return get_parameter(t)
    '''), encoding="utf-8")
    with pytest.raises(gates.GateError, match="nonexistent_parser_dep_for_test_13"):
        gates.freeze(wb, framework_root=fw_bad)


# ── 12. gateway 1 / 2 / 4 + executor 9 regressions ──

def test_14_gateway1_no_max_devices_silence_waits_no_outer_timeout_and_no_infinite_opts(fake_env, monkeypatch):
    from gateway import config, tools
    from gateway.agent import jumphost_agent

    assert not hasattr(config.GatewayConfig, "max_devices")
    conf = fake_env["apv"] / "conf" / "bed.conf"
    conf.write_text(conf.read_text(encoding="utf-8").replace(
        "ssh_ips = 127.0.0.1, 127.0.0.2",
        "ssh_ips = 192.0.2.10, 192.0.2.11, 192.0.2.12, 192.0.2.13",
    ), encoding="utf-8")
    gw = fake_env["gateway"]
    admin = Caller(subject="admin", scopes=frozenset({"jumphost:run", "jumphost:admin"}))
    lease = gw.call(admin, "lease_acquire", {})
    prepared = gw.call(admin, "init_device", {**lease, "step": "prepare"})
    assert prepared["ok"] is True
    assert [d["device"] for d in prepared["plan"]["devices"]] == [0, 1, 2, 3]

    # read_until_prompt restarts deadline on incoming chunks (total duration > timeout)
    class _StreamingChan:
        def __init__(self, chunks):
            self._chunks = list(chunks)
            self._next_at = time.monotonic()

        def recv_ready(self):
            return bool(self._chunks) and time.monotonic() >= self._next_at

        def recv(self, _n):
            chunk = self._chunks.pop(0)
            self._next_at = time.monotonic() + 0.12
            return chunk

    import re
    chan = _StreamingChan([b"part1\r\n", b"part2\r\n", b"part3\r\n", b"part4\r\n", b"APV#"])
    out, complete = jumphost_agent.read_until_prompt(chan, re.compile(r"APV#\Z"), timeout=0.25, quiet=0.05)
    assert complete is True and "part1" in out and "part4" in out

    # Silence timeout reports silence duration in op_probe note
    silent_chan = _StreamingChan([b"APV>"])
    silent_chan.send = lambda _s: None
    monkeypatch.setattr(jumphost_agent, "PROMPT_WAIT_S", 0.25)
    monkeypatch.setattr(jumphost_agent, "COMMAND_WAIT_S", 0.2)
    monkeypatch.setattr(jumphost_agent, "QUIET_S", 0.05)
    meta = {}
    out_s, comp_s = jumphost_agent.read_until_prompt(silent_chan, re.compile(r"APV#\Z"), timeout=0.2, quiet=0.05, meta=meta)
    assert comp_s is False and meta.get("eof") is False and out_s == "APV>"

    # op_host_probe restarts silence deadline on incoming stdout/stderr and names silence duration on timeout
    import socket
    class _Key:
        def get_name(self): return "ssh-ed25519"
        def asbytes(self): return b"PIN_G1"

    class _StreamHostChan:
        def __init__(self, mode):
            self.mode = mode
            self.i = 0
            self.next_at = time.monotonic()
            self.eof_received = False

        def settimeout(self, _t): pass
        def exec_command(self, _c): pass

        def recv_ready(self):
            if self.mode == "stream" and self.i < 4 and time.monotonic() >= self.next_at:
                return True
            return False

        def recv(self, _n):
            self.i += 1
            self.next_at = time.monotonic() + 0.12
            if self.i == 4:
                self.eof_received = True
            return f"line-{self.i}\n".encode()

        def recv_stderr_ready(self): return False
        def recv_stderr(self, _n): return b""
        def exit_status_ready(self): return self.mode == "stream" and self.eof_received
        def recv_exit_status(self): return 0

    mode_box = {"mode": "stream"}
    class _HostTransport:
        def __init__(self, _sock): pass
        def start_client(self, timeout=10): pass
        def get_remote_server_key(self): return _Key()
        def auth_password(self, u, p): pass
        def open_session(self, timeout=10): return _StreamHostChan(mode_box["mode"])
        def close(self): pass

    apv_h = fake_env["apv"]
    (apv_h / "lib" / "ssh_server.py").write_text('c.connect(username="u", password="p")\n', encoding="utf-8")
    monkeypatch.setitem(sys.modules, "paramiko", SimpleNamespace(Transport=_HostTransport))
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: object())
    monkeypatch.setattr(jumphost_agent, "HOST_PROBE_SILENCE_S", 0.25)
    ok_h = jumphost_agent.op_host_probe({"host": "h1", "ip": "192.0.2.30", "command": "cat /tmp/x",
                                         "apv_src": str(apv_h), "pins": str(fake_env["tmp"] / "h_pins.json")})
    assert not ok_h.get("truncated") and ok_h["exit_code"] == 0 and "line-4" in ok_h["stdout"]

    mode_box["mode"] = "silent"
    monkeypatch.setattr(jumphost_agent, "HOST_PROBE_SILENCE_S", 0.2)
    sil_h = jumphost_agent.op_host_probe({"host": "h1", "ip": "192.0.2.30", "command": "cat /tmp/x",
                                          "apv_src": str(apv_h), "pins": str(fake_env["tmp"] / "h_pins.json")})
    assert sil_h.get("truncated") is True and "silence" in sil_h.get("note", "")

    # Outer agent_call timeouts removed for probe and host_probe
    seen_timeouts = []
    monkeypatch.setattr(framework, "agent_call", lambda _cfg, req, timeout=120: (
        seen_timeouts.append((req["op"], timeout)) or {"output": "ok", "reached_device": True}
    ))
    conf.write_text(conf.read_text(encoding="utf-8") + "\n[env]\nclientc = 192.0.2.40\n", encoding="utf-8")
    framework.probe(gw.cfg, "show version", gw.cfg.build, 0)
    framework.host_probe(gw.cfg, "uname -a", "clientc", 4)
    assert seen_timeouts == [("probe", None), ("host_probe", None)]

    # Non-terminating options removed from probe_show Linux allow-list
    for bad in (
        "tail -f /var/log/x",
        "tail -F /var/log/x",
        "tail -qf /var/log/x",
        "tail --follow /var/log/x",
        "tail --follow=name /var/log/x",
        "netstat -c",
        "netstat --continuous",
        "ss -E",
        "ss --events",
    ):
        assert tools._readonly_linux_problem(bad) is not None, bad
    for good in ("tail -n 20 /var/log/x", "netstat -C", "netstat -rn", "ss -tnlp"):
        assert tools._readonly_linux_problem(good) is None, good


def test_15_gateway2_init_device_holders_ownership_and_who_disclosure(fake_env, tmp_path, monkeypatch):
    from gateway import console

    gw = fake_env["gateway"]
    admin = Caller(subject="admin", scopes=frozenset({"jumphost:run", "jumphost:admin"}))
    lease = gw.call(admin, "lease_acquire", {})

    # Prepare discloses pid + cmdline and the 3 required notes
    orig_inspect = console.inspect_console_holders
    fake_holders = [{"pid": 4242, "cmdline": "cu -s 9600 -l ttyS0"}]
    with monkeypatch.context() as mp:
        mp.setattr(console, "inspect_console_holders", lambda tty, proc_root=Path("/proc"): (fake_holders, None))
        prepared = gw.call(admin, "init_device", {**lease, "step": "prepare", "device_index": 0})
    assert prepared["ok"] is True
    assert prepared["plan"]["devices"][0]["holders"] == fake_holders
    notes_text = " ".join(prepared["plan"]["notes"])
    assert "cu" in notes_text and "configuration mode" in notes_text and "conf ter force" in notes_text

    # Confirm refuses to kill an unlisted holder on "Line in use"
    proc_root = tmp_path / "proc"
    listed_dir = proc_root / "4242"
    listed_dir.mkdir(parents=True)
    (listed_dir / "cmdline").write_bytes(b"cu\0-s\09600\0-l\0ttyS0\0")
    unlisted_dir = proc_root / "5555"
    unlisted_dir.mkdir(parents=True)
    (unlisted_dir / "cmdline").write_bytes(b"cu\0-s\09600\0-l\0ttyS0\0")

    line_in_use_script = tmp_path / "in_use.py"
    line_in_use_script.write_text("import sys; sys.stdout.write('Line in use\\r\\n'); sys.stdout.flush()\n", encoding="utf-8")
    killed = []
    assert console.inspect_console_holders is orig_inspect
    real_kill = os.kill
    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda pid, sig: killed.append((pid, sig)) if pid in (4242, 5555) else real_kill(pid, sig))
        res_unlisted = console.init_one(
            0, console_argv=[sys.executable, str(line_in_use_script)], tty="ttyS0",
            hostname="APV", user="admin", passwd="p", commands=["no page"],
            long_commands={}, step_timeout=2, login_timeout=2,
            allowed_holders=fake_holders, proc_root=proc_root,
        )
    assert res_unlisted.status == "error" and res_unlisted.failed_step == "line in use"
    assert "5555" in " ".join(res_unlisted.log)
    assert killed == []

    # Confirm kills ONLY the listed holder when it is the sole process holding the line
    (unlisted_dir / "cmdline").unlink()
    unlisted_dir.rmdir()
    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda pid, sig: killed.append((pid, sig)) if pid in (4242, 5555) else real_kill(pid, sig))
        res_listed = console.init_one(
            0, console_argv=[sys.executable, str(line_in_use_script)], tty="ttyS0",
            hostname="APV", user="admin", passwd="p", commands=["no page"],
            long_commands={}, step_timeout=2, login_timeout=2,
            allowed_holders=fake_holders, proc_root=proc_root,
        )
    assert killed == [(4242, signal.SIGTERM)]
    assert res_listed.failed_step == "connect"

    # env_prepare and build_install return verbatim `who` output (and do not stop on who failure)
    monkeypatch.setattr(framework, "device_reachable", lambda *a, **k: True)
    monkeypatch.setattr(framework, "probe", lambda *a, **k: {"output": "Software Version : SAMPLE_BUILD_LOCAL\n", "reached_device": True})
    monkeypatch.setattr(framework, "read_who", lambda: {"ok": True, "output": "alice pts/0 2026-12-31 14:00 (192.0.2.5)\n"})
    ep = gw.call(admin, "env_prepare", lease)
    assert ep["ok"] is True and ep["ready"] is True
    assert ep["who"] == {"ok": True, "output": "alice pts/0 2026-12-31 14:00 (192.0.2.5)\n"}

    monkeypatch.setattr(framework, "read_who", lambda: {"ok": False, "error": "OSError: who missing"})
    ep_err = gw.call(admin, "env_prepare", lease)
    assert ep_err["ok"] is True and ep_err["ready"] is True
    assert ep_err["who"] == {"ok": False, "error": "OSError: who missing"}

    upg_dir = fake_env["apv"] / "smoke_test" / "system" / "upgrade"
    upg_dir.mkdir(parents=True, exist_ok=True)
    for cid in ("999999990", "999999991"):
        (upg_dir / f"{cid}.py").write_text("def test_u(): pass\n", encoding="utf-8")
    monkeypatch.setattr(framework, "launch_install", lambda *a, **k: None)
    install_req = base64.b64encode(json.dumps({
        "schema": "bed-install@1", "build": "Beta_SYN-K_1_2_0_7", "image": "brandOS-Beta_SYN-K_1_2_0_7.click"
    }).encode()).decode()
    bi = gw.call(admin, "build_install", {**lease, "install_b64": install_req})
    assert bi["ok"] is True and bi["who"] == {"ok": False, "error": "OSError: who missing"}


def test_16_gateway4_gates_specific_zip_xml_and_open_errors(tmp_path):
    # EOCD missing
    with pytest.raises(gates.GateError, match="end-of-central-directory record not found"):
        gates._validate_zip_structure(b"not a zip archive")

    # Comment length mismatch
    import struct
    bad_comment = b"PK\x05\x06" + struct.pack("<4H2LH", 0, 0, 0, 0, 0, 0, 99)
    with pytest.raises(gates.GateError, match="comment length mismatch"):
        gates._validate_zip_structure(bad_comment)

    # Multi-disk archive
    multi_disk = b"PK\x05\x06" + struct.pack("<4H2LH", 1, 0, 0, 0, 0, 0, 0)
    with pytest.raises(gates.GateError, match="multi-disk archive"):
        gates._validate_zip_structure(multi_disk)

    # ZIP64 locator missing
    z64_missing = b"PK\x05\x06" + struct.pack("<4H2LH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0, 0)
    with pytest.raises(gates.GateError, match="ZIP64 end-of-central-directory locator not found"):
        gates._validate_zip_structure(z64_missing)

    # Sheet XML ParseError text included
    base = TEMPLATE.read_bytes()
    with zipfile.ZipFile(io.BytesIO(base), "r") as zin:
        bad_sheet = zin.read("xl/worksheets/sheet1.xml").replace(b"</sheetData>", b"<broken></sheetData>")
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                zout.writestr(info, bad_sheet if info.filename == "xl/worksheets/sheet1.xml" else zin.read(info.filename))
    with pytest.raises(gates.GateError) as ei_xml:
        gates.freeze(out.getvalue())
    assert "XML is malformed:" in str(ei_xml.value) and "mismatched tag" in str(ei_xml.value)

    # load_workbook failure includes exception message after exception type name
    empty_zip = io.BytesIO()
    with zipfile.ZipFile(empty_zip, "w"):
        pass
    with pytest.raises(gates.GateError) as ei_open:
        gates.freeze(empty_zip.getvalue())
    assert "workbook does not open:" in str(ei_open.value) and ":" in str(ei_open.value).split("workbook does not open:", 1)[1]


def test_17_executor9_serial_persistence_backup_failover_and_wrong_serial_refusal(fake_env, monkeypatch):
    from gateway import bed
    from gateway.agent import jumphost_agent

    gw = fake_env["gateway"]
    cfg = gw.cfg
    cfg.conf_path.write_text(
        "[comm]\nssh_ips = 192.0.2.70\nmarks = exec%%APV0\n"
        "[other]\nmysql_ip = 192.0.2.9\n"
        "[array_ustack]\nuser = admin\npasswd = devpass\nhostname = APV\n",
        encoding="utf-8",
    )
    (cfg.state_dir / "bed_topology.json").write_text(json.dumps({
        "topology": {
            "devices": [{
                "name": "APV0",
                "ipv4": ["192.0.2.70/24", "203.0.113.70/24"],
                "ipv6": [],
                "interfaces": {"port1": {"ipv4": "192.0.2.70/24"}, "port2": {"ipv4": "203.0.113.70/24"}},
            }]
        }
    }), encoding="utf-8")

    # (a) Without any known serial, primary failure must NOT try backup port
    calls = []
    def fail_primary(_cfg, req, timeout=None):
        calls.append(req["ip"])
        return {"error": "OSError: connection refused", "reached_device": False}
    monkeypatch.setattr(framework, "agent_call", fail_primary)
    no_sn = framework.probe(cfg, "show ip address", cfg.build, 0)
    assert calls == ["192.0.2.70"]
    assert no_sn["tried_addresses"][1]["status"] == "skipped"
    assert "serial" in no_sn["tried_addresses"][1]["reason"]

    # (b) Primary show version persists serial to <state_dir>/device-serials.json
    monkeypatch.setattr(framework, "agent_call", lambda _cfg, req, timeout=None: {
        "command": "show version",
        "output": "show version\r\nSerial Number : SN-APV0-123\r\nAPV#",
        "reached_device": True,
    })
    ok_ver = framework.probe(cfg, "show version", cfg.build, 0)
    assert ok_ver["observed_serial"] == "SN-APV0-123"
    saved = json.loads((cfg.state_dir / "device-serials.json").read_text(encoding="utf-8"))
    assert saved["by_ip"]["192.0.2.70"] == "SN-APV0-123"
    assert saved["by_index"]["0"] == "SN-APV0-123"

    # (c) Primary fails -> backup port matches serial -> succeeds with address_used & serial_verified
    calls.clear()
    def backup_ok(_cfg, req, timeout=None):
        calls.append((req["ip"], req.get("expected_serial")))
        if req["ip"] == "192.0.2.70":
            return {"error": "OSError: primary down", "reached_device": False}
        return {"command": "show ip address", "output": "ok", "reached_device": True,
                "observed_serial": "SN-APV0-123", "serial_verified": True}
    monkeypatch.setattr(framework, "agent_call", backup_ok)
    res_ok = framework.probe(cfg, "show ip address", cfg.build, 0)
    assert calls == [("192.0.2.70", None), ("203.0.113.70", "SN-APV0-123")]
    assert res_ok["address_used"] == "203.0.113.70" and res_ok["serial_verified"] is True

    # (d) Direct jumphost_agent.op_probe(expected_serial=...) + framework.probe() failover:
    # wrong serial on backup disconnects immediately and never sends target command!
    sent_cmds = []
    class _BackupChan:
        def __init__(self, ip):
            self.ip = ip
            self.buf = [b"APV>"]
        def send(self, text):
            sent_cmds.append((self.ip, text.strip()))
            if text.strip() == "enable":
                self.buf.append(b"APV#")
            elif text.strip() == "no page":
                self.buf.append(b"no page\r\nAPV#")
            elif text.strip() == "show version":
                self.buf.append(b"show version\r\nSerial Number : OTHER-SN-999\r\nAPV#")
            else:
                self.buf.append(b"SHOULD-NOT-RUN\r\nAPV#")
        def recv_ready(self): return bool(self.buf)
        def recv(self, _n): return self.buf.pop(0)

    closed = []
    class _FakeSSH:
        def set_missing_host_key_policy(self, _p): pass
        def connect(self, hostname, **kw):
            if hostname == "192.0.2.70":
                raise OSError("primary unreachable")
            self.host = hostname
        def invoke_shell(self): return _BackupChan(self.host)
        def close(self): closed.append(getattr(self, "host", None))

    monkeypatch.setitem(sys.modules, "paramiko", SimpleNamespace(SSHClient=_FakeSSH, AutoAddPolicy=object))
    monkeypatch.setattr(jumphost_agent, "PROMPT_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "COMMAND_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "QUIET_S", 0.05)
    single_wrong = jumphost_agent.op_probe({
        "ip": "203.0.113.70",
        "expected_serial": "SN-APV0-123", "user": "u", "passwd": "p",
        "command": "show ip address",
    })
    assert single_wrong["serial_check"] == "mismatch"
    assert "different device at this address" in single_wrong["error"]
    assert "SN-APV0-123" in single_wrong["error"] and "OTHER-SN-999" in single_wrong["error"]
    assert ("203.0.113.70", "show ip address") not in sent_cmds
    assert "203.0.113.70" in closed

    sent_cmds.clear()
    closed.clear()
    monkeypatch.setattr(framework, "agent_call", lambda _cfg, req, timeout=None: jumphost_agent.op_probe(req))
    wrong_sn = framework.probe(cfg, "show ip address", cfg.build, 0)
    assert "error" in wrong_sn
    assert "different device at this address" in wrong_sn["note"]
    assert "SN-APV0-123" in wrong_sn["note"] and "OTHER-SN-999" in wrong_sn["note"]
    assert ("203.0.113.70", "show ip address") not in sent_cmds
    assert "203.0.113.70" in closed

    # (e) bed.collect calls probe_show_ip when primary is unreachable but backup is reachable
    monkeypatch.setattr(bed, "_local", lambda _a: "")
    probed_idx = []
    topo_res = bed.collect(
        cfg,
        hosts=lambda _h: {},
        probe_show_ip=lambda i: (probed_idx.append(i) or {"error": "wrong serial", "tried_addresses": wrong_sn["tried_addresses"]}),
        reachable=lambda addr: addr == "203.0.113.70",
    )
    assert probed_idx == [0]
    assert "tried_addresses" in topo_res["observation"]["device_probe_errors"]["APV0"]

    # (f) bed.collect records tried_addresses when all candidates are unreachable
    unreach_res = bed.collect(
        cfg,
        hosts=lambda _h: {},
        probe_show_ip=lambda _i: pytest.fail("should not probe when all candidates unreachable"),
        reachable=lambda _addr: False,
    )
    assert unreach_res["observation"]["unreachable_devices"] == ["192.0.2.70"]
    unreach_err = unreach_res["observation"]["device_probe_errors"]["APV0"]
    assert unreach_err["tried_addresses"] == [
        {"ip": "192.0.2.70", "role": "primary", "reachable": False},
        {"ip": "203.0.113.70", "role": "backup", "reachable": False},
    ]

    # (g) bed.collect preserves address_used, tried_addresses, serial_verified when backup succeeds
    backup_tried = [
        {"ip": "192.0.2.70", "role": "primary", "error": "OSError: primary down"},
        {"ip": "203.0.113.70", "role": "backup", "reached_device": True, "serial_verified": True},
    ]
    backup_topo = bed.collect(
        cfg,
        hosts=lambda _h: {},
        probe_show_ip=lambda _i: {
            "output": 'ip address "port1" 192.0.2.70 255.255.255.0\n',
            "reached_device": True,
            "address_used": "203.0.113.70",
            "tried_addresses": backup_tried,
            "serial_verified": True,
        },
        reachable=lambda addr: addr == "203.0.113.70",
    )
    dp0 = backup_topo["observation"]["device_probes"][0]
    assert dp0["address_used"] == "203.0.113.70"
    assert dp0["tried_addresses"] == backup_tried
    assert dp0["serial_verified"] is True


def test_18_decision_114_destructive_gate_only_matches_device_command_args(tmp_path):
    """Decision 114 narrowing: destructive text rules match only command arguments sent to devices."""
    grammar = {"destructive_commands": {"patterns": [r"^clear\s+config\s+all\b", r"\breboot\b"]}}
    # Safe rows: description, check_point expected text, host script, table_cell, capture_start,
    # non-command kwargs (prompt / until) containing destructive words must NOT be rejected.
    safe_xlsx = make_workbook(tmp_path / "safe_d114.xlsx", [
        ("202612310000001141", "APV_0", "cmd_config", "cmd='show version', prompt='reboot'"),
        ("", "APV_0", "repeat_read", "'show version', 'reboot', times=2, pause=1"),
        ("", "APV_0", "table_cell", "{}, '1=reboot', column=1"),
        ("", "APV_0", "capture_start", "'c1', 'port1', 'tcp port 80'"),
        ("", "test_env", "clientc", "'echo reboot && echo clear config all'"),
        ("", "check_point", "found", "clear config all reboot"),
    ])
    # Also stamp column D description with destructive words
    from openpyxl import load_workbook as _load_wb
    wb = _load_wb(io.BytesIO(safe_xlsx))
    ws = wb["执行"]
    for row in ws.iter_rows(min_row=2):
        if str(row[0].value or "") == "202612310000001141":
            row[3].value = "验证描述里写 clear config all 与 reboot 不会误拦"
            break
    buf = io.BytesIO()
    wb.save(buf)
    frozen_safe = gates.freeze(buf.getvalue())
    gates.check(frozen_safe, grammar=grammar)

    # Unsafe row: actual device command argument carries destructive command -> rejected with cell, rule, original text
    bad_xlsx = make_workbook(tmp_path / "bad_d114.xlsx", [
        ("202612310000001142", "APV_0", "cmd_config", "cmd='clear config all', timeout=60"),
    ])
    frozen_bad = gates.freeze(bad_xlsx)
    with pytest.raises(gates.GateError) as exc_info:
        gates.check(frozen_bad, grammar=grammar)
    msg = "; ".join(exc_info.value.problems)
    assert "执行!G" in msg
    assert "cmd='clear config all', timeout=60" in msg
    assert "runs as 'clear config all'" in msg
    assert repr(r"^clear\s+config\s+all\b") in msg


def test_19_fail_closed_ast_closure_and_retry_eof(fake_env, tmp_path, monkeypatch, capsys):
    from gateway.agent import jumphost_agent

    cfg = fake_env["gateway"].cfg
    serials_path = cfg.state_dir / "device-serials.json"
    topo_path = cfg.state_dir / "bed_topology.json"
    contract_path = cfg.state_dir / "hub-contract.json"
    contract_path.write_text(json.dumps({"device_serials": {"0": "FALLBACK-SN"}}), encoding="utf-8")

    # Item 11a: corrupt, non-dict, and symlink device-serials.json fail closed and never overwrite or fall back
    for bad_content in ("{not valid json", '["list-not-dict"]'):
        serials_path.write_text(bad_content, encoding="utf-8")
        with pytest.raises(framework.FrameworkError, match="device-serials.json"):
            framework.read_device_serial(cfg, 0, "192.0.2.70", ["APV0"])
        with pytest.raises(framework.FrameworkError, match="device-serials.json"):
            framework.save_device_serial(cfg, 1, "192.0.2.71", "SN-1")
        assert serials_path.read_text(encoding="utf-8") == bad_content
        assert "device-serials.json" in capsys.readouterr().err

    target_file = tmp_path / "real-serials.json"
    target_file.write_text('{"by_ip":{"192.0.2.70":"KEEP"}}', encoding="utf-8")
    serials_path.unlink()
    serials_path.symlink_to(target_file)
    with pytest.raises(framework.FrameworkError, match="symlink"):
        framework.read_device_serial(cfg, 0, "192.0.2.70", ["APV0"])
    with pytest.raises(framework.FrameworkError, match="symlink"):
        framework.save_device_serial(cfg, 1, "192.0.2.71", "SN-1")
    assert target_file.read_text(encoding="utf-8") == '{"by_ip":{"192.0.2.70":"KEEP"}}'
    serials_path.unlink()

    # Valid save uses .device-serials.lock and preserves earlier seats
    framework.save_device_serial(cfg, 0, "192.0.2.70", "SN-0")
    framework.save_device_serial(cfg, 1, "192.0.2.71", "SN-1")
    assert (cfg.state_dir / ".device-serials.lock").is_file()
    saved = json.loads(serials_path.read_text(encoding="utf-8"))
    assert saved["by_ip"] == {"192.0.2.70": "SN-0", "192.0.2.71": "SN-1"}
    serials_path.unlink()

    # Item 11b: corrupt, non-dict, and symlink bed_topology.json fail closed (no fallback)
    for bad_topo in ("{broken", "[]"):
        topo_path.write_text(bad_topo, encoding="utf-8")
        with pytest.raises(framework.FrameworkError, match="bed_topology.json"):
            framework.device_candidate_ips(cfg, 0, "192.0.2.70", ["APV0"])
        with pytest.raises(framework.FrameworkError, match="bed_topology.json"):
            framework.read_device_serial(cfg, 0, "192.0.2.70", ["APV0"])
    topo_target = tmp_path / "real-topo.json"
    topo_target.write_text("{}", encoding="utf-8")
    topo_path.unlink()
    topo_path.symlink_to(topo_target)
    with pytest.raises(framework.FrameworkError, match="symlink"):
        framework.device_candidate_ips(cfg, 0, "192.0.2.70", ["APV0"])

    # Item 11c: read_who handles non-UTF-8 bytes without raising UnicodeDecodeError
    bin_dir = tmp_path / "fake_bin"
    bin_dir.mkdir()
    fake_who = bin_dir / "who"
    fake_who.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(b'alice \\xff pts/0\\n')\n",
        encoding="utf-8",
    )
    fake_who.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    who_res = framework.read_who()
    assert who_res["ok"] is True
    assert "alice" in who_res["output"] and "\ufffd" in who_res["output"]

    # Item 12: _extract_parser_closure tracks AugAssign, subscript/attr mutation, if/try, call receiver,
    # and ignores shadowed local/param/comprehension/except/for names and __main__ guards
    fw = tmp_path / "fw_closure"
    (fw / "lib").mkdir(parents=True)
    helper_mod = "cexg_star_helper_t19"
    (fw / f"{helper_mod}.py").write_text("STAR_VAL = 'from_star'\n", encoding="utf-8")
    parser_py = fw / "lib" / "test_xlsx.py"
    parser_py.write_text(textwrap.dedent(f'''\
        import nonexistent_pytest_t19
        import nonexistent_local_shadow_t19
        from {helper_mod} import *

        _MAP = {{}}
        _MAP["k"] = "v"
        _ITEMS = []
        _ITEMS.append("x")
        _X = 1
        _X += 2
        if True:
            _MAP["from_if"] = _X
        try:
            _FROM_TRY = "ok"
        except ValueError as nonexistent_pytest_t19:
            _FROM_TRY = str(nonexistent_pytest_t19)

        def _split_parameter_parts(text, nonexistent_pytest_t19=None):
            _shadowed = [nonexistent_pytest_t19 for nonexistent_pytest_t19 in text.split(",")]
            for nonexistent_pytest_t19 in _shadowed:
                _ = nonexistent_pytest_t19
            def _inner():
                nonexistent_local_shadow_t19 = "local"
                return nonexistent_local_shadow_t19
            _inner()
            return [p.strip() for p in text.split(",") if p.strip()]

        def _unquote_parameter(val):
            return val.strip()

        def get_parameter(text):
            return _split_parameter_parts(text), dict(_MAP, items=list(_ITEMS), t=_FROM_TRY, star=STAR_VAL)

        def _raw_call_arguments(raw, method):
            return get_parameter(raw)

        if __name__ == "__main__":
            import nonexistent_main_t19
    '''), encoding="utf-8")
    sys.path.insert(0, str(fw))
    try:
        ns = gates._extract_parser_closure(
            parser_py.resolve(),
            ("_split_parameter_parts", "_unquote_parameter", "get_parameter", "_raw_call_arguments"),
        )
    finally:
        sys.path.remove(str(fw))
        sys.modules.pop(helper_mod, None)
    args, kw = ns["get_parameter"]("a, b")
    assert args == ["a", "b"]
    assert kw == {"k": "v", "from_if": 3, "items": ["x"], "t": "ok", "star": "from_star"}

    # Item 13: _retry_at_higher_level preserves real EOF instead of reporting 45s silence timeout
    apv_retry = tmp_path / "apv_retry"
    (apv_retry / "lib" / "apv").mkdir(parents=True)
    (apv_retry / "lib" / "apv" / "eng_challenge.py").write_text(
        "def generate_response(chal, append_newline=False): return 'SIG-' + chal\n",
        encoding="utf-8",
    )

    class _EofRetryChan:
        def __init__(self):
            self.buf = [b"APV>"]
            self.closed = False
            self.stage = "init"

        def send(self, text):
            cmd = text.strip()
            if cmd == "enable":
                self.buf.append(b"APV#")
            elif cmd == "no page":
                self.buf.append(b"no page\r\nAPV#")
            elif cmd == "show secret" and self.stage == "init":
                self.buf.append(b"show secret\r\n^\r\nAPV#")
            elif cmd == "conf ter":
                self.stage = "cfg"
                self.buf.append(b"APV(config)#")
            elif cmd == "engineering":
                self.stage = "eng_chal"
                self.buf.append(b"challenge: ABC\r\nresponse: ")
            elif cmd.startswith("--begin--"):
                self.stage = "eng"
                self.buf.append(b"APV(engineer)#")
            elif cmd == "show secret" and self.stage == "eng":
                self.buf.append(b"partial output before drop\r\n")
                self.closed = True
            elif cmd == "exit":
                pass

        def recv_ready(self): return bool(self.buf)
        def recv(self, _n): return self.buf.pop(0)

    class _EofSSH:
        def set_missing_host_key_policy(self, _p): pass
        def connect(self, **kw): pass
        def invoke_shell(self): return _EofRetryChan()
        def close(self): pass

    monkeypatch.setitem(sys.modules, "paramiko", SimpleNamespace(SSHClient=_EofSSH, AutoAddPolicy=object))
    monkeypatch.setattr(jumphost_agent, "PROMPT_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "COMMAND_WAIT_S", 1.0)
    monkeypatch.setattr(jumphost_agent, "QUIET_S", 0.05)
    eof_res = jumphost_agent.op_probe({
        "ip": "192.0.2.70", "user": "u", "passwd": "p",
        "command": "show secret", "apv_src": str(apv_retry),
    })
    assert eof_res.get("truncated") is True
    assert "connection closed (EOF)" in eof_res.get("note", "")
    assert "silence timeout" not in eof_res.get("note", "")


def test_20_decision_114_probe_reached_device_and_ast_closure(fake_env, tmp_path, monkeypatch):
    # Blocker 6: multi-line cmd_config parses args first; unexpected kwargs on single-cmd methods
    # and multi-arg/kwarg custom device CLI methods are caught.
    grammar = {"destructive_commands": {"patterns": [r"^clear\s+config\s+all\b", r"\breboot\b"]}}
    safe_ml = make_workbook(tmp_path / "b6_safe_ml.xlsx", [
        ("202612310000002001", "APV_0", "cmd_config", 'cmd="show version",\nprompt="reboot"'),
        ("", "APV_0", "repeat_read", "'show version', 'reboot', times=2, wait=1, seconds=1"),
    ])
    gates.check(gates.freeze(safe_ml), grammar=grammar)

    bad_single_kw = make_workbook(tmp_path / "b6_bad_single_kw.xlsx", [
        ("202612310000002002", "APV_0", "cmd_without_echo", 'commands="clear config all"'),
    ])
    with pytest.raises(gates.GateError, match="clear config all"):
        gates.check(gates.freeze(bad_single_kw), grammar=grammar)

    bad_single_cmds = make_workbook(tmp_path / "b6_bad_single_cmds.xlsx", [
        ("202612310000002003", "APV_0", "repeat_read", 'cmds="clear config all"'),
    ])
    with pytest.raises(gates.GateError, match="clear config all"):
        gates.check(gates.freeze(bad_single_cmds), grammar=grammar)

    bad_batch_pos = make_workbook(tmp_path / "b6_bad_batch_pos.xlsx", [
        ("202612310000002004", "APV_0", "batch_cli", "'show version', 'clear config all'"),
    ])
    with pytest.raises(gates.GateError, match="clear config all"):
        gates.check(gates.freeze(bad_batch_pos), grammar=grammar)

    bad_batch_kw = make_workbook(tmp_path / "b6_bad_batch_kw.xlsx", [
        ("202612310000002005", "APV_0", "batch_cli", "'show version', cmds='clear config all'"),
    ])
    with pytest.raises(gates.GateError, match="clear config all"):
        gates.check(gates.freeze(bad_batch_kw), grammar=grammar)

    assert gates._extract_init_command_args("cmd_without_echo", (), {"commands": "clear config all"}) == ["clear config all"]
    assert gates._extract_init_command_args("batch_cli", ("show version", "reboot"), {"timeout": 10}) == ["show version", "reboot"]

    # Blocker 7: probe() never raises FrameworkError on corrupt serial/topology state;
    # reached_device stays truthful and error discloses the state error.
    cfg = fake_env["gateway"].cfg
    cfg.conf_path.write_text(
        "[comm]\nssh_ips = 192.0.2.70\nmarks = exec%%APV0\n"
        "[other]\nmysql_ip = 192.0.2.9\n"
        "[array_ustack]\nuser = admin\npasswd = devpass\nhostname = APV\n",
        encoding="utf-8",
    )
    serials_path = cfg.state_dir / "device-serials.json"
    topo_path = cfg.state_dir / "bed_topology.json"
    serials_path.write_text("{corrupt", encoding="utf-8")
    monkeypatch.setattr(framework, "agent_call", lambda _cfg, req, timeout=None: {
        "command": "show version",
        "output": "Serial Number : SN-OK-1\r\nAPV#",
        "reached_device": True,
    })
    p_ok_corrupt = framework.probe(cfg, "show version", cfg.build, 0)
    assert p_ok_corrupt["reached_device"] is True
    assert p_ok_corrupt["observed_serial"] == "SN-OK-1"
    assert "device-serials.json" in p_ok_corrupt["error"]

    # Failover with corrupt bed_topology.json preserves reached_device and returns error
    topo_path.write_text("{corrupt-topo", encoding="utf-8")
    monkeypatch.setattr(framework, "agent_call", lambda _cfg, req, timeout=None: {
        "error": "EOFError: dropped after login",
        "reached_device": True,
    })
    p_topo_corrupt = framework.probe(cfg, "show ip address", cfg.build, 0)
    assert p_topo_corrupt["reached_device"] is True
    assert "EOFError: dropped after login" in p_topo_corrupt["error"]
    assert "bed_topology.json" in p_topo_corrupt["error"]

    # Failover with valid bed_topology.json and corrupt device-serials.json preserves reached_device and tried_addresses
    topo_path.write_text(json.dumps({
        "devices": [{"name": "APV0", "ipv4": ["192.0.2.70/24", "203.0.113.70/24"]}]
    }), encoding="utf-8")
    p_sn_corrupt = framework.probe(cfg, "show ip address", cfg.build, 0)
    assert p_sn_corrupt["reached_device"] is True
    assert p_sn_corrupt["tried_addresses"][0]["ip"] == "192.0.2.70"
    assert "EOFError: dropped after login" in p_sn_corrupt["error"]
    assert "device-serials.json" in p_sn_corrupt["error"]

    # Blocker 8: ExceptHandler nested def does not pull unused import matching exception binding;
    # chained receiver call _MAP.setdefault(...).append(...) is included in closure.
    fw8 = tmp_path / "fw_closure_b8"
    (fw8 / "lib").mkdir(parents=True)
    parser_b8 = fw8 / "lib" / "test_xlsx.py"
    parser_b8.write_text(textwrap.dedent('''\
        import nonexistent_exc_b8

        _MAP = {}
        _MAP.setdefault("k", []).append("v")

        def _split_parameter_parts(text):
            try:
                _ = text
            except ValueError as nonexistent_exc_b8:
                def _f():
                    return nonexistent_exc_b8
                _f()
            return [p.strip() for p in text.split(",") if p.strip()]

        def _unquote_parameter(val):
            return val.strip()

        def get_parameter(text):
            return _split_parameter_parts(text), dict(_MAP)

        def _raw_call_arguments(raw, method):
            return get_parameter(raw)
    '''), encoding="utf-8")
    ns8 = gates._extract_parser_closure(
        parser_b8.resolve(),
        ("_split_parameter_parts", "_unquote_parameter", "get_parameter", "_raw_call_arguments"),
    )
    assert ns8["get_parameter"]("a, b") == (["a", "b"], {"k": ["v"]})



