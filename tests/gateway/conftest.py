"""网关测试夹具：假框架目录（真 pytest 跑假 test_xlsx）、假结果库、假串口控制台、假服务端客户端。"""

from __future__ import annotations

import json
import os
import shutil
import sys
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# gateway/vendor/cex_core 不入库（带内部模板身份，本仓守零内部资产），由人手跑
# tools/sync_gateway_vendor.py --only cex_core 从 skills 仓生成。测试对仓库只读：
# 从不改写 gateway/vendor（找到哪棵 skills 树就拿它覆盖一遍，会把半截改动或别的分支
# 悄悄带进打包与别的工具）；
# 与 skills 仓是否一致由 test_vendor_readonly.py 用 --check 报。没生成过就不收集网关测试。
SKILLS_ROOT = Path(os.environ.get("CEX_SKILLS_ROOT") or REPO_ROOT.parent / "compile-excel-skills")
SYNC_COMMAND = (f"python3 tools/sync_gateway_vendor.py --only cex_core "
                f"--skills-root {SKILLS_ROOT}")
VENDOR_NOTE = ""
if not (REPO_ROOT / "gateway" / "vendor" / "cex_core" / "__init__.py").is_file():
    VENDOR_NOTE = ("gateway tests not collected: gateway/vendor/cex_core was never generated; "
                   f"run {SYNC_COMMAND}")
    collect_ignore_glob = ["test_*.py"]


def pytest_report_header(config):
    return VENDOR_NOTE or None

TEMPLATE = REPO_ROOT / "gateway" / "vendor" / "cex_core" / "templates" / "case_template.xlsx"
BUILD = "SAMPLE_BUILD_LOCAL"
GRAMMAR = {
    "destructive_commands": {"patterns": [r"^clear\s+config\s+all\b", r"\breboot\b"]},
    "bed_probes": {"build": {"cmd": "show version", "extract": r"Software Version\s*:\s*(.+)"}},
}
CRED_LITERAL = "Zq9SecretLiteral"

FAKE_TEST_XLSX = '''
import json, os, re, time
from pathlib import Path

from openpyxl import load_workbook


def _split_parameter_parts(text):
    parts, cur, quote, esc = [], [], None, False
    for ch in text:
        if esc:
            cur.append(ch); esc = False
        elif ch == "\\\\":
            cur.append(ch); esc = True
        elif quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            cur.append(ch); quote = ch
        elif ch == ",":
            part = "".join(cur).strip()
            if part:
                parts.append(part)
            cur = []
        else:
            cur.append(ch)
    if quote is not None:
        raise ValueError("unclosed quote")
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _unquote_parameter(value):
    s = value.strip()
    if len(s) >= 2 and s[0] in ('"', "'") and s[-1] == s[0]:
        return s[1:-1].strip()
    return s


def _parse_params(data, coerce_int):
    args, kwargs = [], {}
    for part in _split_parameter_parts(data):
        quote, esc, hit = None, False, None
        for i, ch in enumerate(part):
            if esc:
                esc = False
            elif ch == "\\\\":
                esc = True
            elif quote is not None:
                if ch == quote:
                    quote = None
            elif ch in ('"', "'"):
                quote = ch
            elif ch == "=":
                hit = i
                break
        key = part[:hit].strip() if hit is not None else ""
        if hit is not None and re.match(r"^[A-Za-z_]\\w*\\Z", key):
            val = _unquote_parameter(part[hit + 1:])
            kwargs[key] = int(val) if (coerce_int and val.isdigit()) else val
        else:
            args.append(_unquote_parameter(part))
    return args, kwargs


def get_parameter(data):
    return _parse_params(data, True)


def _raw_call_arguments(data, method=""):
    return ([data], {}) if method in ("execute", "cmds_config") else _parse_params(data, False)


def test_case(request):
    here = Path(__file__).parent
    root = Path(os.getcwd())
    build = request.config.getoption("--build")
    slow = root / "slow_run"
    if slow.exists():
        time.sleep(float(slow.read_text() or "3"))
    verdicts = json.loads((root / "fake_verdicts.json").read_text()) \\
        if (root / "fake_verdicts.json").exists() else {}
    wb = load_workbook(here / "case.xlsx", read_only=True)
    ids = []
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            a = str(row[0]).strip() if row and row[0] is not None else ""
            if a.isdigit() and len(a) >= 12 and a != "999999999999999" and a not in ids:
                ids.append(a)
    module = here.parent.name[len("ist_staging_"):]
    # 默认模拟一案一行覆盖；指定 append 模式额外验证保留历史时仍不借用别次派发。
    run = "run-%d-%s" % (time.time_ns(), build)
    rows = json.loads((root / "fake_results.json").read_text()) \\
        if (root / "fake_results.json").exists() else []
    for cid in ids:
        if cid in verdicts.get("skip", []):
            continue
        delivery = here.parent.parent.name
        prefix = delivery + "/" if delivery.startswith("cex_") else ""
        rel = "report/%s/%s/%sist_staging_%s/%s/test_xlsx/case.xlsx/%s" % (run, module, prefix, module, here.name, cid)
        (root / rel).mkdir(parents=True, exist_ok=True)
        result = str(verdicts.get(cid, "PASS")).upper()
        # 与真框架一样收尾：计数、PASS/FAIL 横幅，紧跟 end case（unfinished 里的案模拟停在案里）
        close = "" if cid in verdicts.get("unfinished", []) else (
            "#\\n################# The failed check point num:   %d   ####\\n#\\n"
            "################# The passed check point num:   %d   ####\\n#\\n"
            "######################      %s      ####################\\n#######   end case: %s\\n"
            % (0 if result == "PASS" else 1, 1 if result == "PASS" else 0, result, cid))
        (root / rel / (cid + ".txt")).write_text("ran %s on %s in %s\\n%s" % (cid, build, run, close))
        (root / rel / "apv_192.0.2.10.txt").write_text("APV(config)#show sdns node\\nnode1 %s %s\\n" % (cid, delivery))
        sub = "ist_staging_" + module
        retention = (root / "fake_result_retention").read_text().strip()
        if retention == "overwrite":
            rows = [r for r in rows if not (r["table"] == build and r["case_id"] == cid and r["sub_module"] == sub)]
        rows.append({"table": build, "case_id": cid, "sub_module": sub,
                     "result": verdicts.get(cid, "PASS"),
                     "url": "http://jumphost/test/fw/" + rel + "/" + cid + "/"})
    (root / "fake_results.json").write_text(json.dumps(rows))
'''

FAKE_CONFTEST = '''
def pytest_addoption(parser):
    parser.addoption("--build", action="store", default="")
'''

FAKE_MYSQLDB = '''
import json, os, re


class Result_DB(object):
    def db_exec(self, queries):
        sql, params = queries[0]
        table = re.search(r"FROM `([^`]+)`", sql).group(1)
        rows = json.load(open(os.path.join(os.getcwd(), "fake_results.json")))
        wanted = [p for p in params if not p.endswith("%")]
        return [(r["case_id"], r["result"], r["url"]) for r in rows
                if r["table"] == table and r["case_id"] in wanted]
'''

FAKE_CU = r'''
import os, sys, time
hang_on = os.environ.get("FAKE_CU_HANG_ON", "")
out = sys.stdout
out.write("Connected.\r\n"); out.flush()
state = "start"
for raw in sys.stdin:
    line = raw.strip()
    if state == "start":
        out.write("login: "); state = "user"
    elif state == "user":
        out.write("Password: "); state = "pass"
    elif state == "pass":
        out.write("APV#"); state = "enable"
    elif line in ("conf ter", "config ter"):
        out.write("APV(config)#"); state = "config"
    elif state == "config":
        if hang_on and line == hang_on:
            out.flush(); time.sleep(30)
        out.write("APV(config)#")
    else:
        out.write("APV#")
    out.flush()
'''


# hub 的两把静态密钥（明文只在测试里）：普通一把带 jumphost:run，管理一把另带 jumphost:admin
RUN_TOKEN = "run-token"
ADMIN_TOKEN = "admin-token"


def write_secret_digest(path: Path, secret: str) -> Path:
    from gateway.auth import secret_digest

    path.write_text(secret_digest(secret) + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


@pytest.fixture()
def fake_env(tmp_path, monkeypatch, request):
    apv = tmp_path / "apv_src"
    (apv / "lib").mkdir(parents=True)
    (apv / "conf").mkdir()
    (apv / "smoke_test" / "sdns").mkdir(parents=True)
    (apv / "conftest.py").write_text(FAKE_CONFTEST, encoding="utf-8")
    (apv / "lib" / "test_xlsx.py").write_text(FAKE_TEST_XLSX, encoding="utf-8")
    (apv / "lib" / "mysqldb.py").write_text(FAKE_MYSQLDB, encoding="utf-8")
    (apv / "lib" / "__init__.py").write_text("", encoding="utf-8")
    (apv / "lib" / "excel_contract.json").write_text("{}", encoding="utf-8")
    (apv / "lib" / "creds.py").write_text(f'password = "{CRED_LITERAL}"\n', encoding="utf-8")
    (apv / "conf" / "bed.conf").write_text(textwrap.dedent("""\
        [comm]
        ssh_ips = 127.0.0.1, 127.0.0.2
        ports = eth1, eth2, eth3
        [other]
        mysql_ip = 127.0.0.1
        [array_ustack]
        user = admin
        passwd = devpass
        hostname = APV
        """), encoding="utf-8")
    fake_cu = tmp_path / "fake_cu.py"
    fake_cu.write_text(FAKE_CU, encoding="utf-8")
    # runner 脚本以 GNU coreutils 的 `timeout --kill-after=30 <秒> …` 起 pytest；本机（macOS）
    # 没有 timeout，runner 一起跑就 rc=127。给它一个吃掉选项与时长的替身放 PATH 最前——只影响
    # 没有真 timeout 的机器（跳板机/CI 上有真的，PATH 不动），测试也不打到超时的边界。
    if shutil.which("timeout") is None:
        shim = tmp_path / "bin" / "timeout"
        shim.parent.mkdir()
        shim.write_text(textwrap.dedent("""\
            #!/bin/sh
            while [ $# -gt 0 ]; do
                case "$1" in
                    --kill-after=*) shift ;;
                    --kill-after|-k|-s|--signal) shift 2 ;;
                    -*) shift ;;
                    *) break ;;
                esac
            done
            shift
            exec "$@"
            """), encoding="utf-8")
        shim.chmod(0o755)
        monkeypatch.setenv("PATH", f"{shim.parent}{os.pathsep}{os.environ['PATH']}")
    secret = write_secret_digest(tmp_path / "hub.secret.sha256", RUN_TOKEN)
    admin_secret = write_secret_digest(tmp_path / "hub.admin.sha256", ADMIN_TOKEN)
    state = tmp_path / "state"
    state.mkdir()
    (state / "domain_grammar.json").write_text(json.dumps(GRAMMAR), encoding="utf-8")
    config = tmp_path / "gateway.toml"
    config.write_text(textwrap.dedent(f"""\
        [hub]
        secret_sha256_file = "{secret}"
        admin_secret_sha256_file = "{admin_secret}"
        build = "{BUILD}"
        [framework]
        apv_src = "{apv}"
        py38 = "{sys.executable}"
        conf_name = "bed"
        staging_parent = "{apv / 'smoke_test' / 'sdns'}"
        default_module = "sdns"
        run_max_s = 60
        [state]
        dir = "{tmp_path / 'state'}"
        lease_ttl_s = 600
        [device]
        console_command = ["{sys.executable}", "{fake_cu}", "{{tty}}"]
        [init_device]
        commands = ["no page", "clear config all", "ip add {{port1}} 192.0.2.7{{idx}} 24"]
        long_commands = {{ "clear config all" = 5 }}
        step_timeout_s = 3
        login_timeout_s = 5
        """), encoding="utf-8")
    from gateway.config import load
    from gateway.tools import Gateway

    retention = getattr(request, 'param', 'overwrite')
    assert retention in ('overwrite', 'append')
    (apv / 'fake_result_retention').write_text(retention)
    gateway = Gateway(load(config))
    return {"gateway": gateway, "result_retention": retention, "apv": apv, "config": config, "tmp": tmp_path,
            "secret_file": secret, "admin_secret_file": admin_secret}


def make_workbook(path: Path, rows: list[tuple[str, str, str, str]]) -> bytes:
    """rows: (autoid 或空, E, F, G)。以冻结模板为底写执行页。"""
    from openpyxl import load_workbook

    from gateway.vendor.cex_core.ist_emit.excel_contract import resolve_execution_sheet

    shutil.copy2(TEMPLATE, path)
    wb = load_workbook(path)
    ws, _ = resolve_execution_sheet(wb, allow_legacy=False)
    start = ws.max_row + 1
    for offset, (autoid, device, method, command) in enumerate(rows):
        row = start + offset
        if autoid:
            ws.cell(row=row, column=1, value=autoid)
        ws.cell(row=row, column=5, value=device)
        ws.cell(row=row, column=6, value=method)
        ws.cell(row=row, column=7, value=command)
    wb.save(path)
    return path.read_bytes()
