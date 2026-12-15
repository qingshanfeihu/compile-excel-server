"""build_install：照 InfoTest 用框架自己的升级用例给床上每台设备装构建（带 test_build），请求协议与结果读取同 case_submit。"""

from __future__ import annotations

import base64
import hashlib
import io
import itertools
import json
import os
import time

from gateway import framework, prune
from gateway.agent.jumphost_agent import stage_bytes

from test_gateway import ALICE, _lease, _wait_done

# Like the framework: one report session per pytest run (log_path is set once per session), one directory per case
# under the staged path's mirror, a closing banner, and a result row whose url carries the owned report path.
FAKE_UPGRADE = '''
import json, os, time
from pathlib import Path


def test_upgrade(request):
    here = Path(__file__).resolve().parent
    root = Path(os.getcwd())
    case = Path(__file__).stem
    build = request.config.getoption("--build")
    image = os.environ.get("test_build", "nosuchbuild")
    verdicts = json.loads((root / "fake_verdicts.json").read_text()) if (root / "fake_verdicts.json").exists() else {}
    run = os.environ.setdefault("FAKE_LOG_PATH", "run-%d-%s" % (time.time_ns(), build))
    task, module = here.parent.name, here.parent.parent.name
    rel = "report/%s/%s/%s/%s/%s" % (run, module, task, here.name, case)
    (root / rel).mkdir(parents=True, exist_ok=True)
    result = str(verdicts.get(case, "PASS")).upper()
    (root / rel / (case + ".txt")).write_text(
        "target image %s on %s\\n######################      %s      ####################\\n#######   end case: %s\\n"
        % (image, build, result, case))
    rows = json.loads((root / "fake_results.json").read_text()) if (root / "fake_results.json").exists() else []
    rows.append({"table": build, "case_id": case, "sub_module": task, "result": verdicts.get(case, "PASS"),
                 "url": "http://jumphost/test/fw/" + rel + "/"})
    (root / "fake_results.json").write_text(json.dumps(rows))
'''

BUILD = "Beta_SYN-K_1_2_0_7"
IMAGE = "brandOS-Beta_SYN-K_1_2_0_7.click"
_sequences = itertools.count(1)


def _upgrade_cases(apv):
    folder = apv / "smoke_test" / "system" / "upgrade"
    folder.mkdir(parents=True, exist_ok=True)
    for case in ("999999990", "999999991", "999999992"):
        (folder / f"{case}.py").write_text(FAKE_UPGRADE, encoding="utf-8")
    return folder


def _request(**fields):
    body = {"schema": "bed-install@1", "build": BUILD, "image": IMAGE, **fields}
    return base64.b64encode(json.dumps(body).encode()).decode()


def _install(gw, lease, payload, request_id=None):
    sequence = next(_sequences)
    return gw.call(ALICE, "build_install", {**lease, "install_b64": payload,
                                            "request_id": request_id or f"install:{sequence}",
                                            "dispatch_sequence": sequence, "sequence_scope": "synthetic-executor"})


def test_build_install_runs_the_framework_upgrade_case_of_every_device_with_test_build(fake_env):
    gw = fake_env["gateway"]
    folder = _upgrade_cases(fake_env["apv"])
    payload = _request()
    submitted = _install(gw, _lease(gw), payload)
    assert submitted["ok"], submitted
    # The bed conf lists two devices: the first two declared upgrade cases, nothing for the third.
    assert submitted["case_ids"] == ["999999990", "999999991"]
    assert submitted["image"] == IMAGE and submitted["build"] == BUILD
    assert submitted["target_version"] == "Beta.SYN-K.1.2.0.7"
    assert submitted["sha256"] == hashlib.sha256(base64.b64decode(payload)).hexdigest()
    framework_shas = {case: hashlib.sha256((folder / f"{case}.py").read_bytes()).hexdigest()
                      for case in submitted["case_ids"]}
    assert {row["case_id"]: row["sha256"] for row in submitted["cases"]} == framework_shas
    staged = gw.cfg.staging_parent / submitted["task_id"] / framework.INSTALL_DIR
    assert sorted(path.name for path in staged.iterdir()) == ["999999990.py", "999999991.py", "install.json"]
    runner = (gw.cfg.state_dir / "tasks" / f"{submitted['task_id']}.sh").read_text(encoding="utf-8")
    assert f"export test_build={IMAGE}" in runner

    done = _wait_done(gw, ALICE, submitted["task_id"])
    assert done["rc"] == 0, done
    results = gw.call(ALICE, "case_results", {"task_id": submitted["task_id"]})
    assert results["ok"] and results["complete"] and results["channel"] == "ready", results
    assert results["ownership"] == "staging_directory" and results["module"] == "install"
    assert results["xlsx_sha256"] == submitted["sha256"]
    assert [(case["case_id"], case["result"]) for case in results["cases"]] == [("999999990", "PASS"), ("999999991", "PASS")]
    # The image reached the cases through test_build, as InfoTest's scheduler passes it.
    assert all(f"target image {IMAGE}" in case["log"] for case in results["cases"])


def test_a_failed_upgrade_case_reports_fail_with_its_log_and_sessions(fake_env):
    gw = fake_env["gateway"]
    folder = _upgrade_cases(fake_env["apv"])
    (fake_env["apv"] / "fake_verdicts.json").write_text(json.dumps({"999999991": "FAIL"}), encoding="utf-8")
    submitted = _install(gw, _lease(gw), _request())
    assert submitted["ok"], submitted
    _wait_done(gw, ALICE, submitted["task_id"])
    results = gw.call(ALICE, "case_results", {"task_id": submitted["task_id"]})
    by_case = {case["case_id"]: case for case in results["cases"]}
    assert by_case["999999990"]["result"] == "PASS" and by_case["999999990"]["sessions"] == {}
    assert by_case["999999991"]["result"] == "FAIL" and "end case: 999999991" in by_case["999999991"]["log"]
    assert by_case["999999991"]["sessions"] == {}
    assert folder.is_dir()


def test_install_reports_structured_read_deadlines_only_for_the_affected_case(fake_env):
    gw = fake_env["gateway"]
    _upgrade_cases(fake_env["apv"])
    submitted = _install(gw, _lease(gw), _request())
    _wait_done(gw, ALICE, submitted["task_id"])
    task = gw.state.task(submitted["task_id"])
    base = framework.delivery_report_base(gw.cfg, task["staging_dir"])
    case, other = submitted["case_ids"]
    (base / case / "device.txt").write_bytes(
        b"[IST_READ_UNTIL_TIMEOUT] expected='Rebooting' timeout=80 cmd='YES'\r\n"
        b"[IST_READ_UNTIL_TIMEOUT] expected='Rebooting' timeout=60 cmd=''\r\n"
        b"[IST_READ_UNTIL_TIMEOUT] expected='synthetic' timeout=2.5 cmd='show version'\r\n"
        b"the word timeout or Rebooting in ordinary output is not a record\n"
        b"[IST_READ_UNTIL_TIMEOUT] expected='Rebooting' timeout=1 cmd='YES' extra\n"
        b"[IST_READ_UNTIL_TIMEOUT] expected='synthetic' timeout=2 cmd='private input'\n")
    answer = gw.call(ALICE, "case_results", {"task_id": submitted["task_id"]})
    rows = {item["case_id"]: item for item in answer["cases"]}
    assert rows[case]["read_timeouts"] == [
        {"seconds": 80, "reboot_confirmation": True, "version_read": False},
        {"seconds": 60, "reboot_confirmation": True, "version_read": False},
        {"seconds": 2.5, "reboot_confirmation": False, "version_read": True},
        {"seconds": 2, "reboot_confirmation": False, "version_read": False},
    ]
    assert "read_timeouts" not in rows[other]
    assert rows[case]["result"] == rows[other]["result"] == "PASS"


def test_an_inconsistent_install_request_is_refused_at_admission_without_touching_the_bed(fake_env):
    gw = fake_env["gateway"]
    _upgrade_cases(fake_env["apv"])
    lease = _lease(gw)
    for payload, reason in (
        (_request(image="brandOS-Beta_SYN-K_1_2_0_8.click"), "installs Beta.SYN-K.1.2.0.8"),
        (_request(image="Beta_SYN-K_1_2_0_7.iso"), "image must be an image file name"),
        (_request(image="../brandOS-Beta_SYN-K_1_2_0_7.click"), "image must be an image file name"),
        (_request(extra=True), "optional attempt"),
        (_request(attempt=0), "attempt is which try"),
        (_request(attempt="2"), "attempt is which try"),
        (base64.b64encode(b"not json").decode(), "not base64 of a UTF-8 JSON request"),
    ):
        refused = _install(gw, lease, payload)
        assert not refused["ok"] and reason in refused["error"], refused
        assert refused["stage"] == "admission" and refused["reached_device"] is False
        assert refused["request_record"] == "recorded"
    assert not list(gw.cfg.staging_parent.glob(f"cex_*/{framework.INSTALL_DIR}"))
    assert not gw.state.bed_busy()


def test_every_conf_device_needs_a_declared_upgrade_case(fake_env):
    gw = fake_env["gateway"]
    folder = _upgrade_cases(fake_env["apv"])
    (folder / "999999991.py").unlink()
    refused = _install(gw, _lease(gw), _request())
    assert not refused["ok"] and "upgrade case 999999991" in refused["error"], refused
    assert refused["stage"] == "precheck" and refused["reached_device"] is False


def test_upgrade_check_and_submission_require_the_same_device_mapping(fake_env, capsys):
    from gateway.cexg import main

    gw = fake_env["gateway"]
    lease = _lease(gw)
    path = fake_env["apv"] / "conf" / "bed.conf"
    original = path.read_text(encoding="utf-8")
    check = ["check", "--upgrade", "--config", str(fake_env["config"])]
    capsys.readouterr()
    path.write_text(original.replace("[comm]", "[comm]\nmarks = role%%one"), encoding="utf-8")
    assert main(check) == 2
    result = json.loads(capsys.readouterr().out)
    assert {c["check"] for c in result["checks"] if not c["ok"]} == {"device_names", "upgrade_files"}
    _upgrade_cases(fake_env["apv"])
    for names in ("one", "one,one", "one,,two"):
        path.write_text(original.replace("[comm]", f"[comm]\nmarks = role%%{names}"), encoding="utf-8")
        assert main(check) == 2
        result = json.loads(capsys.readouterr().out)
        assert [c["check"] for c in result["checks"] if not c["ok"]] == ["device_names"]
        refused = _install(gw, lease, _request())
        assert not refused["ok"] and refused["stage"] == "precheck"
        assert refused["reached_device"] is False
    path.write_text(original.replace("[comm]", "[comm]\nmarks = role%%one,two"), encoding="utf-8")
    assert main(check) == 0
    assert json.loads(capsys.readouterr().out)["case_count"] == 2
    assert not list(gw.cfg.staging_parent.glob(f"cex_*/{framework.INSTALL_DIR}"))
    assert not gw.state.bed_busy()


def test_a_repeated_install_request_is_never_launched_twice(fake_env):
    gw = fake_env["gateway"]
    _upgrade_cases(fake_env["apv"])
    lease = _lease(gw)
    payload = _request()
    first = _install(gw, lease, payload, request_id="install:once")
    assert first["ok"], first
    _wait_done(gw, ALICE, first["task_id"])
    again = gw.call(ALICE, "build_install", {**lease, "install_b64": payload, "request_id": "install:once",
                                             "dispatch_sequence": next(_sequences), "sequence_scope": "synthetic-executor"})
    assert not again["ok"] and again["stage"] in ("duplicate", "admission"), again
    queried = gw.call(ALICE, "case_request", {"request_id": "install:once"})
    assert queried["found"] and queried["state"] == "started" and queried["task_id"] == first["task_id"], queried
    assert len(list(gw.cfg.staging_parent.glob(f"cex_*/{framework.INSTALL_DIR}"))) == 1


def test_gc_claims_old_install_staging_and_reports(fake_env):
    gw = fake_env["gateway"]
    _upgrade_cases(fake_env["apv"])
    submitted = _install(gw, _lease(gw), _request())
    assert submitted["ok"], submitted
    _wait_done(gw, ALICE, submitted["task_id"])
    later = time.time() + 30 * 86400
    plan = prune.collect(gw.cfg, 7, now=later)
    staged = gw.cfg.staging_parent / submitted["task_id"] / framework.INSTALL_DIR
    reports = list((fake_env["apv"] / "report").glob(f"*/*/{submitted['task_id']}/{framework.INSTALL_DIR}"))
    assert len(reports) == 1
    # The request journal protects a task whose request is not collected yet, as for workbooks.
    protected = submitted["task_id"] in gw.state.protected_request_tasks()
    assert (staged in plan["staging"]) is not protected and (reports[0] in plan["reports"]) is not protected
    assert os.path.isdir(staged)


def _with_upgrade(fake_env, upgrade: str, env_section: str | None):
    """Rewrite the gateway config with an [upgrade] table and the conf with an [env] section, and load a new gateway."""
    from gateway.config import load
    from gateway.tools import Gateway

    conf = fake_env["apv"] / "conf" / "bed.conf"
    if env_section is not None:
        conf.write_text(conf.read_text(encoding="utf-8") + env_section, encoding="utf-8")
    config = fake_env["config"]
    config.write_text(config.read_text(encoding="utf-8") + upgrade, encoding="utf-8")
    return Gateway(load(config))


def test_with_a_build_repository_the_runner_stages_the_image_before_the_upgrade_cases(fake_env):
    gw = _with_upgrade(fake_env, '[upgrade]\nimage_source = "http://192.0.2.50/builds/"\n',
                       "[env]\nserver231 = 127.0.0.1, files\n")
    _upgrade_cases(fake_env["apv"])
    submitted = _install(gw, _lease(gw), _request())
    assert submitted["ok"], submitted
    assert submitted["image_staging"] == {"host": "server231", "dir": "/var/www/html", "source": "http://192.0.2.50/builds/"}
    paths = framework.task_paths(gw.cfg, submitted["task_id"])
    stage = json.loads(paths["stage"].read_text(encoding="utf-8"))
    assert {k: stage[k] for k in ("op", "host", "ip", "dir", "image", "source")} == {
        "op": "stage_image", "host": "server231", "ip": "127.0.0.1", "dir": "/var/www/html", "image": IMAGE,
        "source": "http://192.0.2.50/builds/"}
    runner = paths["runner"].read_text(encoding="utf-8").splitlines()
    staging = next(i for i, line in enumerate(runner) if "jumphost_agent.py" in line)
    pytest_line = next(i for i, line in enumerate(runner) if "-m pytest" in line)
    assert staging < pytest_line and runner[staging].endswith("|| true")
    # Staging cannot reach this synthetic host; the cases still run and report as usual.
    _wait_done(gw, ALICE, submitted["task_id"])
    results = gw.call(ALICE, "case_results", {"task_id": submitted["task_id"]})
    assert results["complete"] and [case["result"] for case in results["cases"]] == ["PASS", "PASS"], results
    assert '"error"' in paths["log"].read_text(encoding="utf-8").splitlines()[0]


def test_without_a_build_repository_the_runner_does_not_stage(fake_env):
    gw = fake_env["gateway"]
    _upgrade_cases(fake_env["apv"])
    submitted = _install(gw, _lease(gw), _request())
    assert submitted["ok"] and submitted["image_staging"] is None, submitted
    assert "jumphost_agent.py" not in framework.task_paths(gw.cfg, submitted["task_id"])["runner"].read_text(encoding="utf-8")


def test_pinned_image_failure_cannot_launch_a_device_case(fake_env):
    settings = ('[upgrade]\nimage_source = "http://192.0.2.50/builds/"\n'
                f'[upgrade.image_sha256]\n"{IMAGE}" = "{"1" * 64}"\n')
    gw = _with_upgrade(fake_env, settings, "[env]\nserver231 = 127.0.0.1, files\n")
    _upgrade_cases(fake_env["apv"])
    lease = _lease(gw)
    rejected = _install(gw, lease, _request(image="other-" + BUILD + ".click"))
    assert not rejected["ok"] and rejected["stage"] == "precheck" and not rejected["reached_device"]
    submitted = _install(gw, lease, _request())
    assert submitted["ok"]
    status = _wait_done(gw, ALICE, submitted["task_id"])
    assert status["rc"] != 0
    paths = framework.task_paths(gw.cfg, submitted["task_id"])
    assert not paths["junit"].exists()
    assert not (fake_env["apv"] / "fake_results.json").exists()


def test_recovery_is_bound_to_the_exact_mixed_bed_and_cannot_release_workbooks(fake_env, monkeypatch):
    from gateway.tools import mysql_safe_build
    folder = _upgrade_cases(fake_env["apv"])
    goal = mysql_safe_build(IMAGE.rsplit(".", 1)[0])
    scripts = [hashlib.sha256((folder / f"{case}.py").read_bytes()).hexdigest()
               for case in ("999999990", "999999991")]
    request = _request(attempt=2)
    digest = hashlib.sha256(base64.b64decode(request)).hexdigest()
    settings = ('[upgrade]\nimage_source = "http://192.0.2.50/builds/"\n'
                f'[upgrade.image_sha256]\n"{IMAGE}" = "{"1" * 64}"\n'
                f'[upgrade.recovery]\nimage="{IMAGE}"\nbuilds=["OLD", "{goal}"]\n'
                f'scripts={json.dumps(scripts)}\nrequest_sha256="{digest}"\n')
    path = fake_env["apv"] / "conf" / "bed.conf"
    path.write_text(path.read_text().replace("[comm]", "[comm]\nmarks = exec%%first,second"))
    gw = _with_upgrade(fake_env, settings, "[env]\nserver231 = 127.0.0.1, files\n")
    monkeypatch.setattr(framework, "device_reachable", lambda ip: True)
    observed = ["OLD", goal]
    monkeypatch.setattr(framework, "probe", lambda cfg, cmd, build, idx: {
        "output": f"Software Version : {observed[idx]}\n", "reached_device": True})
    lease = _lease(gw)
    assert not _install(gw, lease, request)["ok"]
    first = gw.call(ALICE, "env_prepare", lease)
    assert first["ready"] is False
    assert first["recovery"] == {"ready": True, "pending": [0], "target": goal, "request_sha256": digest}
    assert not _install(gw, lease, _request(attempt=3))["ok"]
    assert not _install(gw, lease, _request())["ok"]
    assert not gw.call(ALICE, "case_submit", lease)["ok"]
    assert not gw.call(ALICE, "env_prepare", {**lease, "services": ["missing"]})["recovery"]["ready"]
    assert not _install(gw, lease, request)["ok"]
    observed.reverse()
    assert not gw.call(ALICE, "env_prepare", lease)["recovery"]["ready"]
    observed.reverse()
    assert gw.call(ALICE, "env_prepare", lease)["recovery"]["ready"]
    assert gw.call(ALICE, "lease_release", lease)["released"]
    lease = _lease(gw)
    assert not _install(gw, lease, request)["ok"]
    assert gw.call(ALICE, "env_prepare", lease)["recovery"]["ready"]
    source = folder / "999999990.py"
    original = source.read_bytes()
    source.write_bytes(original + b"\n")
    assert not _install(gw, lease, request)["ok"]
    assert not gw.call(ALICE, "env_prepare", lease)["recovery"]["ready"]
    source.write_bytes(original)
    assert gw.call(ALICE, "env_prepare", lease)["recovery"]["ready"]
    launches = []
    monkeypatch.setattr(framework, "launch_install", lambda *args: launches.append(args[4]))
    assert _install(gw, lease, request)["ok"]
    assert not _install(gw, lease, request)["ok"]
    assert not gw.call(ALICE, "env_prepare", lease)["recovery"]["ready"]
    assert not _install(gw, lease, request)["ok"]
    assert launches == [goal]


def test_pinned_image_is_read_back_and_never_replaces_an_existing_file(tmp_path):
    class Files:
        lstat = staticmethod(os.lstat)
        remove = staticmethod(os.remove)
        rename = staticmethod(os.rename)

        @staticmethod
        def open(path, mode):
            if mode == "rb":
                return open(path, "rb")
            assert mode == "wx"
            out = open(path, "xb")
            out.set_pipelined = lambda enabled: None
            return out

    target = tmp_path / IMAGE
    payload = b"synthetic image"
    expected = hashlib.sha256(payload).hexdigest()
    stage = lambda b: stage_bytes(Files(), str(target), "synthetic", expected, lambda *a, **kw: io.BytesIO(b))
    assert "error" in stage(b"wrong")
    assert list(tmp_path.iterdir()) == []
    assert stage(payload)["sha256"] == expected
    assert target.read_bytes() == payload
    target.chmod(0o600)
    assert stage(b"unused")["status"] == "present"
    target.write_bytes(b"prior image")
    assert "error" in stage(payload)
    assert target.read_bytes() == b"prior image" and target.stat().st_mode & 0o777 == 0o600
    assert list(tmp_path.iterdir()) == [target]


def test_a_build_repository_without_the_image_host_in_the_conf_is_refused_before_the_bed(fake_env):
    gw = _with_upgrade(fake_env, '[upgrade]\nimage_source = "http://192.0.2.50/builds/"\n', None)
    _upgrade_cases(fake_env["apv"])
    refused = _install(gw, _lease(gw), _request())
    assert not refused["ok"] and "no address for the image host server231" in refused["error"], refused
    assert refused["stage"] == "precheck" and refused["reached_device"] is False


def test_an_attempt_makes_another_try_of_the_same_build_a_new_request(fake_env):
    gw = fake_env["gateway"]
    _upgrade_cases(fake_env["apv"])
    submitted = _install(gw, _lease(gw), _request(attempt=2))
    assert submitted["ok"] and submitted["attempt"] == 2, submitted
