"""日志尾部截取按完整行对齐，不截出半行。"""

from __future__ import annotations

from gateway import framework


def test_log_tails_start_on_a_whole_line_so_no_half_secret_survives(fake_env):
    cfg = fake_env["gateway"].cfg
    case = "202609260000000082"
    base = fake_env["apv"] / "report" / "r1" / "x" / "ist_staging_sdns" / case / "test_xlsx" / \
        "case.xlsx" / case
    base.mkdir(parents=True)
    tail = "vpass\nsecond line\n"
    (base / f"{case}.txt").write_text("first line\nlogin de" + tail, encoding="utf-8")
    logs = framework.batch_logs(cfg, "sdns", case, 0, max_chars=len(tail))
    assert logs[case]["log"] == "second line\n", "半截的首行（口令的后半截）不回给客户端"
