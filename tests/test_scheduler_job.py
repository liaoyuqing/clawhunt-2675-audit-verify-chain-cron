"""Daily job configuration: schedule maths, org resolution and a real cron run."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from support.helpers import ORG, build_db


def test_run_at_is_parsed() -> None:
    from audit_chain.scheduler import parse_run_at

    assert parse_run_at("02:30") == (2, 30)
    assert parse_run_at("0:05") == (0, 5)
    with pytest.raises(Exception):
        parse_run_at("24:00")
    with pytest.raises(Exception):
        parse_run_at("midnight")


def test_next_occurrence_is_the_following_day_when_past() -> None:
    from audit_chain.scheduler import next_occurrence

    now = datetime(2026, 3, 1, 9, 0)
    wake = next_occurrence(now, (2, 30))
    assert wake == datetime(2026, 3, 2, 2, 30)


def test_next_occurrence_is_today_when_still_ahead() -> None:
    from audit_chain.scheduler import next_occurrence

    now = datetime(2026, 3, 1, 1, 0)
    assert next_occurrence(now, (2, 30)) == datetime(2026, 3, 1, 2, 30)


def test_org_list_resolution(monkeypatch) -> None:
    from audit_chain.scheduler import org_ids_from_env

    monkeypatch.setenv("AUDIT_VERIFY_ORGS", f" {ORG} , other-org ,,")
    assert org_ids_from_env(None) == [ORG, "other-org"]
    assert org_ids_from_env("a,b") == ["a", "b"]


def test_scheduler_once_runs_and_exits(tmp_path: Path, capsys) -> None:
    db = tmp_path / "once.db"
    engine, factory, records = build_db(str(db), count=6)

    from audit_chain.scheduler import main

    code = main(
        ["--once", "--org", ORG, "--database-url", f"sqlite+pysqlite:///{db}", "--json"]
    )
    assert code == 0

    conn = sqlite3.connect(db)
    try:
        row = conn.execute(
            "select trigger, status, checked_count from audit_verify_run"
        ).fetchone()
    finally:
        conn.close()
    assert row[0] == "cron"
    assert row[1] == "ok"
    assert row[2] == 6


def test_scheduler_refuses_without_org(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AUDIT_VERIFY_ORGS", raising=False)

    from audit_chain.scheduler import main

    assert main(["--once", "--database-url", f"sqlite+pysqlite:///{tmp_path / 'x.db'}"]) == 2


def test_scheduler_alerts_on_broken_chain(tmp_path: Path) -> None:
    db = tmp_path / "alert.db"
    engine, factory, records = build_db(str(db), count=6)
    from support.helpers import delete_record

    delete_record(str(db), records[3].id)

    from audit_chain.scheduler import main

    main(["--once", "--org", ORG, "--database-url", f"sqlite+pysqlite:///{db}", "--json"])

    conn = sqlite3.connect(db)
    try:
        queued = conn.execute("select count(*) from notification_outbox").fetchone()[0]
        status = conn.execute(
            "select status, alert_status from audit_verify_run order by started_at desc"
        ).fetchone()
    finally:
        conn.close()
    assert queued == 2, "admin and auditor each get one alert row"
    assert status[0] == "broken"
    assert status[1] == "queued"
