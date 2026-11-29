"""Daily job configuration: schedule maths, org resolution and a real cron run."""

from __future__ import annotations

from datetime import datetime

import pytest

from support.helpers import ORG, build_records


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


def test_scheduler_once_runs_and_exits(db, capsys) -> None:
    build_records(db, count=6)

    from audit_chain.scheduler import main

    code = main(["--once", "--org", ORG, "--database-url", db.dsn, "--json"])
    assert code == 0

    row = db.rows("select trigger, status, checked_count from audit_verify_run")[0]
    assert row[0] == "cron"
    assert row[1] == "ok"
    assert row[2] == 6


def test_scheduler_refuses_without_org(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("AUDIT_VERIFY_ORGS", raising=False)

    from audit_chain.scheduler import main

    dummy = f"sqlite+pysqlite:///{tmp_path / 'x.db'}"
    assert main(["--once", "--database-url", dummy]) == 2


def test_scheduler_alerts_on_broken_chain(db) -> None:
    records = build_records(db, count=6)
    from support.helpers import delete_record

    delete_record(db, records[3].id)

    from audit_chain.scheduler import main

    main(["--once", "--org", ORG, "--database-url", db.dsn, "--json"])

    queued = db.scalar("select count(*) from notification_outbox")
    status = db.rows(
        "select status, alert_status from audit_verify_run order by started_at desc"
    )[0]
    assert queued == 2, "admin and auditor each get one alert row"
    assert status[0] == "broken"
    assert status[1] == "queued"
