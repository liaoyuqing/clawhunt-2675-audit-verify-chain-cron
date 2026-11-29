"""AC3 - when two instances start at the same time, only one runs the check."""

from __future__ import annotations

import multiprocessing as mp
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from audit_chain.db import make_engine, make_session_factory
from audit_chain.lease import DatabaseLease
from audit_chain.models import AuditVerifyLease
from audit_chain.runner import LEASE_SKIPPED, VerifyService
from support.helpers import ORG, build_db
from lease_worker import run_scheduled_worker

CTX = mp.get_context("spawn")


def _run_rows(db: Path) -> list[tuple]:
    conn = sqlite3.connect(db)
    try:
        return conn.execute(
            "select status, trigger, checked_count, break_count, lease_holder"
            " from audit_verify_run order by started_at"
        ).fetchall()
    finally:
        conn.close()


def test_two_processes_only_one_performs_verification(tmp_path: Path) -> None:
    db = tmp_path / "race.db"
    engine, factory, records = build_db(str(db), count=40)
    barrier = CTX.Barrier(2)
    queue = CTX.Queue()

    workers = [
        CTX.Process(target=run_scheduled_worker, args=(str(db), ORG, barrier, queue))
        for _ in range(2)
    ]
    for worker in workers:
        worker.start()
    reports = [queue.get(timeout=90) for _ in workers]
    for worker in workers:
        worker.join(timeout=90)
        assert worker.exitcode == 0

    winner = [item for item in reports if not item["rejected_at_lease"]]
    loser = [item for item in reports if item["rejected_at_lease"]]
    assert len(winner) == 1, reports
    assert len(loser) == 1, reports
    assert winner[0]["status"] == "ok"
    assert winner[0]["checked_count"] == 40
    assert loser[0]["status"] == LEASE_SKIPPED

    rows = _run_rows(db)
    assert len(rows) == 2
    verdicts = [row for row in rows if row[0] in {"ok", "broken", "empty"}]
    skipped = [row for row in rows if row[0] == LEASE_SKIPPED]
    assert len(verdicts) == 1, rows
    assert verdicts[0][2] == 40
    assert len(skipped) == 1

    holder = winner[0]["holder"]
    assert holder and holder in {row[4] for row in rows}


def test_four_processes_exactly_one_runs(tmp_path: Path) -> None:
    db = tmp_path / "race4.db"
    engine, factory, records = build_db(str(db), count=25)
    barrier = CTX.Barrier(4)
    queue = CTX.Queue()

    workers = [
        CTX.Process(target=run_scheduled_worker, args=(str(db), ORG, barrier, queue))
        for _ in range(4)
    ]
    for worker in workers:
        worker.start()
    reports = [queue.get(timeout=90) for _ in workers]
    for worker in workers:
        worker.join(timeout=90)
        assert worker.exitcode == 0

    ran = [item for item in reports if not item["rejected_at_lease"]]
    assert len(ran) == 1, reports
    assert ran[0]["checked_count"] == 25

    verdicts = [row for row in _run_rows(db) if row[0] in {"ok", "broken", "empty"}]
    assert len(verdicts) == 1


def test_second_run_skips_while_lease_is_held(tmp_path: Path) -> None:
    db = tmp_path / "held.db"
    engine, factory, records = build_db(str(db), count=8)
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)

    lease = DatabaseLease(factory2)
    handle = lease.acquire("instance-a")
    assert handle is not None

    service = VerifyService(factory2, lease=DatabaseLease(factory2))
    result = service.run_scheduled([ORG], holder="instance-b")

    assert result.rejected_at_lease is True
    assert result.status == LEASE_SKIPPED
    assert result.outcome is None
    assert lease.current_holder() == "instance-a"

    lease.release(handle)
    after = service.run_scheduled([ORG], holder="instance-b")
    assert after.rejected_at_lease is False
    assert after.status == "ok"


def test_skipped_run_does_not_alert_or_scan(tmp_path: Path) -> None:
    db = tmp_path / "noalert.db"
    engine, factory, records = build_db(str(db), count=6)
    from support.helpers import delete_record

    delete_record(str(db), records[2].id)  # break the chain

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    lease = DatabaseLease(factory2)
    handle = lease.acquire("instance-a")

    service = VerifyService(factory2, lease=DatabaseLease(factory2))
    result = service.run_scheduled([ORG], holder="instance-b")
    assert result.rejected_at_lease is True
    assert result.alert_status is None

    conn = sqlite3.connect(db)
    try:
        outbox = conn.execute("select count(*) from notification_outbox").fetchone()[0]
        runs = conn.execute(
            "select status, checked_count from audit_verify_run"
        ).fetchall()
    finally:
        conn.close()
    assert outbox == 0, "a skipped instance must not raise an alert"
    assert runs == [(LEASE_SKIPPED, 0)]
    lease.release(handle)


def test_expired_lease_can_be_taken_over(tmp_path: Path) -> None:
    db = tmp_path / "expired.db"
    engine, factory, records = build_db(str(db), count=5)
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)

    past = datetime.now(timezone.utc) - timedelta(minutes=30)
    with factory2() as session, session.begin():
        session.add(
            AuditVerifyLease(
                name="audit-verify-daily",
                holder="crashed-instance",
                acquired_at=past - timedelta(minutes=10),
                expires_at=past,
                heartbeat_at=past,
                version=3,
            )
        )

    lease = DatabaseLease(factory2)
    assert lease.current_holder() is None, "an expired lease is not a live holder"
    handle = lease.acquire("instance-b")
    assert handle is not None
    assert lease.current_holder() == "instance-b"


def test_release_is_holder_scoped(tmp_path: Path) -> None:
    db = tmp_path / "scoped.db"
    engine, factory, records = build_db(str(db), count=3)
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)

    lease = DatabaseLease(factory2)
    handle = lease.acquire("instance-a")
    assert handle is not None

    impostor = type(handle)(handle.name, "instance-x", handle.expires_at, handle.ttl_seconds)
    assert lease.release(impostor) is False, "a different holder cannot release"
    assert lease.current_holder() == "instance-a"
    assert lease.release(handle) is True
    assert lease.current_holder() is None


def test_lease_is_renewable_by_owner_only(tmp_path: Path) -> None:
    db = tmp_path / "renew.db"
    engine, factory, records = build_db(str(db), count=3)
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)

    lease = DatabaseLease(factory2, ttl_seconds=60)
    handle = lease.acquire("instance-a")
    assert handle is not None
    first_expiry = handle.expires_at

    assert lease.renew(handle) is True
    assert handle.expires_at >= first_expiry

    other = type(handle)(handle.name, "instance-x", handle.expires_at, handle.ttl_seconds)
    assert lease.renew(other) is False


def test_single_instance_survives_sequential_reruns(tmp_path: Path) -> None:
    """After a clean run the lease is released, so tomorrow's run can proceed."""
    db = tmp_path / "sequential.db"
    engine, factory, records = build_db(str(db), count=4)
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)

    service = VerifyService(factory2)
    first = service.run_scheduled([ORG], holder="night-1")
    second = service.run_scheduled([ORG], holder="night-2")

    assert first.rejected_at_lease is False
    assert second.rejected_at_lease is False
    assert first.status == "ok"
    assert second.status == "ok"
    verdicts = [row for row in _run_rows(db) if row[0] == "ok"]
    assert len(verdicts) == 2
