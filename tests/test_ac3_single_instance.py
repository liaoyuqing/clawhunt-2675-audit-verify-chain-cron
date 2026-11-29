"""AC3 - when two instances start at the same time, only one runs the check.

The suite runs on SQLite by default and on PostgreSQL 16 when AUDIT_TEST_DSN is
set. The two-process race is real on both: the workers are OS processes
synchronised on a multiprocessing barrier and they compete on the same database
lease, exactly as production replicas would.
"""

from __future__ import annotations

import multiprocessing as mp
from datetime import datetime, timedelta, timezone

from audit_chain.lease import DatabaseLease
from audit_chain.models import AuditVerifyLease
from audit_chain.runner import LEASE_SKIPPED, VerifyService
from lease_worker import run_scheduled_worker
from support.helpers import ORG, build_records

CTX = mp.get_context("spawn")


def _run_rows(db) -> list:
    return db.rows(
        "select status, trigger, checked_count, break_count, lease_holder"
        " from audit_verify_run order by started_at"
    )


def test_two_processes_only_one_performs_verification(db) -> None:
    records = build_records(db, count=40)
    barrier = CTX.Barrier(2)
    queue = CTX.Queue()

    workers = [
        CTX.Process(target=run_scheduled_worker, args=(db.dsn, ORG, barrier, queue))
        for _ in range(2)
    ]
    for worker in workers:
        worker.start()
    reports = [queue.get(timeout=180) for _ in workers]
    for worker in workers:
        worker.join(timeout=180)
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


def test_four_processes_exactly_one_runs(db) -> None:
    build_records(db, count=25)
    barrier = CTX.Barrier(4)
    queue = CTX.Queue()

    workers = [
        CTX.Process(target=run_scheduled_worker, args=(db.dsn, ORG, barrier, queue))
        for _ in range(4)
    ]
    for worker in workers:
        worker.start()
    reports = [queue.get(timeout=180) for _ in workers]
    for worker in workers:
        worker.join(timeout=180)
        assert worker.exitcode == 0

    ran = [item for item in reports if not item["rejected_at_lease"]]
    assert len(ran) == 1, reports
    assert ran[0]["checked_count"] == 25

    verdicts = [row for row in _run_rows(db) if row[0] in {"ok", "broken", "empty"}]
    assert len(verdicts) == 1


def test_second_run_skips_while_lease_is_held(db) -> None:
    build_records(db, count=8)

    lease = DatabaseLease(db.factory())
    handle = lease.acquire("instance-a")
    assert handle is not None

    service = VerifyService(db.factory(), lease=DatabaseLease(db.factory()))
    result = service.run_scheduled([ORG], holder="instance-b")

    assert result.rejected_at_lease is True
    assert result.status == LEASE_SKIPPED
    assert result.outcome is None
    assert lease.current_holder() == "instance-a"

    lease.release(handle)
    after = service.run_scheduled([ORG], holder="instance-b")
    assert after.rejected_at_lease is False
    assert after.status == "ok"


def test_skipped_run_does_not_alert_or_scan(db) -> None:
    records = build_records(db, count=6)
    from support.helpers import delete_record

    delete_record(db, records[2].id)  # break the chain

    lease = DatabaseLease(db.factory())
    handle = lease.acquire("instance-a")

    service = VerifyService(db.factory(), lease=DatabaseLease(db.factory()))
    result = service.run_scheduled([ORG], holder="instance-b")
    assert result.rejected_at_lease is True
    assert result.alert_status is None

    outbox = db.scalar("select count(*) from notification_outbox")
    runs = db.rows("select status, checked_count from audit_verify_run")
    assert outbox == 0, "a skipped instance must not raise an alert"
    assert [(row[0], row[1]) for row in runs] == [(LEASE_SKIPPED, 0)]
    lease.release(handle)


def test_expired_lease_can_be_taken_over(db) -> None:
    build_records(db, count=5)

    past = datetime.now(timezone.utc) - timedelta(minutes=30)
    with db.factory()() as session, session.begin():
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

    lease = DatabaseLease(db.factory())
    assert lease.current_holder() is None, "an expired lease is not a live holder"
    handle = lease.acquire("instance-b")
    assert handle is not None
    assert lease.current_holder() == "instance-b"


def test_release_is_holder_scoped(db) -> None:
    build_records(db, count=3)

    lease = DatabaseLease(db.factory())
    handle = lease.acquire("instance-a")
    assert handle is not None

    impostor = type(handle)(handle.name, "instance-x", handle.expires_at, handle.ttl_seconds)
    assert lease.release(impostor) is False, "a different holder cannot release"
    assert lease.current_holder() == "instance-a"
    assert lease.release(handle) is True
    assert lease.current_holder() is None


def test_lease_is_renewable_by_owner_only(db) -> None:
    build_records(db, count=3)

    lease = DatabaseLease(db.factory(), ttl_seconds=60)
    handle = lease.acquire("instance-a")
    assert handle is not None
    first_expiry = handle.expires_at

    assert lease.renew(handle) is True
    assert handle.expires_at >= first_expiry

    other = type(handle)(handle.name, "instance-x", handle.expires_at, handle.ttl_seconds)
    assert lease.renew(other) is False


def test_single_instance_survives_sequential_reruns(db) -> None:
    """After a clean run the lease is released, so tomorrow's run can proceed."""
    build_records(db, count=4)

    service = VerifyService(db.factory())
    first = service.run_scheduled([ORG], holder="night-1")
    second = service.run_scheduled([ORG], holder="night-2")

    assert first.rejected_at_lease is False
    assert second.rejected_at_lease is False
    assert first.status == "ok"
    assert second.status == "ok"
    verdicts = [row for row in _run_rows(db) if row[0] == "ok"]
    assert len(verdicts) == 2
