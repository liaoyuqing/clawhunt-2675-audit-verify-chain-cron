"""AC2 - deleting a record in the middle reports where the chain broke."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from audit_chain.models import AuditLog
from audit_chain.verifier import (
    BREAK_GENESIS,
    BREAK_HEAD,
    BREAK_LINK,
    BREAK_MISSING,
    BREAK_TAIL,
    AuditVerifier,
    verify_records,
)
from support.helpers import ORG, as_json, build_records, delete_record


def test_deleted_middle_record_reports_break_position(db) -> None:
    records = build_records(db, count=10)
    removed = records[5]  # seq 6

    delete_record(db, removed.id)

    outcome = AuditVerifier(db.factory()).verify(ORG)

    assert outcome.status == "broken"
    assert outcome.missing_seqs == [6], outcome.missing_seqs
    assert outcome.checked_count == 9
    assert outcome.scanned_count == 9

    missing = [item for item in outcome.breaks if item.kind == BREAK_MISSING]
    assert len(missing) == 1
    assert missing[0].position == 6, "break position is the row that followed the gap"
    assert missing[0].seq == 7
    assert "1 record(s) missing between seq 5 and seq 7" == missing[0].detail

    links = [item for item in outcome.breaks if item.kind == BREAK_LINK]
    assert len(links) == 1, [item.as_dict() for item in outcome.breaks]
    assert links[0].record_id == records[6].id
    assert links[0].position == 6

    assert outcome.first_break_position == 6
    assert outcome.tampered_ids == []


def test_deleted_middle_break_comes_from_recompute_not_head(db) -> None:
    """A middle deletion is located by the record walk alone, not the head table."""
    records = build_records(db, count=10)
    delete_record(db, records[4].id)  # seq 5

    from sqlalchemy import select

    with db.factory()() as session:
        rows = list(
            session.scalars(select(AuditLog).order_by(AuditLog.seq.asc()))
        )

    # Pure recompute with NO head anchor still pinpoints the gap and the
    # break position, proving the answer does not come from audit_chain_head.
    recomputed = verify_records(rows, org_id=ORG)
    assert recomputed.status == "broken"
    assert recomputed.missing_seqs == [5]
    assert recomputed.first_break_position == 5
    kinds = {item.kind for item in recomputed.breaks}
    assert BREAK_MISSING in kinds
    assert BREAK_TAIL not in kinds and BREAK_HEAD not in kinds

    # The full verifier agrees on location; the head anchor adds no new gap.
    outcome = AuditVerifier(db.factory()).verify(ORG)
    assert outcome.missing_seqs == [5]
    assert outcome.first_break_position == 5
    assert outcome.recomputed_head_seq == outcome.stored_head_seq

def test_deleted_first_record_is_reported_as_genesis_break(db) -> None:
    records = build_records(db, count=6)
    delete_record(db, records[0].id)

    outcome = AuditVerifier(db.factory()).verify(ORG)

    assert outcome.status == "broken"
    assert outcome.missing_seqs == [1]
    kinds = {item.kind for item in outcome.breaks}
    assert BREAK_GENESIS in kinds or BREAK_LINK in kinds
    assert outcome.first_break_position == 1


def test_deleted_tail_record_is_caught_by_head_anchor(db) -> None:
    records = build_records(db, count=6)
    delete_record(db, records[-1].id)

    outcome = AuditVerifier(db.factory()).verify(ORG)

    assert outcome.status == "broken"
    assert outcome.missing_seqs == [6]
    # Deleting the newest row leaves the remaining links clean, so the gap is
    # only visible by comparing the recomputed tail against the stored anchor.
    tail = [item for item in outcome.breaks if item.kind == BREAK_TAIL]
    assert len(tail) == 1
    assert tail[0].detail.startswith("stored head says seq 6")
    assert outcome.recomputed_head_seq == 5
    assert outcome.stored_head_seq == 6
    assert outcome.first_break_position == 6


def test_two_deleted_records_report_both_seqs(db) -> None:
    records = build_records(db, count=10)
    delete_record(db, records[2].id)
    delete_record(db, records[7].id)

    outcome = AuditVerifier(db.factory()).verify(ORG)

    assert outcome.missing_seqs == [3, 8]
    assert outcome.first_break_position == 3
    assert outcome.status == "broken"


def test_deleted_middle_record_persisted_by_cli(db) -> None:
    records = build_records(db, count=8)
    delete_record(db, records[3].id)

    from audit_chain.cli import EXIT_BROKEN, main

    code = main(["--org", ORG, "--database-url", db.dsn, "--json"])
    assert code == EXIT_BROKEN

    row = db.rows(
        "select status, missing_seqs, breaks, first_break_position, checked_count"
        " from audit_verify_run order by started_at desc"
    )[0]
    assert row[0] == "broken"
    assert as_json(row[1]) == [4]
    breaks = as_json(row[2])
    assert any(item["kind"] == BREAK_MISSING for item in breaks)
    assert row[3] == 4
    assert row[4] == 7


def test_from_date_window_reports_only_new_damage(db) -> None:
    """--from limits the report window but the chain is still walked from genesis."""
    records = build_records(db, count=8)
    delete_record(db, records[1].id)  # seq 2, old damage

    verifier = AuditVerifier(db.factory())

    everything = verifier.verify(ORG)
    assert everything.status == "broken"
    assert everything.missing_seqs == [2]

    # Window starting after the damage: the missing seq is outside the window.
    cutoff = records[4].created_at - timedelta(minutes=30)
    windowed = verifier.verify(ORG, from_date=cutoff)
    assert windowed.checked_count == 4, windowed.as_dict()
    assert windowed.missing_seqs == []
    assert windowed.window_start_seq == 5
    assert windowed.status == "ok", "old damage outside the window is not re-alerted"


def test_from_date_still_catches_damage_inside_window(db) -> None:
    records = build_records(db, count=8)
    delete_record(db, records[5].id)  # seq 6, inside the window

    cutoff = records[4].created_at - timedelta(minutes=30)

    outcome = AuditVerifier(db.factory()).verify(ORG, from_date=cutoff)
    assert outcome.status == "broken"
    assert outcome.missing_seqs == [6]
    assert outcome.first_break_position == 6


def test_empty_org_is_empty_not_broken(db) -> None:
    build_records(db, count=2)
    outcome = verify_records([], org_id="no-such-org", head_anchor=(0, "0" * 64))
    assert outcome.status == "empty"
    assert outcome.break_count == 0


def test_soft_deleted_row_still_in_chain_is_not_missing(db) -> None:
    """deleted_at is a soft delete: the row stays, so the seq must not be missing."""
    records = build_records(db, count=6)
    with db.factory()() as session, session.begin():
        row = session.get(AuditLog, records[2].id)
        row.deleted_at = datetime.now(timezone.utc)

    outcome = AuditVerifier(db.factory()).verify(ORG)
    assert outcome.status == "ok"
    assert outcome.missing_seqs == []
    assert outcome.checked_count == 6