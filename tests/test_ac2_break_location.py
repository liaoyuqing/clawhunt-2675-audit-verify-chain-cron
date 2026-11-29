"""AC2 - deleting a record in the middle reports where the chain broke."""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from pathlib import Path

from audit_chain.db import make_engine, make_session_factory
from audit_chain.models import AuditLog
from audit_chain.verifier import (
    BREAK_GENESIS,
    BREAK_HEAD,
    BREAK_LINK,
    BREAK_MISSING,
    AuditVerifier,
    verify_records,
)
from support.helpers import ORG, build_db, delete_record


def test_deleted_middle_record_reports_break_position(tmp_path: Path) -> None:
    db = tmp_path / "gap.db"
    engine, factory, records = build_db(str(db), count=10)
    removed = records[5]  # seq 6

    delete_record(str(db), removed.id)

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    outcome = AuditVerifier(factory2).verify(ORG)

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


def test_deleted_first_record_is_reported_as_genesis_break(tmp_path: Path) -> None:
    db = tmp_path / "headless.db"
    engine, factory, records = build_db(str(db), count=6)
    delete_record(str(db), records[0].id)

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    outcome = AuditVerifier(factory2).verify(ORG)

    assert outcome.status == "broken"
    assert outcome.missing_seqs == [1]
    kinds = {item.kind for item in outcome.breaks}
    assert BREAK_GENESIS in kinds or BREAK_LINK in kinds
    assert outcome.first_break_position == 1


def test_deleted_tail_record_is_caught_by_head_anchor(tmp_path: Path) -> None:
    db = tmp_path / "tail.db"
    engine, factory, records = build_db(str(db), count=6)
    delete_record(str(db), records[-1].id)

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    outcome = AuditVerifier(factory2).verify(ORG)

    assert outcome.status == "broken"
    assert outcome.missing_seqs == [6]
    head = [item for item in outcome.breaks if item.kind == BREAK_HEAD]
    assert len(head) == 1
    assert head[0].detail.startswith("head anchor says seq 6")
    assert outcome.first_break_position == 6


def test_two_deleted_records_report_both_seqs(tmp_path: Path) -> None:
    db = tmp_path / "twogaps.db"
    engine, factory, records = build_db(str(db), count=10)
    delete_record(str(db), records[2].id)
    delete_record(str(db), records[7].id)

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    outcome = AuditVerifier(factory2).verify(ORG)

    assert outcome.missing_seqs == [3, 8]
    assert outcome.first_break_position == 3
    assert outcome.status == "broken"


def test_deleted_middle_record_persisted_by_cli(tmp_path: Path) -> None:
    db = tmp_path / "cli-gap.db"
    engine, factory, records = build_db(str(db), count=8)
    delete_record(str(db), records[3].id)

    from audit_chain.cli import EXIT_BROKEN, main

    code = main(["--org", ORG, "--database-url", f"sqlite+pysqlite:///{db}", "--json"])
    assert code == EXIT_BROKEN

    fresh = sqlite3.connect(db)
    try:
        row = fresh.execute(
            "select status, missing_seqs, breaks, first_break_position, checked_count"
            " from audit_verify_run order by started_at desc limit 1"
        ).fetchone()
    finally:
        fresh.close()
    assert row[0] == "broken"
    assert json.loads(row[1]) == [4]
    breaks = json.loads(row[2])
    assert any(item["kind"] == BREAK_MISSING for item in breaks)
    assert row[3] == 4
    assert row[4] == 7


def test_from_date_window_reports_only_new_damage(tmp_path: Path) -> None:
    """--from limits the report window but the chain is still walked from genesis."""
    db = tmp_path / "window.db"
    engine, factory, records = build_db(str(db), count=8)
    delete_record(str(db), records[1].id)  # seq 2, old damage

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    verifier = AuditVerifier(factory2)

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


def test_from_date_still_catches_damage_inside_window(tmp_path: Path) -> None:
    db = tmp_path / "window2.db"
    engine, factory, records = build_db(str(db), count=8)
    delete_record(str(db), records[5].id)  # seq 6, inside the window

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    cutoff = records[4].created_at - timedelta(minutes=30)

    outcome = AuditVerifier(factory2).verify(ORG, from_date=cutoff)
    assert outcome.status == "broken"
    assert outcome.missing_seqs == [6]
    assert outcome.first_break_position == 6


def test_empty_org_is_empty_not_broken(tmp_path: Path) -> None:
    db = tmp_path / "empty.db"
    engine, factory, records = build_db(str(db), count=2)
    outcome = verify_records([], org_id="no-such-org", head_anchor=(0, "0" * 64))
    assert outcome.status == "empty"
    assert outcome.break_count == 0


def test_soft_deleted_row_still_in_chain_is_not_missing(tmp_path: Path) -> None:
    """deleted_at is a soft delete: the row stays, so the seq must not be missing."""
    from datetime import datetime, timezone

    db = tmp_path / "softdel.db"
    engine, factory, records = build_db(str(db), count=6)
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    with factory2() as session, session.begin():
        row = session.get(AuditLog, records[2].id)
        row.deleted_at = datetime.now(timezone.utc)

    outcome = AuditVerifier(factory2).verify(ORG)
    assert outcome.status == "ok"
    assert outcome.missing_seqs == []
    assert outcome.checked_count == 6