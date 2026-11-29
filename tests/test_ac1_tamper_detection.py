"""AC1 - after a record is tampered with, verification reports that record id."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from audit_chain.verifier import BREAK_CONTENT, verify_records
from support.helpers import ORG, build_db, tamper_payload


def test_tampered_record_id_is_reported(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    engine, factory, records = build_db(str(db), count=10)
    target = records[4]

    original = verify_records(records, org_id=ORG, head_anchor=(10, records[-1].record_hash))
    assert original.status == "ok", original.as_dict()
    assert original.tampered_ids == []
    assert original.break_count == 0
    assert original.checked_count == 10

    tamper_payload(str(db), target.id, "vip")

    fresh = sqlite3.connect(db)
    try:
        rows = fresh.execute(
            "select id, seq, record_hash from audit_log order by seq"
        ).fetchall()
    finally:
        fresh.close()
    assert rows[4][0] == target.id
    assert rows[4][2] == target.record_hash, "tamper must not touch the stored digest"

    from audit_chain.db import make_engine, make_session_factory

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    from audit_chain.verifier import AuditVerifier

    outcome = AuditVerifier(factory2).verify(ORG)

    assert outcome.status == "broken"
    assert outcome.tampered_ids == [target.id], outcome.tampered_ids
    assert outcome.break_count >= 1
    assert outcome.first_break_position == 5
    content = [item for item in outcome.breaks if item.kind == BREAK_CONTENT]
    assert len(content) == 1
    assert content[0].record_id == target.id
    assert content[0].seq == 5
    assert "does not match" in content[0].detail
    # The tampered row must be the only content hit: neighbours are untouched.
    assert [item.record_id for item in content] == [target.id]


def test_tampered_record_reported_through_cli_exit_code(tmp_path: Path) -> None:
    db = tmp_path / "cli.db"
    engine, factory, records = build_db(str(db), count=6)
    tamper_payload(str(db), records[2].id, "edited-by-attacker")

    from audit_chain.cli import EXIT_BROKEN, main

    code = main(
        [
            "--org",
            ORG,
            "--database-url",
            f"sqlite+pysqlite:///{db}",
            "--json",
        ]
    )
    assert code == EXIT_BROKEN

    fresh = sqlite3.connect(db)
    try:
        run = fresh.execute(
            "select status, break_count, first_break_position, tampered_ids, checked_count"
            " from audit_verify_run order by started_at desc limit 1"
        ).fetchone()
    finally:
        fresh.close()
    assert run[0] == "broken"
    assert run[1] >= 1
    assert run[2] == 3
    assert records[2].id in json.loads(run[3])
    assert run[4] == 6


def test_untampered_chain_stays_green(tmp_path: Path) -> None:
    db = tmp_path / "clean.db"
    engine, factory, records = build_db(str(db), count=8)

    from audit_chain.cli import EXIT_OK, main

    code = main(["--org", ORG, "--database-url", f"sqlite+pysqlite:///{db}", "--quiet"])
    assert code == EXIT_OK

    from audit_chain.verifier import AuditVerifier

    outcome = AuditVerifier(factory).verify(ORG)
    assert outcome.status == "ok"
    assert outcome.tampered_ids == []
    assert outcome.missing_seqs == []


def test_updated_at_change_is_not_tampering(tmp_path: Path) -> None:
    """A maintenance update touching updated_at must not look like an attack."""
    from support.helpers import touch_updated_at

    db = tmp_path / "touch.db"
    engine, factory, records = build_db(str(db), count=5)
    touch_updated_at(str(db), records[1].id)

    from audit_chain.verifier import AuditVerifier

    outcome = AuditVerifier(factory).verify(ORG)
    assert outcome.status == "ok"
    assert outcome.tampered_ids == []


def test_deleted_at_soft_delete_is_not_tampering(tmp_path: Path) -> None:
    from datetime import datetime, timezone

    from audit_chain.db import make_engine, make_session_factory
    from audit_chain.models import AuditLog
    from audit_chain.verifier import AuditVerifier

    db = tmp_path / "soft.db"
    engine, factory, records = build_db(str(db), count=4)
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    with factory2() as session, session.begin():
        row = session.get(AuditLog, records[2].id)
        row.deleted_at = datetime.now(timezone.utc)

    outcome = AuditVerifier(factory2).verify(ORG)
    assert outcome.status == "ok"
    assert outcome.tampered_ids == []


@pytest.mark.parametrize("field", ["action", "actor_id", "entity_id", "created_at"])
def test_each_hashed_field_is_covered(tmp_path: Path, field: str) -> None:
    """Editing any hashed field must be caught, not just payload edits."""
    from datetime import timedelta

    from audit_chain.db import make_engine, make_session_factory
    from audit_chain.models import AuditLog
    from audit_chain.verifier import AuditVerifier

    db = tmp_path / f"field-{field}.db"
    engine, factory, records = build_db(str(db), count=4)
    target = records[1]
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    with factory2() as session, session.begin():
        row = session.get(AuditLog, target.id)
        if field == "action":
            row.action = "member.delete"
        elif field == "actor_id":
            row.actor_id = "u-9"
        elif field == "entity_id":
            row.entity_id = "m-999"
        else:
            row.created_at = row.created_at + timedelta(days=1)

    outcome = AuditVerifier(factory2).verify(ORG)
    assert outcome.status == "broken"
    assert target.id in outcome.tampered_ids
