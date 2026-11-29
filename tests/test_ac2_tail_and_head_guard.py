"""Head anchor integrity: append-only guard + recompute self-report.

These cover the gap where deleting the newest record leaves a chain that still
links cleanly and re-hashes correctly: only the stored head anchor can reveal it.
The anchor is protected by a database trigger so it cannot be rewound together
with the deletion.
"""

from __future__ import annotations

import pytest

from audit_chain.verifier import (
    BREAK_HEAD,
    BREAK_TAIL,
    AuditVerifier,
    verify_records,
)
from support.helpers import ORG, build_records, delete_record


def _delete_last_record(db, records) -> None:
    """Remove the newest record and rewind nothing else.

    delete_record goes through the ORM; the head anchor is left intact so the
    verifier can compare it against the recomputed tail.
    """
    delete_record(db, records[-1].id)


def test_delete_tail_reports_tail_truncated(db) -> None:
    records = build_records(db, count=6)
    _delete_last_record(db, records)

    outcome = AuditVerifier(db.factory()).verify(ORG)

    assert outcome.status == "broken"
    kinds = {item.kind for item in outcome.breaks}
    assert BREAK_TAIL in kinds, [b.as_dict() for b in outcome.breaks]
    tails = [item for item in outcome.breaks if item.kind == BREAK_TAIL]
    assert len(tails) == 1
    assert tails[0].seq == 6
    assert "tail truncated" in tails[0].detail
    # Self-report: recomputed tail is behind the stored anchor.
    assert outcome.recomputed_head_seq == 5
    assert outcome.stored_head_seq == 6
    assert outcome.missing_seqs == [6]
    # first_break_position ignores the head/tail anchor break for ordering, but
    # here the only break is the tail, so it is reported at position 6.
    assert outcome.first_break_position == 6


def test_delete_tail_recompute_does_not_depend_on_head(db) -> None:
    """The record-level walk alone sees a clean chain when only the tail is gone."""
    records = build_records(db, count=6)
    _delete_last_record(db, records)

    from sqlalchemy import select

    from audit_chain.models import AuditLog

    with db.factory()() as session:
        rows = list(
            session.scalars(select(AuditLog).order_by(AuditLog.seq.asc()))
        )

    no_anchor = verify_records(rows, org_id=ORG)
    assert no_anchor.status == "ok", no_anchor.as_dict()

    with_anchor = verify_records(
        rows, org_id=ORG, head_anchor=(6, records[-1].record_hash)
    )
    assert with_anchor.status == "broken"
    assert {item.kind for item in with_anchor.breaks} == {BREAK_TAIL}


def test_head_guard_forbids_delete(db) -> None:
    build_records(db, count=4)

    from sqlalchemy.exc import DBAPIError

    with pytest.raises(DBAPIError):
        db.execute("delete from audit_chain_head")

    assert db.scalar("select count(*) from audit_chain_head") == 1


def test_head_guard_forbids_rewind_after_tail_delete(db) -> None:
    """An attacker who deletes the tail cannot also rewind the anchor."""
    records = build_records(db, count=6)
    _delete_last_record(db, records)

    from sqlalchemy.exc import DBAPIError

    # last_seq 6 -> 5 (rewind) is rejected by the trigger.
    with pytest.raises(DBAPIError):
        db.execute(
            "update audit_chain_head set last_seq = last_seq - 1"
        )
    # same seq, change hash (rewrite) is rejected too.
    with pytest.raises(DBAPIError):
        db.execute(
            "update audit_chain_head set last_hash = :h",
            {"h": "b" * 64},
        )

    # The anchor is intact, so the verifier still reports tail truncation.
    outcome = AuditVerifier(db.factory()).verify(ORG)
    assert outcome.status == "broken"
    assert {item.kind for item in outcome.breaks} == {BREAK_TAIL}
    assert outcome.stored_head_seq == 6


def test_head_guard_forbids_skip_ahead(db) -> None:
    """The anchor may only advance by one; jumping ahead is rejected."""
    build_records(db, count=4)

    from sqlalchemy.exc import DBAPIError

    with pytest.raises(DBAPIError):
        db.execute(
            "update audit_chain_head set last_seq = last_seq + 2, last_hash = :h",
            {"h": "d" * 64},
        )
    assert db.scalar("select last_seq from audit_chain_head") == 4

def test_head_guard_allows_normal_append(db) -> None:
    """The append path (advancing last_seq) must not be blocked by the guard."""
    records = build_records(db, count=4)
    from audit_chain.chain import AuditChain

    chain = AuditChain(db.factory())
    extra = chain.append(
        org_id=ORG,
        action="member.update",
        entity_type="member",
        entity_id="m-extra",
        actor_id="u-0",
        payload={"k": "v"},
        created_at=records[-1].created_at,
        created_by="fixture",
    )
    assert extra.seq == 5
    assert db.scalar("select last_seq from audit_chain_head") == 5
    outcome = AuditVerifier(db.factory()).verify(ORG)
    assert outcome.status == "ok"