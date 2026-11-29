"""Supporting behaviour: digest rules, persistence, alerting and the CLI contract."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from audit_chain.canonical import GENESIS_PREV_HASH, canonical_json, record_hash
from audit_chain.db import make_engine, make_session_factory
from audit_chain.models import AuditLog
from audit_chain.notifier import build_alert, resolve_recipients
from audit_chain.runner import TRIGGER_CLI, TRIGGER_CRON, VerifyService
from audit_chain.verifier import BREAK_CONTENT, BREAK_LINK, verify_records
from support.helpers import ORG, build_db, delete_record, tamper_payload


# ---------------------------------------------------------------- digest rules
def test_canonical_json_is_key_order_independent() -> None:
    assert canonical_json({"b": 1, "a": 2}) == canonical_json({"a": 2, "b": 1})
    assert canonical_json({"a": "值"}) == '{"a":"值"}'


def test_digest_changes_when_any_content_field_changes() -> None:
    base = {
        "id": "id-1",
        "org_id": ORG,
        "seq": 1,
        "action": "a",
        "entity_type": "t",
        "entity_id": "e",
        "actor_id": "u",
        "payload": {"k": "v"},
        "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }
    first = record_hash(base, GENESIS_PREV_HASH)
    assert first == record_hash(dict(base), GENESIS_PREV_HASH)
    for field in ("id", "org_id", "action", "entity_type", "entity_id", "actor_id"):
        changed = dict(base)
        changed[field] = "different"
        assert record_hash(changed, GENESIS_PREV_HASH) != first, field
    changed_payload = dict(base)
    changed_payload["payload"] = {"k": "w"}
    assert record_hash(changed_payload, GENESIS_PREV_HASH) != first


def test_digest_is_bound_to_the_previous_hash() -> None:
    fields = {
        "id": "id-1",
        "org_id": ORG,
        "seq": 2,
        "action": "a",
        "entity_type": None,
        "entity_id": None,
        "actor_id": None,
        "payload": {},
        "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }
    assert record_hash(fields, GENESIS_PREV_HASH) != record_hash(fields, "f" * 64)


def test_chain_links_are_consistent(tmp_path: Path) -> None:
    db = tmp_path / "links.db"
    engine, factory, records = build_db(str(db), count=5)
    assert records[0].prev_hash == GENESIS_PREV_HASH
    for previous, current in zip(records, records[1:]):
        assert current.prev_hash == previous.record_hash
        assert current.seq == previous.seq + 1


# ------------------------------------------------------------- run persistence
def test_cli_run_is_persisted_with_trigger_and_duration(tmp_path: Path) -> None:
    db = tmp_path / "persist.db"
    engine, factory, records = build_db(str(db), count=7)

    from audit_chain.cli import main

    assert main(["--org", ORG, "--database-url", f"sqlite+pysqlite:///{db}", "--quiet"]) == 0

    conn = sqlite3.connect(db)
    try:
        row = conn.execute(
            "select trigger, status, checked_count, break_count, duration_ms,"
            " head_seq, finished_at from audit_verify_run"
        ).fetchone()
    finally:
        conn.close()
    assert row[0] == TRIGGER_CLI
    assert row[1] == "ok"
    assert row[2] == 7
    assert row[3] == 0
    assert row[4] is not None and row[4] >= 0
    assert row[5] == 7
    assert row[6] is not None


def test_no_persist_leaves_no_run_row(tmp_path: Path) -> None:
    db = tmp_path / "nopersist.db"
    engine, factory, records = build_db(str(db), count=4)

    from audit_chain.cli import main

    assert (
        main(
            [
                "--org",
                ORG,
                "--database-url",
                f"sqlite+pysqlite:///{db}",
                "--no-persist",
                "--quiet",
            ]
        )
        == 0
    )
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("select count(*) from audit_verify_run").fetchone()[0] == 0
    finally:
        conn.close()


def test_cron_run_uses_cron_trigger(tmp_path: Path) -> None:
    db = tmp_path / "cron.db"
    engine, factory, records = build_db(str(db), count=3)
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)

    result = VerifyService(factory2).run_scheduled([ORG], holder="nightly-1")
    assert result.status == "ok"

    conn = sqlite3.connect(db)
    try:
        trigger = conn.execute("select trigger from audit_verify_run").fetchone()[0]
    finally:
        conn.close()
    assert trigger == TRIGGER_CRON


# -------------------------------------------------------------------- alerting
def test_broken_chain_queues_alert_for_admin_and_auditor(tmp_path: Path) -> None:
    db = tmp_path / "alert.db"
    engine, factory, records = build_db(str(db), count=9)
    tamper_payload(str(db), records[3].id, "changed")

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    result = VerifyService(factory2).run(ORG)

    assert result.status == "broken"
    assert result.alert_status == "queued"
    assert sorted(result.alert_recipients) == [
        "audit-desk@example.test",
        "ops-admin@example.test",
    ]

    conn = sqlite3.connect(db)
    try:
        rows = conn.execute(
            "select recipient_role, recipient_address, severity, status, subject"
            " from notification_outbox order by recipient_role"
        ).fetchall()
    finally:
        conn.close()
    assert [row[0] for row in rows] == ["admin", "auditor"]
    assert all(row[2] == "critical" for row in rows)
    assert all(row[3] == "pending" for row in rows)
    assert all("hash chain broken" in row[4] for row in rows)


def test_healthy_chain_sends_no_alert(tmp_path: Path) -> None:
    db = tmp_path / "noalert-ok.db"
    engine, factory, records = build_db(str(db), count=5)

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    result = VerifyService(factory2).run(ORG)

    assert result.status == "ok"
    assert result.alert_status is None
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("select count(*) from notification_outbox").fetchone()[0] == 0
    finally:
        conn.close()


def test_alert_body_lists_break_positions_without_payload_text(tmp_path: Path) -> None:
    db = tmp_path / "body.db"
    engine, factory, records = build_db(str(db), count=6)
    delete_record(str(db), records[2].id)

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    from audit_chain.verifier import AuditVerifier

    outcome = AuditVerifier(factory2).verify(ORG)
    message = build_alert(outcome, org_id=ORG)

    assert "first_break_position=3" in message.body
    assert "missing_seqs=3" in message.body
    assert "kind=missing_records" in message.body
    assert "member.update" not in message.body, "payload text must not leak"
    assert "amount_cents" not in message.body
    assert message.severity == "critical"
    assert len(message.subject) <= 200


def test_member_role_is_not_alerted(tmp_path: Path) -> None:
    db = tmp_path / "roles.db"
    engine, factory, records = build_db(str(db), count=4)
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)

    recipients = resolve_recipients(factory2, ORG)
    roles = {role for role, _channel, _address in recipients}
    assert roles == {"admin", "auditor"}, roles
    assert "member-desk@example.test" not in {row[2] for row in recipients}


def test_missing_recipients_is_reported_not_crashing(tmp_path: Path) -> None:
    """A broken chain with nobody subscribed must still record the verdict."""
    db = tmp_path / "norec.db"
    engine, factory, records = build_db(str(db), count=4)
    tamper_payload(str(db), records[1].id, "changed")

    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)
    from sqlalchemy import text

    with factory2() as session, session.begin():
        session.execute(text("delete from notification_recipient"))

    result = VerifyService(factory2).run(ORG)
    assert result.status == "broken"
    assert result.alert_status == "no_recipients"
    assert result.alert_recipients == []

    conn = sqlite3.connect(db)
    try:
        row = conn.execute(
            "select status, alert_status from audit_verify_run"
        ).fetchone()
        outbox = conn.execute("select count(*) from notification_outbox").fetchone()[0]
    finally:
        conn.close()
    assert row[0] == "broken"
    assert row[1] == "no_recipients"
    assert outbox == 0


# ----------------------------------------------------------------------- CLI
def test_cli_requires_org(tmp_path: Path) -> None:
    from audit_chain.cli import main

    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


def test_cli_rejects_bad_date(tmp_path: Path) -> None:
    from audit_chain.cli import EXIT_USAGE, main

    assert main(["--org", ORG, "--from", "not-a-date", "--quiet"]) == EXIT_USAGE


def test_cli_reports_unknown_database_as_run_failure(tmp_path: Path) -> None:
    from audit_chain.cli import EXIT_RUN_FAILED, main

    missing_dir = tmp_path / "does" / "not" / "exist"
    code = main(
        [
            "--org",
            ORG,
            "--database-url",
            f"sqlite+pysqlite:///{missing_dir / 'x.db'}",
            "--quiet",
        ]
    )
    assert code == EXIT_RUN_FAILED


def test_cli_json_report_shape(tmp_path: Path, capsys) -> None:
    db = tmp_path / "json.db"
    engine, factory, records = build_db(str(db), count=5)

    from audit_chain.cli import main

    assert (
        main(["--org", ORG, "--database-url", f"sqlite+pysqlite:///{db}", "--json"]) == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["checked_count"] == 5
    assert payload["trigger"] == TRIGGER_CLI
    assert payload["tampered_ids"] == []
    assert payload["missing_seqs"] == []
    assert payload["break_count"] == 0


def test_cli_from_date_accepts_date_and_timestamp(tmp_path: Path) -> None:
    from audit_chain.cli import parse_from_date

    assert parse_from_date("2026-02-02") == datetime(2026, 2, 2)
    assert parse_from_date("2026-02-02T08:30:00Z").year == 2026
    assert parse_from_date(None) is None


# ---------------------------------------------------------- head anchor rules
def test_head_anchor_mismatch_is_reported() -> None:
    fields = {
        "id": "x",
        "org_id": ORG,
        "seq": 1,
        "action": "a",
        "entity_type": None,
        "entity_id": None,
        "actor_id": None,
        "payload": {},
        "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }
    digest = record_hash(fields, GENESIS_PREV_HASH)
    record = {**fields, "prev_hash": GENESIS_PREV_HASH, "record_hash": digest}

    clean = verify_records([record], org_id=ORG, head_anchor=(1, digest))
    assert clean.status == "ok"

    wrong = verify_records([record], org_id=ORG, head_anchor=(1, "a" * 64))
    assert wrong.status == "broken"


def test_duplicate_seq_is_reported() -> None:
    fields = {
        "id": "x",
        "org_id": ORG,
        "seq": 1,
        "action": "a",
        "entity_type": None,
        "entity_id": None,
        "actor_id": None,
        "payload": {},
        "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }
    digest = record_hash(fields, GENESIS_PREV_HASH)
    first = {**fields, "prev_hash": GENESIS_PREV_HASH, "record_hash": digest}
    second = {**fields, "prev_hash": digest, "record_hash": digest}

    outcome = verify_records([first, second], org_id=ORG)
    assert outcome.status == "broken"
    kinds = {item.kind for item in outcome.breaks}
    assert "duplicate_seq" in kinds or BREAK_LINK in kinds