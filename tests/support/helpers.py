"""Helpers shared by the test modules."""

from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from audit_chain.chain import AuditChain  # noqa: E402
from audit_chain.db import (  # noqa: E402
    create_schema,
    make_engine,
    make_session_factory,
)
from audit_chain.models import AuditLog, NotificationRecipient  # noqa: E402

ORG = "8b1f4c62-36b7-4c1d-9d0e-1a2b3c4d5e6f"
BASE = datetime(2026, 2, 2, 8, 0, tzinfo=timezone.utc)


def build_db(path: str, count: int = 10, org_id: str = ORG):
    """Create a database file with count chained records and return the parts."""
    engine = make_engine(f"sqlite+pysqlite:///{path}")
    create_schema(engine)
    factory = make_session_factory(engine)
    chain = AuditChain(factory)
    records = []
    for index in range(count):
        records.append(
            chain.append(
                org_id=org_id,
                action="member.update" if index % 2 else "member.create",
                entity_type="member",
                entity_id=f"m-{index:03d}",
                actor_id=f"u-{index % 3}",
                payload={"field": "tier", "value": index, "amount_cents": 250 * index},
                created_at=BASE + timedelta(hours=index),
                created_by="fixture",
            )
        )
    with factory() as session, session.begin():
        for role, address in (
            ("admin", "ops-admin@example.test"),
            ("auditor", "audit-desk@example.test"),
            ("member", "member-desk@example.test"),
        ):
            session.add(
                NotificationRecipient(
                    org_id=org_id, role=role, channel="email", address=address
                )
            )
    return engine, factory, records


def tamper_payload(path: str, record_id: str, new_value: str) -> None:
    """Simulate an attacker editing one row directly in the database."""
    engine = make_engine(f"sqlite+pysqlite:///{path}")
    factory = make_session_factory(engine)
    with factory() as session, session.begin():
        row = session.get(AuditLog, record_id)
        payload = dict(row.payload)
        payload["field"] = new_value
        row.payload = payload


def delete_record(path: str, record_id: str) -> None:
    engine = make_engine(f"sqlite+pysqlite:///{path}")
    factory = make_session_factory(engine)
    with factory() as session, session.begin():
        row = session.get(AuditLog, record_id)
        session.delete(row)


def touch_updated_at(path: str, record_id: str) -> None:
    """Maintenance update that must NOT be reported as tampering."""
    engine = make_engine(f"sqlite+pysqlite:///{path}")
    factory = make_session_factory(engine)
    with factory() as session, session.begin():
        row = session.get(AuditLog, record_id)
        row.updated_at = datetime.now(timezone.utc)


def wait_for_file(path: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise TimeoutError(path)
