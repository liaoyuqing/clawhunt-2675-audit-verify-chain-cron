"""Helpers shared by the test modules.

The suite runs against SQLite by default so `python -m pytest` works with no
service installed. When the environment variable `AUDIT_TEST_DSN` points at a
PostgreSQL server, every test instead runs against that server, each test inside
its own isolated schema which is dropped afterwards. Nothing here hard-codes a
credential: the DSN is taken from the environment only.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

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

#: When set to a SQLAlchemy PostgreSQL DSN, the whole suite runs on PostgreSQL.
TEST_DSN_ENV = "AUDIT_TEST_DSN"

_admin_engines: dict[str, Engine] = {}


def test_dsn() -> str | None:
    value = os.environ.get(TEST_DSN_ENV)
    return value or None


def running_on_postgres() -> bool:
    dsn = test_dsn()
    return bool(dsn) and dsn.startswith("postgres")


def _admin_engine(dsn: str) -> Engine:
    engine = _admin_engines.get(dsn)
    if engine is None:
        engine = create_engine(dsn, future=True, pool_pre_ping=True)
        _admin_engines[dsn] = engine
    return engine


def scoped_dsn(dsn: str, schema: str) -> str:
    """Return the same DSN with search_path pinned to one schema."""
    sep = "&" if "?" in dsn else "?"
    return dsn + sep + "options=" + quote(f"-csearch_path={schema}", safe="")


class Database:
    """One isolated test database plus the read helpers the tests use."""

    def __init__(
        self,
        dsn: str,
        *,
        schema: str | None = None,
        admin_dsn: str | None = None,
        tempdir: str | None = None,
    ) -> None:
        self.dsn = dsn
        self.schema = schema
        self.admin_dsn = admin_dsn
        self.tempdir = tempdir
        self.engine = make_engine(dsn)
        self._factory = make_session_factory(self.engine)

    # -- lifecycle -------------------------------------------------------
    def create_schema(self) -> None:
        create_schema(self.engine)

    def factory(self):
        return self._factory

    def close(self) -> None:
        try:
            self.engine.dispose()
        finally:
            if self.schema and self.admin_dsn:
                admin = _admin_engine(self.admin_dsn)
                with admin.begin() as conn:
                    conn.execute(
                        text('DROP SCHEMA IF EXISTS "%s" CASCADE' % self.schema)
                    )
            if self.tempdir:
                shutil.rmtree(self.tempdir, ignore_errors=True)

    # -- raw read helpers (used rarely; ORM sessions are preferred) -------
    def rows(self, statement: str, params: dict | None = None) -> list:
        with self.engine.begin() as conn:
            return conn.execute(text(statement), params or {}).fetchall()

    def scalar(self, statement: str, params: dict | None = None):
        with self.engine.begin() as conn:
            return conn.execute(text(statement), params or {}).scalar()

    def execute(self, statement: str, params: dict | None = None) -> None:
        with self.engine.begin() as conn:
            conn.execute(text(statement), params or {})


def new_database(name: str = "audit") -> Database:
    """Create an isolated database: a SQLite file or a PostgreSQL schema."""
    dsn = test_dsn()
    if dsn is None:
        tempdir = tempfile.mkdtemp(prefix="audit-test-")
        path = os.path.join(tempdir, f"{name}.db")
        return Database(f"sqlite+pysqlite:///{path}", tempdir=tempdir)
    schema = "t_" + uuid.uuid4().hex[:16]
    admin = _admin_engine(dsn)
    with admin.begin() as conn:
        conn.execute(text('CREATE SCHEMA "%s"' % schema))
    return Database(scoped_dsn(dsn, schema), schema=schema, admin_dsn=dsn)


def build_records(db: Database, count: int = 10, org_id: str = ORG) -> list[AuditLog]:
    """Create the schema, append `count` chained records and register recipients."""
    db.create_schema()
    factory = db.factory()
    chain = AuditChain(factory)
    records: list[AuditLog] = []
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
    return records


def tamper_payload(db: Database, record_id: str, new_value: str) -> None:
    """Simulate an attacker editing one row directly in the database."""
    factory = db.factory()
    with factory() as session, session.begin():
        row = session.get(AuditLog, record_id)
        payload = dict(row.payload)
        payload["field"] = new_value
        row.payload = payload


def delete_record(db: Database, record_id: str) -> None:
    factory = db.factory()
    with factory() as session, session.begin():
        session.delete(session.get(AuditLog, record_id))


def touch_updated_at(db: Database, record_id: str) -> None:
    """Maintenance update that must NOT be reported as tampering."""
    factory = db.factory()
    with factory() as session, session.begin():
        row = session.get(AuditLog, record_id)
        row.updated_at = datetime.now(timezone.utc)


def as_json(value):
    """Normalise a JSON column read back from the database.

    SQLite returns the stored JSON as text; PostgreSQL returns it already
    parsed into Python objects. This makes the two behave the same in tests.
    """
    if isinstance(value, (list, dict)):
        return value
    import json as _json

    return _json.loads(value)


def broken_dsn() -> str:
    """A DSN guaranteed to fail on connect, for the run-failure test."""
    dsn = test_dsn()
    if dsn is None:
        missing = os.path.join(
            tempfile.gettempdir(), "audit-no-such-dir-" + uuid.uuid4().hex, "x.db"
        )
        return f"sqlite+pysqlite:///{missing}"
    base, _, query = dsn.partition("?")
    head, _, _tail = base.rpartition("/")
    bad = head + "/audit_no_such_db_" + uuid.uuid4().hex[:8]
    return bad + (("?" + query) if query else "")


def wait_for_file(path: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise TimeoutError(path)