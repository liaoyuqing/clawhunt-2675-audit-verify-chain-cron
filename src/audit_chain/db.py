"""Engine/session helpers. Connection settings come from the environment only."""

from __future__ import annotations

import os

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from audit_chain.models import Base

DEFAULT_SQLITE_URL = "sqlite+pysqlite:///./audit_verify.db"


def database_url(explicit: str | None = None) -> str:
    """Resolve the DSN: explicit flag, then AUDIT_DATABASE_URL, then a local file.

    Credentials never appear in code or config files; the DSN (which may carry a
    password) is read from the environment at start-up.
    """
    return explicit or os.environ.get("AUDIT_DATABASE_URL") or DEFAULT_SQLITE_URL


def make_engine(url: str | None = None) -> Engine:
    dsn = database_url(url)
    kwargs: dict = {"future": True, "pool_pre_ping": True}
    if dsn.startswith("sqlite"):
        # SQLite serialises writers; a generous busy timeout keeps two
        # concurrent verification processes from failing on lock contention.
        kwargs["connect_args"] = {"timeout": 30}
    engine = create_engine(dsn, **kwargs)
    if dsn.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_connection, _record):  # pragma: no cover - driver hook
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


def make_session_factory(engine: Engine) -> sessionmaker:
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


def create_schema(engine: Engine) -> None:
    """Create tables directly; production deployments use Alembic instead."""
    Base.metadata.create_all(engine)


def drop_schema(engine: Engine) -> None:
    Base.metadata.drop_all(engine)


def session_scope(factory: sessionmaker) -> Session:
    """Return a session; callers own the commit/rollback boundary."""
    return factory()
