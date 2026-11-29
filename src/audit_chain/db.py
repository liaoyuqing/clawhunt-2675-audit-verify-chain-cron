"""Engine/session helpers. Connection settings come from the environment only."""

from __future__ import annotations

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from audit_chain.models import Base
from audit_chain.settings import Settings

DEFAULT_SQLITE_URL = Settings.from_env(environ={}).database_url


def database_url(explicit: str | None = None) -> str:
    """Resolve the DSN through Settings, which reads only the environment."""
    return Settings.from_env(database_url=explicit).database_url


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
    """Create tables and the append-only head guard (Alembic does the same)."""
    from audit_chain import head_guard

    Base.metadata.create_all(engine)
    head_guard.install(engine)


def drop_schema(engine: Engine) -> None:
    from audit_chain import head_guard

    head_guard.uninstall(engine)
    Base.metadata.drop_all(engine)


def session_scope(factory: sessionmaker) -> Session:
    """Return a session; callers own the commit/rollback boundary."""
    return factory()