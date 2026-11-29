"""Database guard that makes the chain head append-only.

The verifier can rebuild the chain from the audit_log rows alone, but it cannot,
by itself, tell that the newest record was deleted: if the tail row is removed,
the remaining rows still link cleanly and every digest still matches. That case
is caught by comparing the recomputed head against the stored head anchor in
audit_chain_head. The anchor is only trustworthy if an attacker cannot simply
rewind it in the same breath, so this module installs a database trigger that
forbids deleting the head row or shrinking/rewriting it:

* DELETE on audit_chain_head is rejected.
* UPDATE that lowers last_seq is rejected.
* UPDATE that skips ahead by more than one is rejected.
* UPDATE that keeps last_seq but changes last_hash is rejected.
* Advancing last_seq (the normal append path) is allowed.

The guard is installed both by the test/demo bootstrap (create_schema) and by
the Alembic initial migration, for PostgreSQL 16 and SQLite alike. PostgreSQL
uses a PL/pgSQL trigger function; SQLite uses two RAISE(ABORT) triggers.
"""

from __future__ import annotations

from sqlalchemy import Engine, text

POSTGRES_FUNCTION_DDL = """
CREATE OR REPLACE FUNCTION audit_chain_head_guard()
RETURNS trigger AS $guard$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION USING MESSAGE =
            'audit_chain_head is append-only: DELETE is forbidden';
    END IF;
    IF NEW.last_seq < OLD.last_seq THEN
        RAISE EXCEPTION USING MESSAGE =
            'audit_chain_head cannot be rewound: last_seq '
            || OLD.last_seq || ' to ' || NEW.last_seq;
    END IF;
    IF NEW.last_seq > OLD.last_seq + 1 THEN
        RAISE EXCEPTION USING MESSAGE =
            'audit_chain_head last_seq may only advance by one: '
            || OLD.last_seq || ' to ' || NEW.last_seq;
    END IF;
    IF NEW.last_seq = OLD.last_seq AND NEW.last_hash <> OLD.last_hash THEN
        RAISE EXCEPTION USING MESSAGE =
            'audit_chain_head last_hash cannot be rewritten at seq '
            || OLD.last_seq;
    END IF;
    RETURN NEW;
END;
$guard$ LANGUAGE plpgsql
"""

POSTGRES_TRIGGER_DDL = """
CREATE TRIGGER trg_audit_chain_head_guard
BEFORE UPDATE OR DELETE ON audit_chain_head
FOR EACH ROW EXECUTE FUNCTION audit_chain_head_guard()
"""

POSTGRES_DROP_TRIGGER_DDL = (
    "DROP TRIGGER IF EXISTS trg_audit_chain_head_guard ON audit_chain_head"
)
POSTGRES_DROP_FUNCTION_DDL = "DROP FUNCTION IF EXISTS audit_chain_head_guard()"

SQLITE_DELETE_DDL = """
CREATE TRIGGER trg_audit_chain_head_no_delete
BEFORE DELETE ON audit_chain_head
BEGIN
    SELECT RAISE(ABORT, 'audit_chain_head is append-only: DELETE is forbidden');
END
"""

SQLITE_UPDATE_DDL = """
CREATE TRIGGER trg_audit_chain_head_no_rewind
BEFORE UPDATE ON audit_chain_head
WHEN (NEW.last_seq < OLD.last_seq)
    OR (NEW.last_seq > OLD.last_seq + 1)
    OR (NEW.last_seq = OLD.last_seq AND NEW.last_hash <> OLD.last_hash)
BEGIN
    SELECT RAISE(ABORT, 'audit_chain_head cannot be rewound, skipped or rewritten');
END
"""

SQLITE_DROP_DELETE_DDL = "DROP TRIGGER IF EXISTS trg_audit_chain_head_no_delete"
SQLITE_DROP_UPDATE_DDL = "DROP TRIGGER IF EXISTS trg_audit_chain_head_no_rewind"


def install(engine: Engine) -> None:
    """Install the append-only trigger for the engine's dialect (idempotent)."""
    name = engine.dialect.name
    with engine.begin() as conn:
        if name == "postgresql":
            conn.execute(text(POSTGRES_DROP_TRIGGER_DDL))
            conn.execute(text(POSTGRES_FUNCTION_DDL))
            conn.execute(text(POSTGRES_TRIGGER_DDL))
        elif name == "sqlite":
            conn.execute(text(SQLITE_DROP_DELETE_DDL))
            conn.execute(text(SQLITE_DROP_UPDATE_DDL))
            conn.execute(text(SQLITE_DELETE_DDL))
            conn.execute(text(SQLITE_UPDATE_DDL))


def uninstall(engine: Engine) -> None:
    """Remove the append-only trigger (used by Alembic downgrade)."""
    name = engine.dialect.name
    with engine.begin() as conn:
        if name == "postgresql":
            conn.execute(text(POSTGRES_DROP_TRIGGER_DDL))
            conn.execute(text(POSTGRES_DROP_FUNCTION_DDL))
        elif name == "sqlite":
            conn.execute(text(SQLITE_DROP_DELETE_DDL))
            conn.execute(text(SQLITE_DROP_UPDATE_DDL))