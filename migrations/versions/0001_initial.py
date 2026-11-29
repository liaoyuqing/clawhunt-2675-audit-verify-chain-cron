"""Alembic revision template."""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "audit_log",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("org_id", sa.String(36), nullable=False),
        sa.Column("site_id", sa.String(36)),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("action", sa.String(120), nullable=False),
        sa.Column("entity_type", sa.String(80)),
        sa.Column("entity_id", sa.String(64)),
        sa.Column("actor_id", sa.String(64)),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("record_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(64)),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("org_id", "seq", name="uq_audit_log_org_seq"),
    )
    op.create_index("ix_audit_log_org_created", "audit_log", ["org_id", "created_at"])

    op.create_table(
        "audit_chain_head",
        sa.Column("org_id", sa.String(36), primary_key=True),
        sa.Column("last_seq", sa.BigInteger(), nullable=False),
        sa.Column("last_hash", sa.String(64), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "audit_verify_run",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("org_id", sa.String(36), nullable=False),
        sa.Column("trigger", sa.String(24), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("from_date", sa.DateTime(timezone=True)),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("duration_ms", sa.Integer()),
        sa.Column("checked_count", sa.Integer(), nullable=False),
        sa.Column("break_count", sa.Integer(), nullable=False),
        sa.Column("first_break_position", sa.Integer()),
        sa.Column("tampered_ids", sa.JSON(), nullable=False),
        sa.Column("missing_seqs", sa.JSON(), nullable=False),
        sa.Column("breaks", sa.JSON(), nullable=False),
        sa.Column("head_seq", sa.BigInteger()),
        sa.Column("head_hash", sa.String(64)),
        sa.Column("alert_status", sa.String(32)),
        sa.Column("alert_recipients", sa.JSON(), nullable=False),
        sa.Column("lease_holder", sa.String(80)),
        sa.Column("error", sa.Text()),
    )
    op.create_index(
        "ix_audit_verify_run_org_started", "audit_verify_run", ["org_id", "started_at"]
    )

    op.create_table(
        "audit_verify_lease",
        sa.Column("name", sa.String(120), primary_key=True),
        sa.Column("holder", sa.String(80), nullable=False),
        sa.Column("acquired_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
    )

    op.create_table(
        "notification_recipient",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("org_id", sa.String(36), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("channel", sa.String(24), nullable=False),
        sa.Column("address", sa.String(160), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.UniqueConstraint(
            "org_id", "role", "address", name="uq_recipient_org_role_addr"
        ),
    )

    op.create_table(
        "notification_outbox",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("org_id", sa.String(36), nullable=False),
        sa.Column("run_id", sa.String(36), sa.ForeignKey("audit_verify_run.id")),
        sa.Column("recipient_role", sa.String(32), nullable=False),
        sa.Column("recipient_address", sa.String(160), nullable=False),
        sa.Column("channel", sa.String(24), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("subject", sa.String(200), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True)),
    )
    op.create_index(
        "ix_notification_outbox_status", "notification_outbox", ["status", "created_at"]
    )

    _install_head_guard()


HEAD_GUARD_PG_FUNCTION = """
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

HEAD_GUARD_SQLITE_DELETE = """
CREATE TRIGGER trg_audit_chain_head_no_delete
BEFORE DELETE ON audit_chain_head
BEGIN
    SELECT RAISE(ABORT, 'audit_chain_head is append-only: DELETE is forbidden');
END
"""

HEAD_GUARD_SQLITE_UPDATE = """
CREATE TRIGGER trg_audit_chain_head_no_rewind
BEFORE UPDATE ON audit_chain_head
WHEN (NEW.last_seq < OLD.last_seq)
    OR (NEW.last_seq > OLD.last_seq + 1)
    OR (NEW.last_seq = OLD.last_seq AND NEW.last_hash <> OLD.last_hash)
BEGIN
    SELECT RAISE(ABORT, 'audit_chain_head cannot be rewound, skipped or rewritten');
END
"""


def _install_head_guard() -> None:
    """Add the append-only guard on audit_chain_head for the running dialect."""
    bind = op.get_bind()
    name = bind.dialect.name
    if name == "postgresql":
        op.execute(HEAD_GUARD_PG_FUNCTION)
        op.execute(
            "CREATE TRIGGER trg_audit_chain_head_guard"
            " BEFORE UPDATE OR DELETE ON audit_chain_head"
            " FOR EACH ROW EXECUTE FUNCTION audit_chain_head_guard()"
        )
    elif name == "sqlite":
        op.execute(HEAD_GUARD_SQLITE_DELETE)
        op.execute(HEAD_GUARD_SQLITE_UPDATE)


def _drop_head_guard() -> None:
    bind = op.get_bind()
    name = bind.dialect.name
    if name == "postgresql":
        op.execute(
            "DROP TRIGGER IF EXISTS trg_audit_chain_head_guard ON audit_chain_head"
        )
        op.execute("DROP FUNCTION IF EXISTS audit_chain_head_guard()")
    elif name == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_chain_head_no_delete")
        op.execute("DROP TRIGGER IF EXISTS trg_audit_chain_head_no_rewind")


def downgrade() -> None:
    _drop_head_guard()
    op.drop_index("ix_notification_outbox_status", table_name="notification_outbox")
    op.drop_table("notification_outbox")
    op.drop_table("notification_recipient")
    op.drop_table("audit_verify_lease")
    op.drop_index("ix_audit_verify_run_org_started", table_name="audit_verify_run")
    op.drop_table("audit_verify_run")
    op.drop_table("audit_chain_head")
    op.drop_index("ix_audit_log_org_created", table_name="audit_log")
    op.drop_table("audit_log")