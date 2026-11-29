"""Single-instance guarantee for the nightly verification job.

The lease lives in the database, so it works for any number of application
instances behind the same PostgreSQL/SQLite database. Acquisition is a single
atomic conditional statement: either this process flips the row (rowcount 1)
or somebody else currently holds a live lease (rowcount 0).
"""

from __future__ import annotations

import os
import socket
from datetime import datetime, timedelta, timezone
from typing import Final

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from audit_chain.models import AuditVerifyLease

DEFAULT_LEASE_NAME: Final[str] = "audit-verify-daily"
DEFAULT_LEASE_TTL_SECONDS: Final[int] = 900


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def default_holder() -> str:
    """Identify this process as host:pid, overridable from the environment."""
    explicit = os.environ.get("AUDIT_LEASE_HOLDER")
    if explicit:
        return explicit[:80]
    return f"{socket.gethostname()}:{os.getpid()}"[:80]


class LeaseHandle:
    """Ownership token returned by a successful acquire."""

    __slots__ = ("name", "holder", "expires_at", "ttl_seconds")

    def __init__(self, name: str, holder: str, expires_at: datetime, ttl_seconds: int) -> None:
        self.name = name
        self.holder = holder
        self.expires_at = expires_at
        self.ttl_seconds = ttl_seconds

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"LeaseHandle(name={self.name!r}, holder={self.holder!r})"


class DatabaseLease:
    """Compare-and-set lease on a single row named by name."""

    def __init__(
        self,
        session_factory,
        *,
        name: str = DEFAULT_LEASE_NAME,
        ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS,
    ) -> None:
        self._session_factory = session_factory
        self.name = name
        self.ttl_seconds = max(int(ttl_seconds), 1)

    # -- public API -------------------------------------------------------
    def acquire(self, holder: str | None = None) -> LeaseHandle | None:
        """Try to take the lease. Returns None when another live holder owns it."""
        who = holder or default_holder()
        now = _utcnow()
        expires = now + timedelta(seconds=self.ttl_seconds)
        with self._session_factory() as session, session.begin():
            if self._update_live_row(session, who, now, expires):
                return LeaseHandle(self.name, who, expires, self.ttl_seconds)
            if self._insert_row(session, who, now, expires):
                return LeaseHandle(self.name, who, expires, self.ttl_seconds)
            # Insert lost a race: retry the conditional update once, because the
            # competing row may already have been released or expired.
            if self._update_live_row(session, who, now, expires):
                return LeaseHandle(self.name, who, expires, self.ttl_seconds)
        return None

    def renew(self, handle: LeaseHandle) -> bool:
        """Extend a lease we still own (heartbeat for long runs)."""
        now = _utcnow()
        expires = now + timedelta(seconds=self.ttl_seconds)
        stmt = (
            update(AuditVerifyLease)
            .where(
                AuditVerifyLease.name == self.name,
                AuditVerifyLease.holder == handle.holder,
            )
            .values(expires_at=expires, heartbeat_at=now, version=AuditVerifyLease.version + 1)
        )
        with self._session_factory() as session, session.begin():
            result = session.execute(stmt)
            ok = result.rowcount == 1
        if ok:
            handle.expires_at = expires
        return ok

    def release(self, handle: LeaseHandle | None) -> bool:
        """Drop the lease immediately so the next run can start at once."""
        if handle is None:
            return False
        stmt = (
            update(AuditVerifyLease)
            .where(
                AuditVerifyLease.name == self.name,
                AuditVerifyLease.holder == handle.holder,
            )
            .values(expires_at=_utcnow(), heartbeat_at=_utcnow())
        )
        with self._session_factory() as session, session.begin():
            return session.execute(stmt).rowcount == 1

    def current_holder(self) -> str | None:
        """Holder of a live lease, or None when free/expired."""
        with self._session_factory() as session:
            row = session.get(AuditVerifyLease, self.name)
            if row is None:
                return None
            expires = row.expires_at
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires <= _utcnow():
                return None
            return row.holder

    # -- internals --------------------------------------------------------
    def _update_live_row(
        self, session: Session, holder: str, now: datetime, expires: datetime
    ) -> bool:
        stmt = (
            update(AuditVerifyLease)
            .where(
                AuditVerifyLease.name == self.name,
                AuditVerifyLease.expires_at <= now,
            )
            .values(
                holder=holder,
                acquired_at=now,
                expires_at=expires,
                heartbeat_at=now,
                version=AuditVerifyLease.version + 1,
            )
        )
        return session.execute(stmt).rowcount == 1

    def _insert_row(
        self, session: Session, holder: str, now: datetime, expires: datetime
    ) -> bool:
        try:
            with session.begin_nested():
                session.add(
                    AuditVerifyLease(
                        name=self.name,
                        holder=holder,
                        acquired_at=now,
                        expires_at=expires,
                        heartbeat_at=now,
                        version=1,
                    )
                )
                session.flush()
            return True
        except IntegrityError:
            return False


def active_lease_rows(session_factory) -> list[AuditVerifyLease]:
    """All lease rows, for the ops endpoint and for diagnostics."""
    with session_factory() as session:
        return list(session.scalars(select(AuditVerifyLease)))
