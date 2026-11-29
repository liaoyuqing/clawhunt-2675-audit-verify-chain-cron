"""Append path for the audit hash chain.

Every append extends the per-org chain: seq is dense, prev_hash is the previous
record digest and record_hash binds the content to that predecessor. The append
path never mutates an existing row, which is what makes the chain a useful
tamper witness.
"""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any, Mapping

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from audit_chain.canonical import GENESIS_PREV_HASH, record_hash
from audit_chain.models import AuditChainHead, AuditLog, new_uuid, utcnow

_MAX_APPEND_ATTEMPTS = 5


class ChainAppendError(RuntimeError):
    """Raised when the head row cannot be advanced within the retry budget."""


def _fields_for(record: AuditLog) -> dict[str, Any]:
    return {
        "id": record.id,
        "org_id": record.org_id,
        "site_id": record.site_id,
        "seq": record.seq,
        "action": record.action,
        "entity_type": record.entity_type,
        "entity_id": record.entity_id,
        "actor_id": record.actor_id,
        "payload": record.payload,
        "created_at": record.created_at,
    }


class AuditChain:
    """Writer side of the chain; one instance per process is enough."""

    def __init__(self, session_factory) -> None:
        self._session_factory = session_factory

    def _load_head(self, session: Session, org_id: str) -> AuditChainHead:
        head = session.get(AuditChainHead, org_id)
        if head is None:
            head = AuditChainHead(
                org_id=org_id,
                last_seq=0,
                last_hash=GENESIS_PREV_HASH,
                updated_at=utcnow(),
            )
            session.add(head)
            session.flush()
        return head

    def head(self, org_id: str) -> tuple[int, str]:
        """Current (seq, hash) of the org chain head."""
        with self._session_factory() as session:
            row = session.get(AuditChainHead, org_id)
            if row is None:
                return 0, GENESIS_PREV_HASH
            return row.last_seq, row.last_hash

    def append(
        self,
        *,
        org_id: str,
        action: str,
        entity_type: str | None = None,
        entity_id: str | None = None,
        actor_id: str | None = None,
        payload: Mapping[str, Any] | None = None,
        created_at: datetime | None = None,
        created_by: str | None = None,
        site_id: str | None = None,
    ) -> AuditLog:
        """Append one record and return it (detached, fully populated)."""
        last_error: Exception | None = None
        for attempt in range(_MAX_APPEND_ATTEMPTS):
            try:
                return self._append_once(
                    org_id=org_id,
                    action=action,
                    entity_type=entity_type,
                    entity_id=entity_id,
                    actor_id=actor_id,
                    payload=payload,
                    created_at=created_at,
                    created_by=created_by,
                    site_id=site_id,
                )
            except IntegrityError as exc:  # concurrent writer won the seq
                last_error = exc
                time.sleep(0.01 * (attempt + 1))
        raise ChainAppendError(
            "audit chain head contention: could not allocate a seq"
        ) from last_error

    def _append_once(
        self,
        *,
        org_id: str,
        action: str,
        entity_type: str | None,
        entity_id: str | None,
        actor_id: str | None,
        payload: Mapping[str, Any] | None,
        created_at: datetime | None,
        created_by: str | None,
        site_id: str | None,
    ) -> AuditLog:
        stamp = created_at or utcnow()
        with self._session_factory() as session, session.begin():
            head = self._load_head(session, org_id)
            seq = head.last_seq + 1
            prev_hash = head.last_hash
            # The primary key is assigned here rather than by a column default:
            # the digest covers id, so the value must be known before hashing.
            record = AuditLog(
                id=new_uuid(),
                org_id=org_id,
                site_id=site_id,
                seq=seq,
                action=action,
                entity_type=entity_type,
                entity_id=entity_id,
                actor_id=actor_id,
                payload=dict(payload or {}),
                prev_hash=prev_hash,
                record_hash="",
                created_at=stamp,
                created_by=created_by,
                updated_at=stamp,
            )
            record.record_hash = record_hash(_fields_for(record), prev_hash)
            session.add(record)
            session.flush()
            head.last_seq = seq
            head.last_hash = record.record_hash
            head.updated_at = stamp
        return record

    def read_all(self, org_id: str) -> list[AuditLog]:
        """All records of one org in chain order."""
        with self._session_factory() as session:
            stmt = (
                select(AuditLog)
                .where(AuditLog.org_id == org_id)
                .order_by(AuditLog.seq.asc())
            )
            return list(session.scalars(stmt))