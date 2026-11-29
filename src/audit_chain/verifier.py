"""Recompute the hash chain and report breaks, tampered ids and missing seqs.

The verifier is deliberately independent of the writer: it only needs the
stored rows plus the head anchor. That makes it usable from the CLI, from the
nightly job, and from a restore drill where the application is not running.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Iterable, Mapping

from audit_chain.canonical import GENESIS_PREV_HASH, record_hash

# Break kinds reported in audit_verify_run.breaks.
BREAK_CONTENT = "content_tampered"
BREAK_LINK = "chain_link_broken"
BREAK_MISSING = "missing_records"
BREAK_GENESIS = "genesis_mismatch"
BREAK_HEAD = "head_anchor_mismatch"
BREAK_TAIL = "tail_truncated"
BREAK_DUPLICATE = "duplicate_seq"

STATUS_OK = "ok"
STATUS_BROKEN = "broken"
STATUS_EMPTY = "empty"


def _value(record: Any, name: str) -> Any:
    if isinstance(record, Mapping):
        return record.get(name)
    return getattr(record, name, None)


def _as_utc(value: Any) -> datetime | None:
    """Treat naive timestamps as UTC (SQLite drops tzinfo on round-trip)."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    if isinstance(value, str):
        text = value.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    return None


@dataclass(slots=True)
class Break:
    """One anomaly located on the chain."""

    position: int
    seq: int | None
    record_id: str | None
    kind: str
    detail: str
    order: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "position": self.position,
            "seq": self.seq,
            "record_id": self.record_id,
            "kind": self.kind,
            "detail": self.detail,
        }


@dataclass(slots=True)
class VerifyOutcome:
    org_id: str
    status: str = STATUS_OK
    checked_count: int = 0
    scanned_count: int = 0
    breaks: list[Break] = field(default_factory=list)
    missing_seqs: list[int] = field(default_factory=list)
    tampered_ids: list[str] = field(default_factory=list)
    head_seq: int | None = None
    head_hash: str | None = None
    # Self-report recomputed head vs the stored head anchor. recomputed_* is what
    # walking audit_log yields; stored_* is what audit_chain_head claims.
    recomputed_head_seq: int | None = None
    recomputed_head_hash: str | None = None
    stored_head_seq: int | None = None
    stored_head_hash: str | None = None
    from_date: datetime | None = None
    window_start_seq: int | None = None

    @property
    def break_count(self) -> int:
        return len(self.breaks)

    @property
    def first_break_position(self) -> int | None:
        for item in self.breaks:
            if item.kind not in (BREAK_HEAD, BREAK_TAIL):
                return item.position
        return self.breaks[0].position if self.breaks else None

    def as_dict(self) -> dict[str, Any]:
        return {
            "org_id": self.org_id,
            "status": self.status,
            "checked_count": self.checked_count,
            "scanned_count": self.scanned_count,
            "break_count": self.break_count,
            "first_break_position": self.first_break_position,
            "tampered_ids": list(self.tampered_ids),
            "missing_seqs": list(self.missing_seqs),
            "breaks": [item.as_dict() for item in self.breaks],
            "head_seq": self.head_seq,
            "head_hash": self.head_hash,
            "recomputed_head_seq": self.recomputed_head_seq,
            "recomputed_head_hash": self.recomputed_head_hash,
            "stored_head_seq": self.stored_head_seq,
            "stored_head_hash": self.stored_head_hash,
            "from_date": self.from_date.date().isoformat() if self.from_date else None,
            "window_start_seq": self.window_start_seq,
        }


def verify_records(
    records: Iterable[Any],
    *,
    org_id: str,
    from_date: date | datetime | None = None,
    head_anchor: tuple[int, str] | None = None,
) -> VerifyOutcome:
    """Walk the chain once and return a structured verdict.

    The from_date argument narrows the reporting window: records before it are
    still recomputed, because the chain is defined from genesis and every link
    must resolve, but only anomalies at or after the first in-window record are
    reported so a daily run does not re-alert on old damage.
    """
    ordered = sorted(records, key=lambda item: _value(item, "seq") or 0)
    outcome = VerifyOutcome(org_id=org_id, scanned_count=len(ordered))
    if from_date is not None:
        outcome.from_date = _as_utc(from_date)

    window_index = 0
    if outcome.from_date is not None:
        window_index = len(ordered)
        for index, record in enumerate(ordered):
            created = _as_utc(_value(record, "created_at"))
            if created is not None and created >= outcome.from_date:
                window_index = index
                break

    breaks: list[Break] = []
    missing: list[int] = []
    tampered: list[str] = []
    prev_stored_hash: str | None = None
    prev_seq: int | None = None

    for index, record in enumerate(ordered):
        seq = int(_value(record, "seq") or 0)
        record_id = _value(record, "id")
        stored_prev = str(_value(record, "prev_hash") or "")
        stored_hash = str(_value(record, "record_hash") or "")
        position = index + 1

        # ---- structural checks: ordering, gaps, duplicates --------------
        if prev_seq is None:
            if seq != 1:
                for expected in range(1, seq):
                    missing.append(expected)
                breaks.append(
                    Break(
                        position=position,
                        seq=seq,
                        record_id=record_id,
                        kind=BREAK_GENESIS,
                        detail=f"chain starts at seq {seq}, expected 1",
                        order=index,
                    )
                )
        elif seq == prev_seq:
            breaks.append(
                Break(
                    position=position,
                    seq=seq,
                    record_id=record_id,
                    kind=BREAK_DUPLICATE,
                    detail=f"seq {seq} appears more than once",
                    order=index,
                )
            )
        elif seq > prev_seq + 1:
            for expected in range(prev_seq + 1, seq):
                missing.append(expected)
            breaks.append(
                Break(
                    position=position,
                    seq=seq,
                    record_id=record_id,
                    kind=BREAK_MISSING,
                    detail=(
                        f"{seq - prev_seq - 1} record(s) missing between seq "
                        f"{prev_seq} and seq {seq}"
                    ),
                    order=index,
                )
            )
        elif seq < prev_seq:
            breaks.append(
                Break(
                    position=position,
                    seq=seq,
                    record_id=record_id,
                    kind=BREAK_DUPLICATE,
                    detail=f"seq {seq} is out of order after seq {prev_seq}",
                    order=index,
                )
            )

        # ---- content check: recompute the digest from the stored fields --
        recomputed = record_hash(
            {
                "id": record_id,
                "org_id": _value(record, "org_id"),
                "site_id": _value(record, "site_id"),
                "seq": seq,
                "action": _value(record, "action"),
                "entity_type": _value(record, "entity_type"),
                "entity_id": _value(record, "entity_id"),
                "actor_id": _value(record, "actor_id"),
                "payload": _value(record, "payload"),
                "created_at": _value(record, "created_at"),
            },
            stored_prev,
        )
        if recomputed != stored_hash:
            tampered.append(record_id)
            breaks.append(
                Break(
                    position=position,
                    seq=seq,
                    record_id=record_id,
                    kind=BREAK_CONTENT,
                    detail=(
                        f"stored digest {stored_hash[:12]} does not match "
                        f"recomputed {recomputed[:12]}"
                    ),
                    order=index,
                )
            )

        # ---- link check: prev_hash must point at the predecessor ---------
        if index > 0 and prev_stored_hash is not None and stored_prev != prev_stored_hash:
            breaks.append(
                Break(
                    position=position,
                    seq=seq,
                    record_id=record_id,
                    kind=BREAK_LINK,
                    detail=(
                        f"prev_hash {stored_prev[:12]} does not match the "
                        f"predecessor digest {prev_stored_hash[:12]}"
                    ),
                    order=index,
                )
            )

        prev_stored_hash = stored_hash
        prev_seq = seq

    # ---- recompute self-report vs stored head anchor -------------------
    # Walking audit_log yields the recomputed head. audit_chain_head is the
    # stored anchor. When they disagree the tail was shortened or rewritten:
    #   * recomputed seq < stored seq  -> tail_truncated (newest rows removed)
    #   * same seq, different digest   -> head_anchor_mismatch (tail rewritten)
    # The stored anchor is protected by a database trigger so an attacker
    # cannot rewind it in the same transaction as the deletion.
    recomputed_head_seq = prev_seq or 0
    recomputed_head_hash = prev_stored_hash or GENESIS_PREV_HASH
    stored_head_seq: int | None = None
    stored_head_hash: str | None = None
    if head_anchor is not None:
        anchor_seq, anchor_hash = head_anchor
        stored_head_seq = anchor_seq
        stored_head_hash = anchor_hash
        if anchor_seq > recomputed_head_seq:
            for expected in range(recomputed_head_seq + 1, anchor_seq + 1):
                missing.append(expected)
            breaks.append(
                Break(
                    position=recomputed_head_seq + 1,
                    seq=recomputed_head_seq + 1,
                    record_id=None,
                    kind=BREAK_TAIL,
                    detail=(
                        f"stored head says seq {anchor_seq} ({anchor_hash[:12]}), "
                        f"recomputed chain ends at seq {recomputed_head_seq} "
                        f"({recomputed_head_hash[:12]}): tail truncated"
                    ),
                    order=len(ordered),
                )
            )
        elif anchor_seq == recomputed_head_seq and anchor_hash != recomputed_head_hash:
            breaks.append(
                Break(
                    position=recomputed_head_seq + 1,
                    seq=None,
                    record_id=None,
                    kind=BREAK_HEAD,
                    detail=(
                        f"recomputed head digest {recomputed_head_hash[:12]} does not "
                        f"match the stored anchor {anchor_hash[:12]}"
                    ),
                    order=len(ordered),
                )
            )

    # ---- window filter --------------------------------------------------
    if outcome.from_date is not None:
        outcome.checked_count = max(len(ordered) - window_index, 0)
        breaks = [item for item in breaks if item.order >= window_index]
        if window_index < len(ordered):
            outcome.window_start_seq = int(_value(ordered[window_index], "seq") or 0)
        floor = outcome.window_start_seq or 1
        missing = [seq for seq in missing if seq >= floor]
    else:
        outcome.checked_count = len(ordered)

    outcome.breaks = sorted(breaks, key=lambda item: (item.position, item.order))
    outcome.missing_seqs = sorted(set(missing))
    outcome.tampered_ids = tampered
    outcome.head_seq = recomputed_head_seq
    outcome.head_hash = recomputed_head_hash
    outcome.recomputed_head_seq = recomputed_head_seq
    outcome.recomputed_head_hash = recomputed_head_hash
    outcome.stored_head_seq = stored_head_seq
    outcome.stored_head_hash = stored_head_hash

    if outcome.breaks:
        outcome.status = STATUS_BROKEN
    elif outcome.scanned_count == 0:
        outcome.status = STATUS_EMPTY
    else:
        outcome.status = STATUS_OK
    return outcome


class AuditVerifier:
    """DB-backed verification used by the CLI and the nightly job."""

    def __init__(self, session_factory) -> None:
        self._session_factory = session_factory

    def load(self, org_id: str) -> tuple[list[Any], tuple[int, str]]:
        from sqlalchemy import select

        from audit_chain.models import AuditChainHead, AuditLog

        with self._session_factory() as session:
            stmt = (
                select(AuditLog)
                .where(AuditLog.org_id == org_id)
                .order_by(AuditLog.seq.asc())
            )
            records = list(session.scalars(stmt))
            head = session.get(AuditChainHead, org_id)
            anchor = (head.last_seq, head.last_hash) if head else (0, GENESIS_PREV_HASH)
        return records, anchor

    def verify(
        self, org_id: str, from_date: date | datetime | None = None
    ) -> VerifyOutcome:
        records, anchor = self.load(org_id)
        return verify_records(
            records, org_id=org_id, from_date=from_date, head_anchor=anchor
        )