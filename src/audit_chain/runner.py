"""Verification service: run one check, persist it, alert when broken.

Used by both entry points so the CLI and the nightly job behave identically:

* audit-verify        - operator command, prints a JSON report
* audit-verify-scheduler - daily job, acquires the database lease first
"""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any

from audit_chain.lease import DatabaseLease, LeaseHandle
from audit_chain.models import AuditVerifyRun, utcnow
from audit_chain.notifier import (
    OutboxNotifier,
    Notifier,
    dispatch_alert,
)
from audit_chain.verifier import STATUS_BROKEN, AuditVerifier, VerifyOutcome

LOG = logging.getLogger("audit_chain.runner")

TRIGGER_CLI = "cli"
TRIGGER_CRON = "cron"

ALERT_SKIPPED = "skipped"
ALERT_NOT_NEEDED = "not_needed"
ALERT_FAILED = "failed"

LEASE_SKIPPED = "skipped_lease_held"
LEASE_ACQUIRED = "acquired"
LEASE_BUSY = "lease_busy"


@dataclass(slots=True)
class RunResult:
    """What a single verification run produced."""

    run_id: str
    org_id: str
    trigger: str
    status: str
    outcome: VerifyOutcome | None
    rejected_at_lease: bool = False
    holder: str | None = None
    alert_status: str | None = None
    alert_recipients: list[str] | None = None
    duration_ms: int = 0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.outcome is not None and self.outcome.status != STATUS_BROKEN

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "run_id": self.run_id,
            "org_id": self.org_id,
            "trigger": self.trigger,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "rejected_at_lease": self.rejected_at_lease,
            "lease_holder": self.holder,
            "alert_status": self.alert_status,
            "alert_recipients": list(self.alert_recipients or []),
        }
        if self.outcome is not None:
            payload.update(self.outcome.as_dict())
        if self.error:
            payload["error"] = self.error
        return payload


class VerifyService:
    """Wraps the verifier with persistence, lease gating and alerting."""

    def __init__(
        self,
        session_factory,
        *,
        verifier: AuditVerifier | None = None,
        lease: DatabaseLease | None = None,
        notifier: Notifier | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._verifier = verifier or AuditVerifier(session_factory)
        self._lease = lease or DatabaseLease(session_factory)
        self._notifier = notifier or OutboxNotifier(session_factory)

    def set_lease_ttl(self, ttl_seconds: int) -> None:
        """Adjust the lease lifetime (scheduler flag / env value)."""
        self._lease.ttl_seconds = max(int(ttl_seconds), 1)

    # -- shared core ------------------------------------------------------
    def run(
        self,
        org_id: str,
        *,
        from_date: date | datetime | None = None,
        trigger: str = TRIGGER_CLI,
        holder: str | None = None,
        persist: bool = True,
        alert: bool = True,
    ) -> RunResult:
        """Verify one org. Never raises for a broken chain: that is a result."""
        started = utcnow()
        clock = time.perf_counter()
        outcome: VerifyOutcome | None = None
        error: str | None = None
        try:
            outcome = self._verifier.verify(org_id, from_date=from_date)
        except Exception as exc:  # noqa: BLE001 - reported as a failed run
            LOG.exception("verification failed for org %s", org_id)
            error = f"{type(exc).__name__}: {exc}"
        duration_ms = int((time.perf_counter() - clock) * 1000)
        status = outcome.status if outcome is not None else "error"
        if error is not None:
            status = "error"

        result = RunResult(
            run_id=str(uuid.uuid4()),
            org_id=org_id,
            trigger=trigger,
            status=status,
            outcome=outcome,
            holder=holder,
            duration_ms=duration_ms,
            error=error,
        )

        # The run row is written first: the alert rows reference it by id, and
        # an operator must see the verdict even if delivery later fails.
        if persist:
            self._persist(result, started=started, from_date=from_date)

        if outcome is not None and outcome.status == STATUS_BROKEN:
            if alert:
                result.alert_status, result.alert_recipients = self._alert(
                    outcome, org_id=org_id, run_id=result.run_id if persist else None
                )
                if persist:
                    self._record_alert(result)
            else:
                result.alert_status = ALERT_NOT_NEEDED
                if persist:
                    self._record_alert(result)
        return result

    def _alert(
        self, outcome: VerifyOutcome, *, org_id: str, run_id: str | None
    ) -> tuple[str, list[str]]:
        try:
            return dispatch_alert(self._notifier, outcome, org_id=org_id, run_id=run_id)
        except Exception:  # noqa: BLE001 - an alert failure must not hide the verdict
            LOG.exception("alert dispatch failed for org %s", org_id)
            return ALERT_FAILED, []

    def _persist(
        self,
        result: RunResult,
        *,
        started: datetime,
        from_date: date | datetime | None,
    ) -> None:
        outcome = result.outcome
        with self._session_factory() as session, session.begin():
            row = AuditVerifyRun(
                id=result.run_id,
                org_id=result.org_id,
                trigger=result.trigger,
                status=result.status,
                from_date=outcome.from_date if outcome else None,
                started_at=started,
                finished_at=utcnow(),
                duration_ms=result.duration_ms,
                checked_count=outcome.checked_count if outcome else 0,
                break_count=outcome.break_count if outcome else 0,
                first_break_position=outcome.first_break_position if outcome else None,
                tampered_ids=list(outcome.tampered_ids) if outcome else [],
                missing_seqs=list(outcome.missing_seqs) if outcome else [],
                breaks=[item.as_dict() for item in outcome.breaks] if outcome else [],
                head_seq=outcome.head_seq if outcome else None,
                head_hash=outcome.head_hash if outcome else None,
                alert_status=result.alert_status,
                alert_recipients=list(result.alert_recipients or []),
                lease_holder=result.holder,
                error=result.error,
            )
            session.add(row)

    def _record_alert(self, result: RunResult) -> None:
        """Write the delivery outcome back onto the run row."""
        with self._session_factory() as session, session.begin():
            row = session.get(AuditVerifyRun, result.run_id)
            if row is None:
                return
            row.alert_status = result.alert_status
            row.alert_recipients = list(result.alert_recipients or [])

    # -- cron entry point -------------------------------------------------
    def run_scheduled(
        self,
        org_ids: list[str],
        *,
        from_date: date | datetime | None = None,
        holder: str | None = None,
    ) -> RunResult:
        """Nightly job: take the lease, verify, release. One holder only.

        When the lease is held elsewhere, a run row is still written with
        status skipped_lease_held so operators can see that this instance did
        start and stood down. No verification and no alert happen in that case.
        """
        lease_result = self._lease.acquire(holder)
        if lease_result is None:
            current = self._lease.current_holder()
            LOG.info("lease busy (held by %s); standing down", current)
            result = RunResult(
                run_id=str(uuid.uuid4()),
                org_id=org_ids[0] if org_ids else "",
                trigger=TRIGGER_CRON,
                status=LEASE_SKIPPED,
                outcome=None,
                rejected_at_lease=True,
                holder=holder,
                duration_ms=0,
            )
            self._persist(result, started=utcnow(), from_date=from_date)
            return result

        try:
            aggregate = self._verify_all(org_ids, from_date=from_date, holder=lease_result.holder)
        finally:
            self._lease.release(lease_result)
        return aggregate

    def _verify_all(
        self, org_ids: list[str], *, from_date: date | datetime | None, holder: str
    ) -> RunResult:
        started = utcnow()
        results = [
            self.run(
                org_id,
                from_date=from_date,
                trigger=TRIGGER_CRON,
                holder=holder,
                persist=True,
                alert=True,
            )
            for org_id in org_ids
        ]
        if len(results) == 1:
            return results[0]

        # Multi-org sweep: keep one aggregate row so a single nightly execution
        # is still visible in audit_verify_run without summing child rows.
        broken = [item for item in results if item.status == STATUS_BROKEN]
        errored = [item for item in results if item.status == "error"]
        aggregate = RunResult(
            run_id=str(uuid.uuid4()),
            org_id=",".join(org_ids),
            trigger=TRIGGER_CRON,
            status=STATUS_BROKEN if broken else ("error" if errored else "ok"),
            outcome=None,
            holder=holder,
            duration_ms=sum(item.duration_ms for item in results),
            alert_status=ALERT_NOT_NEEDED,
            alert_recipients=sorted(
                {addr for item in results for addr in (item.alert_recipients or [])}
            ),
        )
        self._persist(aggregate, started=started, from_date=from_date)
        return aggregate


def acquire_for_tests(lease: DatabaseLease, holder: str) -> LeaseHandle | None:
    """Small helper so tests can hold a lease without starting a job."""
    return lease.acquire(holder)