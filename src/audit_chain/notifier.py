"""Alerting integration: hand anomalies to the notification module.

The notification module is a separate work order, so this adapter speaks to a
narrow interface and ships with two implementations:

* OutboxNotifier - the default. Writes one notification_outbox row per
  recipient; the notification worker picks them up. This is the stub that the
  README documents as the integration point.
* LoggingNotifier - logs only; useful for a smoke run on a laptop.

Recipients come from the notification_recipient table (roles admin and auditor),
so the alert path never hard-codes an address.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, Sequence

from sqlalchemy import select

from audit_chain.models import NotificationOutbox, NotificationRecipient
from audit_chain.verifier import VerifyOutcome

LOG = logging.getLogger("audit_chain.notifier")

#: Roles that must be told about a broken chain.
ALERT_ROLES = ("admin", "auditor")

SEVERITY_CRITICAL = "critical"


@dataclass(slots=True)
class AlertMessage:
    subject: str
    body: str
    severity: str
    recipients: list[tuple[str, str, str]]  # (role, channel, address)


def build_alert(outcome: VerifyOutcome, *, org_id: str) -> AlertMessage:
    """Render a compact, log-safe alert. No payload content is copied in."""
    first = outcome.first_break_position
    kinds = sorted({item.kind for item in outcome.breaks})
    subject = (
        f"[audit] hash chain broken for org {org_id}: "
        f"{outcome.break_count} break(s), first at position {first}"
    )
    lines = [
        f"org_id={org_id}",
        f"status={outcome.status}",
        f"checked={outcome.checked_count}",
        f"breaks={outcome.break_count}",
        f"first_break_position={first}",
        f"break_kinds={','.join(kinds) if kinds else 'none'}",
        f"missing_seqs={','.join(str(seq) for seq in outcome.missing_seqs) or 'none'}",
        f"tampered_record_ids={','.join(outcome.tampered_ids) or 'none'}",
        f"head_seq={outcome.head_seq}",
        "",
        "Per-break detail:",
    ]
    for item in outcome.breaks[:50]:
        lines.append(
            f"  position={item.position} seq={item.seq} "
            f"record_id={item.record_id} kind={item.kind} detail={item.detail}"
        )
    if len(outcome.breaks) > 50:
        lines.append(f"  ... {len(outcome.breaks) - 50} more break(s) truncated")
    lines.append("")
    lines.append("Action: freeze the audit_log table, keep the database snapshot,")
    lines.append("and investigate the listed positions before deleting anything.")
    return AlertMessage(
        subject=subject[:200],
        body="\n".join(lines),
        severity=SEVERITY_CRITICAL,
        recipients=[],
    )


def resolve_recipients(session_factory, org_id: str) -> list[tuple[str, str, str]]:
    """Active admin/auditor recipients for the org, from the local directory stub."""
    with session_factory() as session:
        stmt = (
            select(NotificationRecipient)
            .where(
                NotificationRecipient.org_id == org_id,
                NotificationRecipient.active.is_(True),
                NotificationRecipient.role.in_(ALERT_ROLES),
            )
            .order_by(NotificationRecipient.role, NotificationRecipient.address)
        )
        return [(row.role, row.channel, row.address) for row in session.scalars(stmt)]


class Notifier(Protocol):
    def send(self, message: AlertMessage, *, org_id: str, run_id: str | None) -> str:
        """Deliver the alert and return a short status token."""

    def recipients(self, org_id: str) -> list[str]:
        """Addresses the alert went to (empty when nobody is subscribed)."""


class OutboxNotifier:
    """Default adapter: persist rows for the notification worker to drain."""

    def __init__(self, session_factory, *, roles: Sequence[str] = ALERT_ROLES) -> None:
        self._session_factory = session_factory
        self._roles = tuple(roles)

    def recipients(self, org_id: str) -> list[str]:
        return [
            address
            for role, _channel, address in resolve_recipients(self._session_factory, org_id)
            if role in self._roles
        ]

    def send(self, message: AlertMessage, *, org_id: str, run_id: str | None) -> str:
        targets = [
            (role, channel, address)
            for role, channel, address in resolve_recipients(self._session_factory, org_id)
            if role in self._roles
        ]
        if not targets:
            LOG.warning("no active %s recipient for org %s", ",".join(self._roles), org_id)
            return "no_recipients"
        stamp = datetime.now(timezone.utc)
        with self._session_factory() as session, session.begin():
            for role, channel, address in targets:
                session.add(
                    NotificationOutbox(
                        org_id=org_id,
                        run_id=run_id,
                        recipient_role=role,
                        recipient_address=address,
                        channel=channel,
                        severity=message.severity,
                        subject=message.subject,
                        body=message.body,
                        created_at=stamp,
                        status="pending",
                    )
                )
        LOG.info(
            "queued audit alert org=%s recipients=%d run=%s",
            org_id,
            len(targets),
            run_id,
        )
        return "queued"


class LoggingNotifier:
    """Diagnostic adapter used by opt-in smoke runs."""

    def __init__(self, session_factory=None) -> None:
        self._session_factory = session_factory

    def recipients(self, org_id: str) -> list[str]:
        if self._session_factory is None:
            return []
        return [
            address
            for _role, _channel, address in resolve_recipients(
                self._session_factory, org_id
            )
        ]

    def send(self, message: AlertMessage, *, org_id: str, run_id: str | None) -> str:
        LOG.error("audit alert org=%s run=%s subject=%s", org_id, run_id, message.subject)
        LOG.error("%s", message.body)
        return "logged"


def dispatch_alert(
    notifier: Notifier,
    outcome: VerifyOutcome,
    *,
    org_id: str,
    run_id: str | None = None,
) -> tuple[str, list[str]]:
    """Send one alert for a broken chain. Healthy runs never call this."""
    message = build_alert(outcome, org_id=org_id)
    status = notifier.send(message, org_id=org_id, run_id=run_id)
    if status == "no_recipients":
        return status, []
    return status, list(notifier.recipients(org_id))