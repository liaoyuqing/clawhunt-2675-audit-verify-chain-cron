"""Create a small, entirely fictional audit log for demos and tests."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from audit_chain.chain import AuditChain
from audit_chain.models import NotificationRecipient

#: Fixed org id so demo commands and docs agree on one value.
DEMO_ORG_ID = "3f6f1c1e-0d2a-4a8b-9d5e-0a7b1c2d3e4f"

DEMO_ACTIONS = (
    ("member.create", "member", "membership approved"),
    ("member.update", "member", "billing contact changed"),
    ("resource.publish", "resource", "resource card published"),
    ("lead.assign", "lead", "lead routed to sales"),
    ("contract.sign", "contract", "contract signed"),
    ("sop.publish", "sop", "sop version published"),
)

DEMO_ADMINS = (
    ("admin", "email", "ops-admin@example.test"),
    ("auditor", "email", "audit-desk@example.test"),
)


def seed_demo(engine, *, org_id: str = DEMO_ORG_ID, count: int = 12) -> list[str]:
    """Append count records and register two alert recipients. Returns record ids."""
    from audit_chain.db import create_schema, make_session_factory

    create_schema(engine)
    factory = make_session_factory(engine)
    chain = AuditChain(factory)
    base = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
    ids: list[str] = []
    for index in range(count):
        action, entity, note = DEMO_ACTIONS[index % len(DEMO_ACTIONS)]
        record = chain.append(
            org_id=org_id,
            action=action,
            entity_type=entity,
            entity_id=f"demo-{entity}-{index:04d}",
            actor_id=f"demo-user-{index % 4:02d}",
            payload={"note": note, "amount_cents": 1000 * (index + 1)},
            created_at=base + timedelta(hours=6 * index),
            created_by="seed-script",
            site_id=str(uuid.uuid5(uuid.NAMESPACE_DNS, f"site-{index % 2}")),
        )
        ids.append(record.id)

    with factory() as session, session.begin():
        for role, channel, address in DEMO_ADMINS:
            session.add(
                NotificationRecipient(
                    org_id=org_id, role=role, channel=channel, address=address
                )
            )
    return ids
