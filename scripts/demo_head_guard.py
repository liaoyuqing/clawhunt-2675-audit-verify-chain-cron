"""Prove the append-only head guard on a real PostgreSQL 16 server.

Creates a throw-away schema, runs the Alembic initial migration into it (so the
trigger comes from the migration, not the test bootstrap), prints the trigger
that exists, then shows that rewinding / rewriting / deleting the head row are
rejected by the database while a normal forward append is allowed. Finally drops
the schema so nothing is left behind.

Usage (DSN from the environment only; the password is masked in the output):

    AUDIT_TEST_DSN=postgresql+psycopg://user:secret@host:port/db \
        python scripts/demo_head_guard.py [--out docs/evidence/head-guard-pg16.log]
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

from sqlalchemy import create_engine, text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
for _path in (SRC, ROOT):
    if _path not in sys.path:
        sys.path.insert(0, _path)
DSN_ENV = "AUDIT_TEST_DSN"


def mask(text: str, dsn: str) -> str:
    from urllib.parse import unquote

    password = None
    hostport = None
    try:
        rest = dsn.split("://", 1)[1]
        creds, tail = rest.split("@", 1)
        password = creds.split(":", 1)[1]
        hostport = tail.split("/", 1)[0]
    except Exception:  # noqa: BLE001
        password = None
    secrets = set()
    if password:
        secrets.update(
            {password, quote(password, safe=""), unquote(password),
             quote(unquote(password), safe="")}
        )
    for item in sorted(secrets, key=len, reverse=True):
        if item:
            text = text.replace(item, "<password>")
    host = hostport.split(":", 1)[0] if hostport and ":" in hostport else hostport
    for item in filter(None, {hostport, host}):
        text = text.replace(item, "<host>")
    return text


def attempt(engine, label: str, sql: str, params: dict | None = None) -> str:
    try:
        with engine.begin() as conn:
            conn.execute(text(sql), params or {})
        return f"{label}: ALLOWED"
    except Exception as exc:  # noqa: BLE001 - the rejection IS the evidence
        first = str(exc).splitlines()[0]
        return f"{label}: REJECTED ({first[:120]})"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join("docs", "evidence", "head-guard-pg16.log"))
    args = parser.parse_args()

    dsn = os.environ.get(DSN_ENV)
    if not dsn:
        print(f"{DSN_ENV} is not set; nothing to record", file=sys.stderr)
        return 2

    schema = "t_guard_" + uuid.uuid4().hex[:12]
    admin = create_engine(dsn, future=True)
    with admin.begin() as conn:
        conn.execute(text('CREATE SCHEMA "%s"' % schema))

    base, _, query = dsn.partition("?")
    scoped = base + "?options=" + quote(f"-csearch_path={schema}", safe="")
    if query:
        scoped += "&" + query
    env = dict(os.environ, AUDIT_DATABASE_URL=scoped)

    lines: list[str] = [
        "# Append-only head guard on PostgreSQL (migration-installed trigger).",
        "# The Alembic initial migration creates the trigger; this run proves it.",
        "",
    ]

    up = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    lines.append(f"alembic_upgrade_exit={up.returncode}")
    for line in up.stdout.strip().splitlines():
        lines.append(line)
    lines.append("")

    engine = create_engine(scoped, future=True)

    with engine.connect() as conn:
        version = conn.execute(text("select version()")).scalar()
        triggers = conn.execute(
            text(
                "select tgname from pg_trigger"
                " where tgrelid = 'audit_chain_head'::regclass and not tgisinternal"
                " order by tgname"
            )
        ).fetchall()
        funcs = conn.execute(
            text(
                "select proname from pg_proc where proname = 'audit_chain_head_guard'"
            )
        ).fetchall()
    lines.append(f"server={version}")
    lines.append(f"triggers_on_audit_chain_head={[row[0] for row in triggers]}")
    lines.append(f"guard_functions={[row[0] for row in funcs]}")
    lines.append("")

    # Seed three records through the append path (allowed by the guard).
    from audit_chain.chain import AuditChain
    from audit_chain.db import make_session_factory

    factory = make_session_factory(engine)
    chain = AuditChain(factory)
    for index in range(3):
        chain.append(
            org_id="guard-demo-org",
            action="member.update",
            payload={"i": index},
            created_at=datetime.now(timezone.utc),
        )
    with engine.connect() as conn:
        seq_before = conn.execute(text("select last_seq from audit_chain_head")).scalar()
    lines.append(f"last_seq_after_three_appends={seq_before}")
    lines.append("")

    lines.append(attempt(engine, "rewind_last_seq_minus_1",
                         "update audit_chain_head set last_seq = last_seq - 1"))
    lines.append(attempt(engine, "rewrite_last_hash_same_seq",
                         "update audit_chain_head set last_hash = :h", {"h": "b" * 64}))
    lines.append(attempt(engine, "delete_head_row", "delete from audit_chain_head"))
    lines.append(attempt(engine, "skip_ahead_by_two",
                         "update audit_chain_head set last_seq = last_seq + 2, last_hash = :h",
                         {"h": "d" * 64}))
    lines.append(attempt(engine, "advance_append",
                         "update audit_chain_head set last_seq = last_seq + 1, last_hash = :h",
                         {"h": "c" * 64}))
    with engine.connect() as conn:
        seq_after = conn.execute(text("select last_seq from audit_chain_head")).scalar()
    lines.append(f"last_seq_after_attempts={seq_after} (advanced by 1, others rejected)")
    lines.append("")

    engine.dispose()
    with admin.begin() as conn:
        conn.execute(text('DROP SCHEMA "%s" CASCADE' % schema))
    admin.dispose()
    lines.append(f"dropped_schema={schema}")
    lines.append("")

    body = mask(chr(10).join(lines) + chr(10), dsn)
    out = os.path.join(ROOT, args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8", newline=chr(10)) as handle:
        handle.write(body)
    sys.stdout.write(body)
    ok = up.returncode == 0 and triggers and funcs and seq_after == (seq_before or 0) + 1
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())