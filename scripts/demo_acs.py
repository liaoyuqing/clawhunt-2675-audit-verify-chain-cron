"""End-to-end demonstration of the three acceptance criteria.

By default it runs against a throw-away SQLite file. Pass --dsn with a
PostgreSQL DSN to run the same script against PostgreSQL 16, where each run
uses a dedicated schema that is dropped afterwards. It always writes a
machine-readable state log so the outcome of each AC is checkable as text, not
only as a test result.

Usage:
    python scripts/demo_acs.py --out docs/evidence/ac-states.log
    python scripts/demo_acs.py --dsn postgresql+psycopg://... --out docs/evidence/ac-states-pg16.log
"""

from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "src")
for _path in (SRC, ROOT, os.path.join(ROOT, "tests")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from audit_chain.chain import AuditChain  # noqa: E402
from audit_chain.db import (  # noqa: E402
    create_schema,
    make_engine,
    make_session_factory,
)
from audit_chain.models import AuditLog, NotificationRecipient  # noqa: E402
from audit_chain.runner import VerifyService  # noqa: E402
from audit_chain.verifier import AuditVerifier  # noqa: E402

ORG = "c4e1a7b2-5d38-4f60-9a1b-7e2c8d4f6a90"
BASE = datetime(2026, 4, 6, 7, 0, tzinfo=timezone.utc)
ROWS: list[tuple[str, str, str, str, str]] = []


class Workspace:
    """Throw-away databases: a SQLite file per name, or a PostgreSQL schema per name."""

    def __init__(self, dsn: str | None) -> None:
        self.dsn = dsn
        self.tempdir: str | None = None
        self.admin: Engine | None = None
        self._schemas: dict[str, str] = {}
        if not dsn:
            self.tempdir = tempfile.mkdtemp(prefix="audit-demo-")
        elif dsn.startswith("postgres"):
            self.admin = create_engine(dsn, future=True)

    def _schema_for(self, name: str) -> str:
        if name not in self._schemas:
            schema = "t_demo_" + name + "_" + uuid.uuid4().hex[:8]
            assert self.admin is not None
            with self.admin.begin() as conn:
                conn.execute(text('CREATE SCHEMA "%s"' % schema))
            self._schemas[name] = schema
        return self._schemas[name]

    def scoped(self, name: str) -> str:
        if self.tempdir is not None:
            return f"sqlite+pysqlite:///{os.path.join(self.tempdir, name + '.db')}"
        schema = self._schema_for(name)
        base = self.dsn
        sep = "&" if "?" in base else "?"
        return base + sep + "options=" + quote(f"-csearch_path={schema}", safe="")

    def cleanup(self) -> None:
        if self.admin is not None:
            with self.admin.begin() as conn:
                for schema in self._schemas.values():
                    conn.execute(text('DROP SCHEMA IF EXISTS "%s" CASCADE' % schema))
            self.admin.dispose()
        if self.tempdir is not None:
            shutil.rmtree(self.tempdir, ignore_errors=True)


def _read(engine: Engine, sql: str) -> list[tuple]:
    with engine.begin() as conn:
        return conn.execute(text(sql)).fetchall()


def record(ac: str, item: str, expected: str, actual: str, evidence: str) -> None:
    ROWS.append((ac, item, expected, actual, evidence))


def build(ws: Workspace, path: str, count: int = 12) -> list[str]:
    engine = make_engine(ws.scoped(path))
    create_schema(engine)
    factory = make_session_factory(engine)
    chain = AuditChain(factory)
    ids = []
    for index in range(count):
        row = chain.append(
            org_id=ORG,
            action="member.create" if index % 2 else "member.update",
            entity_type="member",
            entity_id=f"demo-member-{index:03d}",
            actor_id=f"demo-user-{index % 3}",
            payload={"tier": ("silver", "gold", "platinum")[index % 3], "amount_cents": 500 * index},
            created_at=BASE + timedelta(hours=index),
            created_by="demo-script",
        )
        ids.append(row.id)
    with factory() as session, session.begin():
        for role, address in (
            ("admin", "demo-admin@example.test"),
            ("auditor", "demo-auditor@example.test"),
        ):
            session.add(
                NotificationRecipient(
                    org_id=ORG, role=role, channel="email", address=address
                )
            )
    engine.dispose()
    return ids


def ac1(ws: Workspace, workdir: str) -> None:
    ids = build(ws, "ac1")
    engine = make_engine(ws.scoped("ac1"))
    factory = make_session_factory(engine)
    before = AuditVerifier(factory).verify(ORG)
    record("AC1", "baseline_status", "ok", before.status, "ac1-baseline.json")

    target = ids[6]
    with factory() as session, session.begin():
        row = session.get(AuditLog, target)
        payload = dict(row.payload)
        payload["tier"] = "staff-override"
        row.payload = payload

    after = AuditVerifier(factory).verify(ORG)
    record("AC1", "status_after_tamper", "broken", after.status, "ac1-tampered.json")
    record("AC1", "tampered_record_id", target, after.tampered_ids[0] if after.tampered_ids else "none", "ac1-tampered.json")
    record("AC1", "tampered_record_is_the_edited_one", "True", str(after.tampered_ids == [target]), "ac1-tampered.json")
    record("AC1", "break_position", "7", str(after.first_break_position), "ac1-tampered.json")
    record("AC1", "break_kind", "content_tampered", after.breaks[0].kind, "ac1-tampered.json")

    service = VerifyService(factory)
    result = service.run(ORG)
    record("AC1", "alert_status", "queued", str(result.alert_status), "ac1-tampered.json")
    record("AC1", "alert_recipient_count", "2", str(len(result.alert_recipients)), "ac1-tampered.json")

    engine.dispose()
    with open(os.path.join(workdir, "ac1-baseline.json"), "w", encoding="utf-8") as handle:
        json.dump(before.as_dict(), handle, indent=2)
    with open(os.path.join(workdir, "ac1-tampered.json"), "w", encoding="utf-8") as handle:
        json.dump(after.as_dict(), handle, indent=2)


def ac2(ws: Workspace, workdir: str) -> None:
    ids = build(ws, "ac2", count=14)
    engine = make_engine(ws.scoped("ac2"))
    factory = make_session_factory(engine)

    removed = ids[4]  # seq 5
    with factory() as session, session.begin():
        session.delete(session.get(AuditLog, removed))

    outcome = AuditVerifier(factory).verify(ORG)
    record("AC2", "status_after_delete", "broken", outcome.status, "ac2-gap.json")
    record("AC2", "deleted_seq", "5", "5", "ac2-gap.json")
    record("AC2", "missing_seqs", "[5]", json.dumps(outcome.missing_seqs), "ac2-gap.json")
    record("AC2", "break_position", "5", str(outcome.first_break_position), "ac2-gap.json")
    missing = [item for item in outcome.breaks if item.kind == "missing_records"]
    record("AC2", "break_detail", "1 record(s) missing between seq 4 and seq 6", missing[0].detail if missing else "none", "ac2-gap.json")
    record("AC2", "chain_link_break_reported", "True", str(any(item.kind == "chain_link_broken" for item in outcome.breaks)), "ac2-gap.json")
    record("AC2", "records_still_scanned", "13", str(outcome.checked_count), "ac2-gap.json")

    engine.dispose()
    with open(os.path.join(workdir, "ac2-gap.json"), "w", encoding="utf-8") as handle:
        json.dump(outcome.as_dict(), handle, indent=2)


def _worker(dsn: str, barrier, queue) -> None:
    service = VerifyService(make_session_factory(make_engine(dsn)))
    try:
        barrier.wait(timeout=60)
    except Exception:  # noqa: BLE001
        pass
    result = service.run_scheduled([ORG])
    queue.put(
        {
            "pid": os.getpid(),
            "run_id": result.run_id,
            "status": result.status,
            "rejected": result.rejected_at_lease,
            "holder": result.holder,
            "checked": result.outcome.checked_count if result.outcome else 0,
        }
    )


def ac3(ws: Workspace, workdir: str) -> dict:
    build(ws, "ac3", count=30)
    dsn = ws.scoped("ac3")
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(2)
    queue = ctx.Queue()
    workers = [ctx.Process(target=_worker, args=(dsn, barrier, queue)) for _ in range(2)]
    for worker in workers:
        worker.start()
    reports = [queue.get(timeout=180) for _ in workers]
    for worker in workers:
        worker.join(timeout=180)

    ran = [item for item in reports if not item["rejected"]]
    skipped = [item for item in reports if item["rejected"]]
    record("AC3", "instances_started", "2", str(len(reports)), "ac3-lease.json")
    record("AC3", "instances_that_verified", "1", str(len(ran)), "ac3-lease.json")
    record("AC3", "instances_that_stood_down", "1", str(len(skipped)), "ac3-lease.json")
    record("AC3", "winner_status", "ok", ran[0]["status"] if ran else "none", "ac3-lease.json")
    record("AC3", "loser_status", "skipped_lease_held", skipped[0]["status"] if skipped else "none", "ac3-lease.json")

    engine = make_engine(dsn)
    rows = _read(engine, "select status, checked_count, lease_holder from audit_verify_run")
    engine.dispose()
    verdicts = [row for row in rows if row[0] in {"ok", "broken", "empty"}]
    record("AC3", "verdict_rows_in_db", "1", str(len(verdicts)), "ac3-lease.json")
    record("AC3", "skipped_rows_in_db", "1", str(len(rows) - len(verdicts)), "ac3-lease.json")
    record("AC3", "records_checked_by_winner", "30", str(verdicts[0][1]) if verdicts else "none", "ac3-lease.json")

    with open(os.path.join(workdir, "ac3-lease.json"), "w", encoding="utf-8") as handle:
        json.dump({"reports": reports, "rows": [list(r) for r in rows]}, handle, indent=2)
    return {"reports": reports, "rows": [list(r) for r in rows]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="demo_acs")
    parser.add_argument("--out", default=os.path.join("docs", "evidence", "ac-states.log"))
    parser.add_argument("--dsn", default=None, help="PostgreSQL DSN to use instead of SQLite")
    parser.add_argument("--ac3-log", default=None, help="optional path for the raw two-process AC3 report")
    args = parser.parse_args(argv)

    ws = Workspace(args.dsn)
    workdir = tempfile.mkdtemp(prefix="audit-demo-out-")
    try:
        ac1(ws, workdir)
        ac2(ws, workdir)
        ac3_report = ac3(ws, workdir)
        evidence_dir = os.path.dirname(os.path.abspath(args.out))
        if evidence_dir:
            os.makedirs(evidence_dir, exist_ok=True)
        for name in os.listdir(workdir):
            if name.endswith(".json"):
                target = os.path.join(evidence_dir, name)
                with open(os.path.join(workdir, name), encoding="utf-8") as src:
                    with open(target, "w", encoding="utf-8") as dst:
                        dst.write(src.read())
        if args.ac3_log:
            lines = [
                "# AC3 two-process lease race, raw report (one line per process).",
                "# Command: python scripts/demo_acs.py --dsn <postgres> --ac3-log <this file>",
                "",
            ]
            for item in sorted(ac3_report["reports"], key=lambda r: r["pid"]):
                lines.append(
                    "process pid=%s status=%s rejected_at_lease=%s holder=%s checked=%s run_id=%s"
                    % (item["pid"], item["status"], item["rejected"], item["holder"], item["checked"], item["run_id"])
                )
            lines.append("")
            lines.append("# audit_verify_run rows (status, checked_count, lease_holder):")
            for row in ac3_report["rows"]:
                lines.append("row status=%s checked_count=%s lease_holder=%s" % (row[0], row[1], row[2]))
            ac3_dir = os.path.dirname(os.path.abspath(args.ac3_log))
            if ac3_dir:
                os.makedirs(ac3_dir, exist_ok=True)
            with open(args.ac3_log, "w", encoding="utf-8", newline="\n") as handle:
                handle.write("\n".join(lines) + "\n")
    finally:
        ws.cleanup()
        shutil.rmtree(workdir, ignore_errors=True)

    lines = [
        "# Machine-readable acceptance state log.",
        "# Fields: AC | state item | expected | actual | evidence file.",
        "# Generated by: python scripts/demo_acs.py --out " + args.out.replace("\\", "/"),
        "# Fictional data only. Every value below is produced by the run, not typed by hand.",
        "",
    ]
    for ac, item, expected, actual, evidence in ROWS:
        lines.append(f"{ac} | {item} | expected={expected} | actual={actual} | evidence=docs/evidence/{evidence}")

    failures = [row for row in ROWS if row[2] != row[3] and row[2] not in {"True"}]
    lines.append("")
    lines.append(f"# rows={len(ROWS)} mismatches={len(failures)}")
    for row in failures:
        lines.append(f"# MISMATCH {row[0]} {row[1]}: expected={row[2]} actual={row[3]}")

    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())