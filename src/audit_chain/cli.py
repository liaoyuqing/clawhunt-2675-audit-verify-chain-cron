"""Command line entry point: audit-verify --org <id> [--from <date>].

Exit codes
----------
0  chain verified (status ok or empty)
1  chain is broken (breaks reported and persisted)
2  bad usage / configuration problem
3  the run itself failed (database unreachable, verifier raised)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date, datetime
from typing import Sequence

from audit_chain.db import make_engine, make_session_factory
from audit_chain.runner import TRIGGER_CLI, RunResult, VerifyService
from audit_chain.settings import ConfigurationError, Settings

EXIT_OK = 0
EXIT_BROKEN = 1
EXIT_USAGE = 2
EXIT_RUN_FAILED = 3


def parse_from_date(text: str | None) -> datetime | None:
    """Accept YYYY-MM-DD or a full ISO-8601 timestamp in UTC."""
    if not text:
        return None
    if len(text) == 10:
        try:
            return datetime.combine(date.fromisoformat(text), datetime.min.time())
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                f"--from must be YYYY-MM-DD or ISO-8601, got {text!r}"
            ) from exc
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"--from must be YYYY-MM-DD or ISO-8601, got {text!r}"
        ) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit-verify",
        description="Recompute the audit hash chain of one org and persist the run.",
    )
    parser.add_argument("--org", required=True, help="org_id (UUID of the organisation)")
    parser.add_argument(
        "--from",
        dest="from_date",
        default=None,
        help="only report anomalies on records created on/after this date",
    )
    parser.add_argument(
        "--database-url",
        default=None,
        help="override the DSN (defaults to AUDIT_DATABASE_URL)",
    )
    parser.add_argument(
        "--no-alert",
        action="store_true",
        help="do not queue the admin/auditor alert (dry investigation)",
    )
    parser.add_argument(
        "--no-persist",
        action="store_true",
        help="do not write an audit_verify_run row (read-only probe)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the machine readable report (default when not a TTY)",
    )
    parser.add_argument(
        "--quiet", action="store_true", help="print nothing, rely on the exit code"
    )
    return parser


def format_human(result: RunResult) -> str:
    outcome = result.outcome
    lines: list[str] = []
    if outcome is None:
        lines.append(f"run {result.run_id} failed: {result.error}")
        return "\n".join(lines)
    lines.append(f"org        : {result.org_id}")
    lines.append(f"run_id     : {result.run_id}")
    lines.append(f"status     : {outcome.status}")
    lines.append(f"checked    : {outcome.checked_count} record(s) in window")
    lines.append(f"head       : seq {outcome.head_seq}")
    if outcome.status == "ok":
        lines.append("result     : chain intact")
        return "\n".join(lines)
    if outcome.status == "empty":
        lines.append("result     : no records found for this org")
        return "\n".join(lines)
    lines.append(f"breaks     : {outcome.break_count}")
    lines.append(f"first break: position {outcome.first_break_position}")
    if outcome.tampered_ids:
        lines.append("tampered   : " + ", ".join(outcome.tampered_ids))
    if outcome.missing_seqs:
        lines.append(
            "missing    : " + ", ".join(str(seq) for seq in outcome.missing_seqs)
        )
    for item in outcome.breaks:
        lines.append(
            f"  - position {item.position} seq {item.seq} kind {item.kind}: {item.detail}"
        )
    if result.alert_status:
        lines.append(f"alert      : {result.alert_status}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        from_date = parse_from_date(args.from_date)
    except argparse.ArgumentTypeError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_USAGE

    try:
        settings = Settings.from_env(database_url=args.database_url)
        engine = make_engine(settings.database_url)
        service = VerifyService(make_session_factory(engine))
        result = service.run(
            args.org,
            from_date=from_date,
            trigger=TRIGGER_CLI,
            persist=not args.no_persist,
            alert=not args.no_alert,
        )
    except ConfigurationError as exc:
        print(f"audit-verify: configuration error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except Exception as exc:  # noqa: BLE001 - database failure
        print(f"audit-verify: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_RUN_FAILED

    if not args.quiet:
        if args.json or not sys.stdout.isatty():
            print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_human(result))

    if result.status == "error":
        return EXIT_RUN_FAILED
    if result.outcome is not None and result.outcome.status == "broken":
        return EXIT_BROKEN
    return EXIT_OK


def run() -> None:  # console_scripts shim
    raise SystemExit(main())


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())