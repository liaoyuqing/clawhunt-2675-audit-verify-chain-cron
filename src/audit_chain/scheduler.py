"""Daily scheduler: one verification per night, single instance via lease.

Two deployment shapes are supported and both are documented in the README:

1. Run audit-verify-scheduler once from the system cron / systemd timer. The
   lease still matters, because a supervisor can start a second copy during a
   deploy overlap.
2. Keep audit-verify-scheduler --loop running as a worker; it sleeps until the
   next occurrence of the configured local time.

Only the process that wins the database lease performs the scan, so N replicas
produce exactly one audit_verify_run row with a real verdict per night.
"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
from datetime import datetime, timedelta, timezone
from typing import Sequence

from audit_chain.db import make_engine, make_session_factory
from audit_chain.runner import RunResult, VerifyService
from audit_chain.settings import (
    DEFAULT_LEASE_TTL_SECONDS,
    DEFAULT_RUN_AT,
    ConfigurationError,
    Settings,
)

LOG = logging.getLogger("audit_chain.scheduler")

DEFAULT_ORG_SETTING = "AUDIT_VERIFY_ORGS"


def parse_run_at(text: str) -> tuple[int, int]:
    try:
        hour_text, minute_text = text.split(":", 1)
        hour, minute = int(hour_text), int(minute_text)
    except (ValueError, AttributeError) as exc:
        raise argparse.ArgumentTypeError(
            f"--at must look like HH:MM, got {text!r}"
        ) from exc
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise argparse.ArgumentTypeError(f"--at out of range: {text!r}")
    return hour, minute


def org_ids_from_env(explicit: str | None) -> list[str]:
    """Comma separated org ids from --org-list, else from the environment."""
    if explicit is not None:
        return [item.strip() for item in explicit.split(",") if item.strip()]
    return Settings.from_env().org_ids


def next_occurrence(now: datetime, run_at: tuple[int, int]) -> datetime:
    """Next local wall-clock occurrence of run_at strictly after now."""
    hour, minute = run_at
    candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if candidate <= now:
        candidate = candidate + timedelta(days=1)
    return candidate


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit-verify-scheduler",
        description="Daily audit chain verification guarded by a database lease.",
    )
    parser.add_argument(
        "--org",
        action="append",
        dest="orgs",
        default=None,
        help="org_id to verify; repeat the flag for several orgs",
    )
    parser.add_argument(
        "--org-list",
        default=None,
        help=f"comma separated org ids (default: env {DEFAULT_ORG_SETTING})",
    )
    parser.add_argument(
        "--at",
        default=None,
        help=f"local time of the daily run, HH:MM (default: AUDIT_RUN_AT, else {DEFAULT_RUN_AT})",
    )
    parser.add_argument(
        "--loop",
        action="store_true",
        help="stay resident and run every day instead of once",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="run immediately and exit (the cron/systemd timer shape)",
    )
    parser.add_argument(
        "--lease-ttl",
        type=int,
        default=None,
        help="lease lifetime in seconds (default: AUDIT_LEASE_TTL_SECONDS, else 900)",
    )
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--json", action="store_true")
    return parser


def _emit(result: RunResult, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2), flush=True)
        return
    if result.rejected_at_lease:
        print(
            f"skipped: lease held elsewhere, run {result.run_id} recorded",
            flush=True,
        )
        return
    print(
        f"{result.org_id}: {result.status} "
        f"breaks={result.outcome.break_count if result.outcome else 0} "
        f"run={result.run_id}",
        flush=True,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = Settings.from_env(database_url=args.database_url)
        run_at = parse_run_at(args.at or settings.run_at)
    except (argparse.ArgumentTypeError, ConfigurationError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    orgs = list(args.orgs or []) + org_ids_from_env(args.org_list)
    if not orgs:
        print(
            f"no org id given; pass --org or set {DEFAULT_ORG_SETTING}",
            file=sys.stderr,
        )
        return 2

    logging.basicConfig(
        level=settings.log_level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    engine = make_engine(settings.database_url)
    service = VerifyService(make_session_factory(engine))
    ttl = args.lease_ttl if args.lease_ttl is not None else settings.lease_ttl_seconds
    service.set_lease_ttl(max(ttl, 1))

    stop = {"flag": False}

    def _stop(_signum, _frame):  # pragma: no cover - signal path
        stop["flag"] = True

    if args.loop:
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

    while True:
        result = service.run_scheduled(orgs)
        _emit(result, args.json)
        if not args.loop or stop["flag"]:
            break
        wake = next_occurrence(datetime.now(), run_at)
        delay = max((wake - datetime.now()).total_seconds(), 1.0)
        LOG.info("next run at %s (%.0fs)", wake.isoformat(timespec="seconds"), delay)
        end = time.monotonic() + delay
        while time.monotonic() < end and not stop["flag"]:
            time.sleep(min(30.0, end - time.monotonic()))
        if stop["flag"]:
            break
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())