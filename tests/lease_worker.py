"""Subprocess worker used by the single-instance tests.

Kept in its own module so the Windows spawn start method can import it in the
child process without pulling in pytest fixtures. The database DSN is passed in,
so the same worker runs on SQLite and on PostgreSQL 16.
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "src")
for _path in (SRC, HERE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from audit_chain.db import make_engine, make_session_factory  # noqa: E402
from audit_chain.runner import VerifyService  # noqa: E402


def run_scheduled_worker(dsn: str, org_id: str, barrier, queue) -> None:
    """Wait at the barrier, then try to run the nightly job. Report the outcome."""
    engine = make_engine(dsn)
    service = VerifyService(make_session_factory(engine))
    try:
        barrier.wait(timeout=60)
    except Exception:  # noqa: BLE001 - proceed even if the barrier breaks
        pass
    result = service.run_scheduled([org_id])
    queue.put(
        {
            "pid": os.getpid(),
            "run_id": result.run_id,
            "status": result.status,
            "rejected_at_lease": result.rejected_at_lease,
            "holder": result.holder,
            "checked_count": result.outcome.checked_count if result.outcome else 0,
            "break_count": result.outcome.break_count if result.outcome else 0,
        }
    )
