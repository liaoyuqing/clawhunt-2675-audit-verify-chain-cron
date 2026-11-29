"""Record the evidence logs and sync the numbers into the README.

Every figure in the README comes from this run, so a reviewer can reproduce the
exact commands and compare byte for byte.

Usage:
    python scripts/record_evidence.py
"""

from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import sys
from typing import Sequence

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVIDENCE = os.path.join(ROOT, "docs", "evidence")


def _run(args: Sequence[str]) -> tuple[int, str]:
    completed = subprocess.run(
        [sys.executable, *args],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return completed.returncode, completed.stdout


def _write(name: str, body: str) -> str:
    os.makedirs(EVIDENCE, exist_ok=True)
    path = os.path.join(EVIDENCE, name)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(body)
    return path


def record_pytest() -> int:
    code, output = _run(["-m", "pytest", "-v", "-p", "no:cacheprovider"])
    import pytest

    import sqlalchemy

    header = [
        output.rstrip(),
        "",
        f"EXIT_CODE={code}",
        "COMMAND=python -m pytest -v",
        "DSN=sqlite (default; no AUDIT_TEST_DSN set)",
        (
            "PLATFORM="
            f"{platform.system()} {platform.release()} / Python {platform.python_version()} "
            f"/ pytest {pytest.__version__} / SQLAlchemy {sqlalchemy.__version__}"
        ),
        "NOTE=This is the fast local SQLite regression run. The PostgreSQL 16 run",
        "NOTE=is recorded separately by scripts/record_pg16_evidence.py.",
    ]
    body = "\n".join(header) + "\n"
    _write("pytest-run.log", body)
    _write("pytest-sqlite.log", body)
    return code


def record_ac_states() -> int:
    code, output = _run(
        [os.path.join("scripts", "demo_acs.py"), "--out", "docs/evidence/ac-states.log"]
    )
    return code


def record_ac3_repeats(runs: int = 5) -> int:
    lines = [
        "# Concurrency suite repeatability record.",
        "# Command: python -m pytest tests/test_ac3_single_instance.py -q (repeated)",
        "# Purpose: show the single-instance guarantee is not a lucky first run.",
        "# Every run must show exit_code=0 and eight dots (8 tests).",
        "",
    ]
    worst = 0
    for index in range(1, runs + 1):
        code, output = _run(
            [
                "-m",
                "pytest",
                "tests/test_ac3_single_instance.py",
                "-q",
                "-p",
                "no:cacheprovider",
            ]
        )
        worst = max(worst, code)
        progress = ""
        for line in reversed(output.splitlines()):
            if re.match(r"^[.F]+\s+\[", line.strip()):
                progress = line.strip()
                break
        lines.append(f"run_{index} | exit_code={code} | progress_line={progress}")
    lines.append("")
    lines.append("# All runs above must show exit_code=0.")
    _write("ac-measurements.log", "\n".join(lines) + "\n")
    return worst


def record_migration() -> int:
    dsn = "sqlite+pysqlite:///./_migration_check.db"
    path = os.path.join(ROOT, "_migration_check.db")
    env = dict(os.environ, AUDIT_DATABASE_URL=dsn)
    for suffix in ("", "-wal", "-shm"):
        candidate = path + suffix
        if os.path.exists(candidate):
            os.remove(candidate)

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
    down = subprocess.run(
        [sys.executable, "-m", "alembic", "downgrade", "base"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    body = [
        "# Alembic round trip on SQLite: upgrade head then downgrade base on a throw-away file.",
        "# AUDIT_DATABASE_URL is supplied by this script; nothing is hard-coded.",
        "# The PostgreSQL 16 round trip is recorded separately by record_pg16_evidence.py.",
        "",
        f"upgrade_exit={up.returncode}",
        up.stdout.rstrip(),
        "",
        f"downgrade_exit={down.returncode}",
        down.stdout.rstrip(),
        "",
    ]
    _write("alembic-roundtrip.log", "\n".join(body))
    for suffix in ("", "-wal", "-shm"):
        candidate = path + suffix
        if os.path.exists(candidate):
            os.remove(candidate)
    return max(up.returncode, down.returncode)


def main() -> int:
    codes = {
        "pytest": record_pytest(),
        "ac_states": record_ac_states(),
        "ac3_repeats": record_ac3_repeats(),
        "alembic": record_migration(),
    }
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    from sync_readme_numbers import main as sync_main

    sync_code = sync_main()
    codes["readme_sync"] = sync_code
    print(json.dumps(codes, indent=2))
    return 0 if all(code == 0 for code in codes.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())