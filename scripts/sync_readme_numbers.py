"""Copy the measured pytest summary out of the recorded log into the README.

Keeps the README numbers honest: they are read from docs/evidence/pytest-run.log
instead of being typed by hand.
"""

from __future__ import annotations

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = os.path.join(ROOT, "docs", "evidence", "pytest-run.log")
README = os.path.join(ROOT, "README.md")


def main() -> int:
    with open(LOG, encoding="utf-8", errors="replace") as handle:
        log = handle.read()

    summary = re.search(r"=+ (\d+ passed[^=]*) =+", log)
    if not summary:
        raise SystemExit("no pytest summary line in the evidence log")
    passed_line = summary.group(1).strip()
    collected = re.search(r"collected (\d+) items", log)
    per_file = re.findall(r"^(tests[\\/][^\s]+) (\.+)\s+\[\s*\d+%\]", log, re.MULTILINE)

    with open(README, encoding="utf-8") as handle:
        readme = handle.read()

    # Only the first (SQLite) block in the README is synced from this log; the
    # PostgreSQL block is written by record_pg16_evidence.py and left untouched.
    readme = re.sub(
        r"=+ \d+ passed in [\d.]+s =+",
        "=" * 29 + f" {passed_line} " + "=" * 29,
        readme,
        count=1,
    )
    readme = re.sub(
        r"collected \d+ items", f"collected {collected.group(1)} items", readme, count=1
    )
    for name, dots in per_file:
        flat = name.replace("\\", "\\")
        pattern = re.compile(
            re.escape(flat) + r" \.+\s+\[\s*\d+%\]", re.MULTILINE
        )
        replacement = f"{flat} {dots}".ljust(73) + "[100%]"
        readme = pattern.sub(lambda _m, r=replacement: r, readme, count=1)

    with open(README, "w", encoding="utf-8") as handle:
        handle.write(readme)
    print("synced:", passed_line, "collected", collected.group(1))
    print("files:", [name for name, _ in per_file])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())