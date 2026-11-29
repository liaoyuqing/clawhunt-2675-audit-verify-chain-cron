"""Build the demo database used by the README walkthrough and the evidence log."""

from __future__ import annotations

import argparse
import sys

from audit_chain.db import make_engine
from audit_chain.seed import DEMO_ORG_ID, seed_demo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="seed-demo")
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--org", default=DEMO_ORG_ID)
    parser.add_argument("--count", type=int, default=12)
    args = parser.parse_args(argv)

    engine = make_engine(args.database_url)
    ids = seed_demo(engine, org_id=args.org, count=args.count)
    print(f"seeded org {args.org} with {len(ids)} record(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
