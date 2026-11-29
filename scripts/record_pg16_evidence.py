"""Record the evidence logs proving the suite runs on PostgreSQL 16.

Reads the PostgreSQL DSN from the environment (AUDIT_TEST_DSN) so no credential
is stored in the repository. It masks the password and the server:port in every
log it writes, then:

* prints the server version and the pgvector extension version;
* runs the Alembic upgrade -> downgrade -> upgrade round trip on PostgreSQL;
* runs the full pytest suite against PostgreSQL;
* runs the three acceptance criteria through scripts/demo_acs.py on PostgreSQL,
  including the two-process lease race.

Usage (the DSN comes from the environment only):
    AUDIT_TEST_DSN=postgresql+psycopg://user:secret@host:port/db python scripts/record_pg16_evidence.py

Artifacts under docs/evidence/:
    alembic-roundtrip-pg16.log  migration round trip (must show PostgresqlImpl)
    pytest-pg16.log             full pytest output with exit code
    ac-states-pg16.log          acceptance state table
    ac3-two-process-pg16.log    raw two-process lease race report
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import uuid
from urllib.parse import quote

from sqlalchemy import create_engine, text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVIDENCE = os.path.join(ROOT, "docs", "evidence")
DSN_ENV = "AUDIT_TEST_DSN"


def mask(text: str) -> str:
    """Strip the DSN password and the tunnel/server address from any log text."""
    dsn = os.environ.get(DSN_ENV) or ""
    secrets = set()
    password = None
    try:
        rest = dsn.split("://", 1)[1]
        creds, _hostpart = rest.split("@", 1)
        password = creds.split(":", 1)[1]
    except Exception:  # noqa: BLE001 - best effort masking
        password = None
    if password:
        from urllib.parse import unquote

        secrets.add(password)
        secrets.add(quote(password, safe=""))
        secrets.add(unquote(password))
        secrets.add(quote(unquote(password), safe=""))
    for item in sorted(secrets, key=len, reverse=True):
        if item:
            text = text.replace(item, "<password>")
    hostport = None
    try:
        hostport = dsn.split("://", 1)[1].split("@", 1)[1].split("/", 1)[0]
    except Exception:  # noqa: BLE001
        hostport = None
    host = hostport.split(":", 1)[0] if hostport and ":" in hostport else hostport
    for item in sorted(filter(None, {hostport, host}), key=len, reverse=True):
        text = text.replace(item, "<host>")
    return text


def masked_dsn() -> str:
    return mask(os.environ.get(DSN_ENV) or "")


def write(name: str, body: str) -> str:
    os.makedirs(EVIDENCE, exist_ok=True)
    path = os.path.join(EVIDENCE, name)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(mask(body))
    return path


def run_stream(argv: list[str], env_extra: dict) -> tuple[int, str]:
    env = dict(os.environ, **env_extra)
    completed = subprocess.run(
        [sys.executable, *argv],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return completed.returncode, completed.stdout


def server_facts(dsn: str) -> dict:
    engine = create_engine(dsn, future=True)
    try:
        with engine.begin() as conn:
            version = conn.execute(text("select version()")).scalar()
            ext = conn.execute(
                text("select extversion from pg_extension where extname = 'vector'")
            ).scalar()
    finally:
        engine.dispose()
    return {"version": version, "pgvector": ext, "dialect": engine.dialect.name}


def alembic_roundtrip(dsn: str) -> tuple[int, str]:
    """Run upgrade head -> downgrade base -> upgrade head inside one schema."""
    schema = "t_mig_" + uuid.uuid4().hex[:12]
    admin = create_engine(dsn, future=True)
    with admin.begin() as conn:
        conn.execute(text('CREATE SCHEMA "%s"' % schema))
    base, _, query = dsn.partition("?")
    scoped = base + "?options=" + quote(f"-csearch_path={schema}", safe="")
    if query:
        scoped += "&" + query
    env = {"AUDIT_DATABASE_URL": scoped}

    def step(action: str, revision: str) -> tuple[int, str]:
        code, out = run_stream(["-m", "alembic", action, revision], env)
        return code, out

    up1_code, up1 = step("upgrade", "head")
    down_code, down = step("downgrade", "base")
    up2_code, up2 = step("upgrade", "head")
    with admin.begin() as conn:
        tables = conn.execute(
            text(
                "select table_name from information_schema.tables"
                " where table_schema = :s order by table_name"
            ),
            {"s": schema},
        ).fetchall()
    with admin.begin() as conn:
        conn.execute(text('DROP SCHEMA "%s" CASCADE' % schema))
    admin.dispose()

    body = [
        "# Alembic round trip on PostgreSQL: upgrade head -> downgrade base -> upgrade head.",
        "# AUDIT_DATABASE_URL is supplied by this script; the password and address are masked.",
        "# A throw-away schema is used and dropped afterwards.",
        "",
        f"target_platform={platform.system()} / Python {platform.python_version()}",
        "",
        f"upgrade_1_exit={up1_code}",
        up1.rstrip(),
        "",
        f"downgrade_exit={down_code}",
        down.rstrip(),
        "",
        f"upgrade_2_exit={up2_code}",
        up2.rstrip(),
        "",
        f"tables_after_second_upgrade={[row[0] for row in tables]}",
        "",
    ]
    code = max(up1_code, down_code, up2_code)
    return code, "\n".join(body) + "\n"


def main() -> int:
    dsn = os.environ.get(DSN_ENV)
    if not dsn:
        print(f"{DSN_ENV} is not set; nothing to record", file=sys.stderr)
        return 2

    facts = server_facts(dsn)

    # 1) Alembic round trip --------------------------------------------------
    code, alembic_body = alembic_roundtrip(dsn)
    header = [
        f"select_version -> {facts['version']}",
        f"pgvector_extversion -> {facts['pgvector']}",
        f"sqlalchemy_dialect -> {facts['dialect']}",
        "",
    ]
    write("alembic-roundtrip-pg16.log", "\n".join(header) + alembic_body)

    # 2) Full pytest against PostgreSQL -------------------------------------
    pytest_code, pytest_out = run_stream(
        ["-m", "pytest", "-v", "-p", "no:cacheprovider"], {DSN_ENV: dsn}
    )
    import pytest as _pytest
    import sqlalchemy as _sa

    pytest_body = "\n".join(
        [
            pytest_out.rstrip(),
            "",
            f"EXIT_CODE={pytest_code}",
            "COMMAND=python -m pytest -v",
            f"DSN={masked_dsn()}",
            (
                "PLATFORM="
                f"{platform.system()} {platform.release()} / Python {platform.python_version()} "
                f"/ pytest {_pytest.__version__} / SQLAlchemy {_sa.__version__}"
            ),
            f"SERVER={facts['version']}",
            f"PGVECTOR={facts['pgvector']}",
        ]
    )
    write("pytest-pg16.log", pytest_body + "\n")

    # 3) Acceptance criteria end to end on PostgreSQL -----------------------
    demo_code, _demo_out = run_stream(
        [
            os.path.join("scripts", "demo_acs.py"),
            "--dsn",
            dsn,
            "--out",
            os.path.join("docs", "evidence", "ac-states-pg16.log"),
            "--ac3-log",
            os.path.join("docs", "evidence", "ac3-two-process-pg16.log"),
        ],
        {},
    )

    # 4) Repeat the concurrency file once more, logging the raw result ------
    repeat_code, repeat_out = run_stream(
        ["-m", "pytest", "tests/test_ac3_single_instance.py", "-q", "-p", "no:cacheprovider"],
        {DSN_ENV: dsn},
    )
    write(
        "ac-measurements-pg16.log",
        "\n".join(
            [
                "# Concurrency suite on PostgreSQL 16.",
                "# Command: python -m pytest tests/test_ac3_single_instance.py -q",
                f"exit_code={repeat_code}",
                repeat_out.rstrip(),
                "",
            ]
        )
        + "\n",
    )

    # 5) Head-guard proof: migration-installed trigger on a real PG server ----
    guard_code, _guard_out = run_stream(
        [os.path.join("scripts", "demo_head_guard.py"), "--out",
         os.path.join("docs", "evidence", "head-guard-pg16.log")],
        {},
    )

    summary = {
        "alembic_exit": code,
        "pytest_exit": pytest_code,
        "demo_acs_exit": demo_code,
        "ac3_repeat_exit": repeat_code,
        "head_guard_exit": guard_code,
        "server": facts["version"],
        "pgvector": facts["pgvector"],
    }
    print(json.dumps(summary, indent=2))
    return 0 if all(v == 0 for k, v in summary.items() if k.endswith("exit")) else 1


if __name__ == "__main__":
    raise SystemExit(main())