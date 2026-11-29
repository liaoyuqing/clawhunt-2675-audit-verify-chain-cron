"""Configuration is read from the environment; the digest covers site_id."""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from audit_chain.canonical import GENESIS_PREV_HASH, record_hash
from audit_chain.settings import (
    DEFAULT_LEASE_TTL_SECONDS,
    ENV_DATABASE_URL,
    ENV_ENVIRONMENT,
    ConfigurationError,
    Settings,
)
from support.helpers import ORG, build_db


# --------------------------------------------------------------- settings
def test_database_url_comes_from_the_environment() -> None:
    settings = Settings.from_env(
        {ENV_DATABASE_URL: "postgresql+psycopg://app@db.internal:5432/audit"}
    )
    assert settings.database_url.startswith("postgresql+psycopg")
    assert settings.is_production is False


def test_production_requires_an_explicit_dsn() -> None:
    with pytest.raises(ConfigurationError):
        Settings.from_env({ENV_ENVIRONMENT: "production"})
    settings = Settings.from_env(
        {ENV_ENVIRONMENT: "production", ENV_DATABASE_URL: "postgresql+psycopg://u@h/db"}
    )
    assert settings.is_production is True


def test_development_falls_back_to_a_local_file() -> None:
    settings = Settings.from_env({})
    assert settings.database_url.startswith("sqlite+pysqlite:///")


def test_lease_ttl_and_run_at_are_env_driven() -> None:
    settings = Settings.from_env(
        {"AUDIT_LEASE_TTL_SECONDS": "120", "AUDIT_RUN_AT": "3:05"}
    )
    assert settings.lease_ttl_seconds == 120
    assert settings.run_at == "03:05"
    assert Settings.from_env({}).lease_ttl_seconds == DEFAULT_LEASE_TTL_SECONDS


def test_bad_env_values_are_rejected() -> None:
    with pytest.raises(ConfigurationError):
        Settings.from_env({"AUDIT_LEASE_TTL_SECONDS": "abc"})
    with pytest.raises(ConfigurationError):
        Settings.from_env({"AUDIT_LEASE_TTL_SECONDS": "0"})
    with pytest.raises(ConfigurationError):
        Settings.from_env({"AUDIT_RUN_AT": "25:00"})


def test_org_list_comes_from_the_environment() -> None:
    settings = Settings.from_env({"AUDIT_VERIFY_ORGS": " a , b ,, "})
    assert settings.org_ids == ["a", "b"]


def test_lease_holder_comes_from_the_environment() -> None:
    assert Settings.from_env({"AUDIT_LEASE_HOLDER": "pod-7"}).lease_holder == "pod-7"
    assert Settings.from_env({}).lease_holder is None


# ------------------------------------------------------------- site_id rule
def test_site_id_is_part_of_the_digest() -> None:
    base = {
        "id": "id-1",
        "org_id": ORG,
        "site_id": "site-a",
        "seq": 1,
        "action": "member.create",
        "entity_type": "member",
        "entity_id": "m-1",
        "actor_id": "u-1",
        "payload": {"tier": "gold"},
        "created_at": datetime(2026, 5, 1, tzinfo=timezone.utc),
    }
    first = record_hash(base, GENESIS_PREV_HASH)
    moved = dict(base)
    moved["site_id"] = "site-b"
    assert record_hash(moved, GENESIS_PREV_HASH) != first

    cleared = dict(base)
    cleared["site_id"] = None
    assert record_hash(cleared, GENESIS_PREV_HASH) != first


def test_moving_a_record_between_sites_is_detected(tmp_path: Path) -> None:
    from audit_chain.db import make_engine, make_session_factory
    from audit_chain.models import AuditLog
    from audit_chain.verifier import AuditVerifier

    db = tmp_path / "site.db"
    engine, factory, records = build_db(str(db), count=5)
    engine2 = make_engine(f"sqlite+pysqlite:///{db}")
    factory2 = make_session_factory(engine2)

    outcome = AuditVerifier(factory2).verify(ORG)
    assert outcome.status == "ok"

    with factory2() as session, session.begin():
        row = session.get(AuditLog, records[2].id)
        row.site_id = "site-moved"

    after = AuditVerifier(factory2).verify(ORG)
    assert after.status == "broken"
    assert after.tampered_ids == [records[2].id]


def test_alembic_initial_revision_is_present_and_importable() -> None:
    path = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0001_initial.py"
    assert path.is_file()
    text = path.read_text(encoding="utf-8")
    assert "def upgrade()" in text and "def downgrade()" in text
    assert "audit_verify_run" in text and "audit_verify_lease" in text
    assert ENV_DATABASE_URL in (
        Path(__file__).resolve().parents[1] / "migrations" / "env.py"
    ).read_text(encoding="utf-8")
