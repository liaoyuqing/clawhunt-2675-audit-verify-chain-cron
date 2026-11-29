"""Single place where configuration is read from the environment.

The platform convention is that configuration and keys come only from
environment variables. Nothing here hard-codes a credential, and every value
has an explicit source. Non-secret operational tunables (lease TTL, run time,
report window) do have documented defaults because a scheduler must be able to
start unattended; a secret or a connection string never does.

Production guard: when AUDIT_ENV is "production", a missing AUDIT_DATABASE_URL
is a startup error instead of a silent fall-back to a local SQLite file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Mapping

LOCAL_SQLITE_DSN = "sqlite+pysqlite:///./audit_verify.db"

ENV_DATABASE_URL = "AUDIT_DATABASE_URL"
ENV_ORGS = "AUDIT_VERIFY_ORGS"
ENV_LEASE_HOLDER = "AUDIT_LEASE_HOLDER"
ENV_LEASE_TTL = "AUDIT_LEASE_TTL_SECONDS"
ENV_RUN_AT = "AUDIT_RUN_AT"
ENV_ENVIRONMENT = "AUDIT_ENV"
ENV_LOG_LEVEL = "AUDIT_LOG_LEVEL"

DEFAULT_LEASE_TTL_SECONDS = 900
DEFAULT_RUN_AT = "02:30"
DEFAULT_LOG_LEVEL = "INFO"


class ConfigurationError(RuntimeError):
    """Raised when the environment cannot supply a usable configuration."""


def _positive_int(raw: str | None, fallback: int, name: str) -> int:
    if raw is None or raw.strip() == "":
        return fallback
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer, got {raw!r}") from exc
    if value < 1:
        raise ConfigurationError(f"{name} must be positive, got {value}")
    return value


def _clock(raw: str | None, fallback: str) -> str:
    text = (raw or fallback).strip()
    try:
        hour_text, minute_text = text.split(":", 1)
        hour, minute = int(hour_text), int(minute_text)
    except (ValueError, AttributeError) as exc:
        raise ConfigurationError(f"{ENV_RUN_AT} must look like HH:MM, got {text!r}") from exc
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ConfigurationError(f"{ENV_RUN_AT} out of range: {text!r}")
    return f"{hour:02d}:{minute:02d}"


@dataclass(slots=True)
class Settings:
    """Resolved configuration. Construct with Settings.from_env()."""

    database_url: str
    environment: str = "development"
    org_ids: list[str] = field(default_factory=list)
    lease_ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS
    lease_holder: str | None = None
    run_at: str = DEFAULT_RUN_AT
    log_level: str = DEFAULT_LOG_LEVEL

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"production", "prod"}

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        database_url: str | None = None,
        require_dsn: bool | None = None,
    ) -> "Settings":
        env = os.environ if environ is None else environ
        explicit = database_url or None
        dsn = explicit or env.get(ENV_DATABASE_URL) or None
        prod = (env.get(ENV_ENVIRONMENT) or "development").lower() in {"production", "prod"}
        must_have = prod if require_dsn is None else require_dsn
        if dsn is None:
            if must_have:
                raise ConfigurationError(
                    f"{ENV_DATABASE_URL} is required when {ENV_ENVIRONMENT}=production"
                )
            dsn = LOCAL_SQLITE_DSN
        return cls(
            database_url=dsn,
            environment=env.get(ENV_ENVIRONMENT) or "development",
            org_ids=[item.strip() for item in (env.get(ENV_ORGS) or "").split(",") if item.strip()],
            lease_ttl_seconds=_positive_int(
                env.get(ENV_LEASE_TTL), DEFAULT_LEASE_TTL_SECONDS, ENV_LEASE_TTL
            ),
            lease_holder=(env.get(ENV_LEASE_HOLDER) or None),
            run_at=_clock(env.get(ENV_RUN_AT), DEFAULT_RUN_AT),
            log_level=(env.get(ENV_LOG_LEVEL) or DEFAULT_LOG_LEVEL).upper(),
        )
