"""Canonical serialisation and digest rules for the audit hash chain.

The chain hashes a fixed, documented set of record fields. Anything that is
expected to change after the record is written (updated_at) or that is a
lifecycle marker (deleted_at) is deliberately excluded, so a later maintenance
update does not look like tampering. Content fields are included, so editing
any of them breaks the digest. site_id is part of the digest because the
platform convention makes it a business column: moving a record to another site
is a material change and must be detectable.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any, Mapping

#: prev_hash of the very first record of an org chain.
GENESIS_PREV_HASH = "0" * 64

#: Fields covered by the digest, in canonical order. prev_hash is folded in as
#: the chain link and record_hash is the digest itself, so neither is listed.
HASHED_FIELDS = (
    "id",
    "org_id",
    "site_id",
    "seq",
    "action",
    "entity_type",
    "entity_id",
    "actor_id",
    "payload",
    "created_at",
)

_DIGEST_VERSION = "audit-chain/v1"


def _normalise_datetime(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    value = value.astimezone(timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _normalise(value: Any) -> Any:
    """Reduce a value to a JSON shape that round-trips identically everywhere."""
    if isinstance(value, datetime):
        return _normalise_datetime(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, Mapping):
        return {str(key): _normalise(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalise(item) for item in value]
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        # Floats are normalised through a fixed text form so a value read back
        # from a JSON column re-hashes to the same digest.
        return format(value, ".12g")
    return str(value)


def canonical_json(value: Any) -> str:
    """Stable JSON used for hashing (sorted keys, no whitespace, UTF-8 kept)."""
    return json.dumps(
        _normalise(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def digest_input(fields: Mapping[str, Any], prev_hash: str) -> str:
    """Build the exact byte string that gets hashed for one record."""
    body = {name: fields.get(name) for name in HASHED_FIELDS}
    return f"{_DIGEST_VERSION}|{prev_hash}|{canonical_json(body)}"


def record_hash(fields: Mapping[str, Any], prev_hash: str) -> str:
    """SHA-256 hex digest binding the record content to its predecessor."""
    return hashlib.sha256(digest_input(fields, prev_hash).encode("utf-8")).hexdigest()