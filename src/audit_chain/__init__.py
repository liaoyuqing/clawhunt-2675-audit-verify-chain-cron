"""Audit hash chain: append path, verification command, daily job and alerting.

Only fictional test data is used by the bundled fixtures and tests.
"""

from audit_chain.canonical import GENESIS_PREV_HASH, canonical_json, record_hash
from audit_chain.chain import AuditChain
from audit_chain.verifier import AuditVerifier, VerifyOutcome, verify_records

__all__ = [
    "GENESIS_PREV_HASH",
    "canonical_json",
    "record_hash",
    "AuditChain",
    "AuditVerifier",
    "VerifyOutcome",
    "verify_records",
]

__version__ = "0.1.0"
