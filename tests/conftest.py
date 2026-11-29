"""Pytest bootstrap: import the package from src/ without installing it, and
provide an isolated database fixture that works on SQLite and PostgreSQL alike.
"""

from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "src")
for path in (SRC, HERE):
    if path not in sys.path:
        sys.path.insert(0, path)


@pytest.fixture
def db():
    """A throw-away database for one test.

    SQLite mode -> a temporary file. PostgreSQL mode (AUDIT_TEST_DSN set) -> a
    dedicated schema, dropped when the test finishes so nothing is left behind.
    """
    from support.helpers import new_database

    handle = new_database()
    try:
        yield handle
    finally:
        handle.close()
