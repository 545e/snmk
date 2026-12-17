"""
Pytest root configuration and environment shims for SNMK.
Provides backward-compatibility shims for Python 3.10 and earlier runtimes.
"""

import datetime
import os
import sys
import tempfile
from pathlib import Path

import pytest

# Must run before any test module imports core.database. Never allow test
# fixtures to populate a developer or production assessment database.
_test_database_directory = tempfile.TemporaryDirectory(
    prefix="snmk-pytest-", ignore_cleanup_errors=True
)
_test_database_path = Path(_test_database_directory.name) / "test.sqlite3"
os.environ["SNMK_DB_PATH"] = str(_test_database_path)


@pytest.fixture(autouse=True)
def _restore_isolated_database_environment(monkeypatch):
    """Keep every test pointed at the same disposable database.

    Some tests exercise environment-loading code and temporarily modify
    ``os.environ``.  Restoring the test database path around each test keeps
    those tests from making the process-wide database singleton and the
    environment disagree about the active database.
    """
    monkeypatch.setenv("SNMK_DB_PATH", str(_test_database_path))
    yield


# Python 3.10 backwards compatibility shim: datetime.timezone.utc was added in Python 3.11
if not hasattr(datetime, "UTC"):
    setattr(datetime, "UTC", datetime.timezone.utc)
    if "datetime" in sys.modules:
        sys.modules["datetime"].UTC = datetime.timezone.utc

