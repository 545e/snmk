"""
Pytest root configuration and environment shims for SNMK.
Provides backward-compatibility shims for Python 3.10 and earlier runtimes.
"""

import datetime
import os
import sys
import tempfile
from pathlib import Path

# Must run before any test module imports core.database. Never allow test
# fixtures to populate a developer or production assessment database.
_test_database_directory = tempfile.TemporaryDirectory(
    prefix="snmk-pytest-", ignore_cleanup_errors=True
)
os.environ["SNMK_DB_PATH"] = str(Path(_test_database_directory.name) / "test.sqlite3")


# Python 3.10 backwards compatibility shim: datetime.timezone.utc was added in Python 3.11
if not hasattr(datetime, "UTC"):
    setattr(datetime, "UTC", datetime.timezone.utc)
    if "datetime" in sys.modules:
        sys.modules["datetime"].UTC = datetime.timezone.utc
