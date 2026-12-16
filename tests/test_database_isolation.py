"""Test-only fixtures must never point at the application SQLite database."""
import os
from pathlib import Path

from core.database import db


def test_pytest_uses_separate_temporary_database():
    database = Path(db.db_path).resolve()
    assert database == Path(os.environ['SNMK_DB_PATH']).resolve()
    assert database.name == 'test.sqlite3'
    assert database.parent.name.startswith('snmk-pytest-')
    assert database != Path(__file__).resolve().parents[1] / 'snmk_data.db'


def test_read_only_audit_matches_only_exact_fixture_signatures(tmp_path):
    import sqlite3
    from tools.audit_test_findings import audit, fixture_signatures

    path = tmp_path / "fixture.sqlite3"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE findings (id TEXT, scan_id TEXT, title TEXT, endpoint TEXT)")
        fixture = fixture_signatures()[0]
        conn.execute("INSERT INTO findings VALUES (?, ?, ?, ?)", fixture)
        conn.execute("INSERT INTO findings VALUES (?, ?, ?, ?)",
                     ("real-finding", "real-scan", fixture[2], fixture[3]))
        conn.commit()
    before = path.read_bytes()
    result = audit(path)
    assert result["confirmed_fixture_count"] == 1
    assert result["confirmed_fixtures"][0]["id"] == fixture[0]
    assert result["database_modified"] is False
    assert path.read_bytes() == before
