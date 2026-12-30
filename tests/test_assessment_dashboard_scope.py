"""Regression tests for the selected assessment and unverified findings."""
import asyncio
import sqlite3
from types import SimpleNamespace

from core.database import Database


def test_counts_are_isolated_by_assessment():
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("""CREATE TABLE findings (
            id, title, severity, cvss_score, verified, lifecycle_status,
            verification_status, remediation_status, poc_verification_state, scan_id
        )""")
        conn.executemany("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?)", [
            (1, "one", "MEDIUM", 5, 0, "NEW", None, "OPEN", None, "a"),
            (2, "two", "HIGH", 8, 0, "FALSE_POSITIVE", None, "OPEN", None, "a"),
            (3, "three", "CRITICAL", 9, 1, "CONFIRMED", None, "OPEN", "PoC VERIFIED", "b"),
        ])
        db = SimpleNamespace(get_connection=lambda: conn)
        counts = Database.get_finding_metrics(db, scan_id="a")
        assert counts["total_findings"] == 2
        assert counts["open_vulnerabilities"] == counts["false_positives"] == 1
        assert counts["critical_findings"] == counts["poc_verified"] == 0
        for key in ("severity_distribution", "status_distribution"):
            assert sum(row["count"] for row in counts[key]) == 2
        assert Database.get_finding_metrics(db, scan_id="missing")["total_findings"] == 0
        assert Database.get_finding_metrics(db)["total_findings"] == 3
    finally:
        conn.close()


def test_metrics_endpoint_forwards_scope(monkeypatch):
    from web import server

    monkeypatch.setattr(server.db, "get_finding_metrics", lambda scan_id=None: {"scope": scan_id})
    assert asyncio.run(server.get_findings_metrics(scan_id="a")) == {"scope": "a"}
    assert asyncio.run(server.get_findings_metrics()) == {"scope": None}
