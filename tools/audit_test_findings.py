"""Read-only audit of known synthetic finding fixtures in an SNMK SQLite DB."""
import argparse
import json
import os
import sqlite3
from pathlib import Path


def fixture_signatures():
    rows = [
        (f"FIND-CI-SEED-HIGH-{i:03d}", "scan-ci-seed",
         f"CI seed high finding {i}", f"/api/ci-seed/{i}")
        for i in range(4)
    ]
    return rows + [
        ("FIND-TRANS-TEST-001", "scan-test-transition",
         "Test Status Transition Injection", "/api/v1/test_transition"),
        ("FIND-TRANS-TEST-002", "scan-test-invalid",
         "Test Invalid Transition", "/api/v1/test_invalid"),
        ("FIND-FP-TEST-001", "scan-test-fp", "Test Potential False Alarm", "/healthz"),
        ("FIND-API-TRANS-001", "scan-api-transition", "Test API Transition", "/test"),
        ("FIND-API-FP-001", "scan-api-fp", "Test API FP", "/test-fp"),
    ]


def audit(path, scan_id=None):
    with sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True) as conn:
        conn.row_factory = sqlite3.Row
        matches = []
        for signature in fixture_signatures():
            row = conn.execute(
                "SELECT id, scan_id, title, endpoint FROM findings "
                "WHERE id=? AND scan_id=? AND title=? AND endpoint=?", signature
            ).fetchone()
            if row is not None:
                matches.append(dict(row))
        scan = None
        if scan_id:
            row = conn.execute(
                "SELECT id, status, progress_percent, current_phase FROM scans WHERE id=?",
                (scan_id,),
            ).fetchone()
            scan = dict(row) if row else None
        return {"confirmed_fixture_count": len(matches), "confirmed_fixtures": matches,
                "requested_assessment": scan, "database_modified": False}


def main():
    root = Path(__file__).resolve().parents[1]
    default = root / "snmk_data.db"
    if not default.exists() and (root / "swa_data.db").exists():
        default = root / "swa_data.db"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default=os.getenv("SNMK_DB_PATH", os.getenv("SWA_DB_PATH", str(default))))
    parser.add_argument("--scan-id", help="Optional assessment identifier")
    args = parser.parse_args()
    print(json.dumps(audit(args.database, args.scan_id), indent=2))


if __name__ == "__main__":
    main()
