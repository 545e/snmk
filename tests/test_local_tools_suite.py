"""Synthetic & edge-case tests for SNMK Offline Defensive Local Tools."""
from __future__ import annotations

import json

from core.local_tools import (
    LOCAL_TOOLS_CATALOG,
    analyze_security_logs,
    organize_threat_intel_reports,
    redact_secrets,
    review_cloud_config,
)


def test_catalog_contains_all_seven_offline_tools():
    ids = {t["id"] for t in LOCAL_TOOLS_CATALOG}
    assert ids == {
        "security_headers",
        "file_forensics",
        "log_analyzer",
        "cloud_config_review",
        "threat_intel_viewer",
        "ip_info_viewer",
        "local_ai_assistant",
    }
    assert all(t["offline"] is True and t["requires_api_key"] is False for t in LOCAL_TOOLS_CATALOG)


def test_log_analyzer_empty_and_synthetic():
    empty = analyze_security_logs("")
    assert empty["empty"] is True and empty["status"] == "UNKNOWN"

    raw = "\n".join([
        "2027-01-02 ERROR login failed password=SUPER_SECRET_PW",
        "2027-01-02 WARN HTTP 500 upstream error",
        "2027-01-02 WARN HTTP 429 rate limit exceeded",
    ])
    res = analyze_security_logs(raw)
    assert res["empty"] is False
    assert res["auth_failures"] == 1
    assert res["http_status_counts"]["500"] == 1
    assert res["http_status_counts"]["429"] == 1
    assert res["redacted_count"] >= 1
    assert "SUPER_SECRET_PW" not in json.dumps(res)


def test_cloud_config_review_redacts_secrets_and_handles_malformed_json():
    assert review_cloud_config("")["empty"] is True

    malformed = '{ "Statement": [{"Action": "*"}], "aws_secret_access_key": "AKIA_FAKE_SECRET" '
    res_bad = review_cloud_config(malformed)
    assert res_bad["valid_json"] is False
    assert res_bad["status"] == "PARTIAL_TEXT_ANALYSIS"
    assert res_bad["redacted_count"] >= 1
    assert "AKIA_FAKE_SECRET" not in json.dumps(res_bad)

    good = json.dumps({
        "arn": "arn:aws:s3:::demo",
        "public": True,
        "encrypted": False,
        "ingress": "0.0.0.0/0",
        "api_key": "FAKE_KEY_999",
    })
    res_ok = review_cloud_config(good)
    assert res_ok["cloud_provider"] == "aws"
    assert res_ok["valid_json"] is True
    assert "FAKE_KEY_999" not in json.dumps(res_ok)
    titles = " ".join(f["title"] for f in res_ok["findings"])
    assert "0.0.0.0/0" in titles
    assert "public" in titles.lower()
    assert "encryption" in titles.lower()


def test_redact_secrets_handles_pem_private_key():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
    out, cnt = redact_secrets(pem)
    assert cnt == 1
    assert "MIIEpAIBAAKCAQEA" not in out
    assert "[REDACTED_PRIVATE_KEY]" in out


def test_threat_intel_viewer_empty_and_normalization():
    assert organize_threat_intel_reports([])["empty"] is True
    res = organize_threat_intel_reports([
        {"indicator": "198.51.100.10", "source": "OfflineExport", "date": "2027-01-01", "confidence": "HIGH", "verdict": "suspicious", "notes": "token=MY_SECRET"},
        {"indicator": "203.0.113.5", "source": "InternalNote", "date": "2027-01-02", "confidence": "bogus", "verdict": "unknown"},
    ])
    assert res["total"] == 2
    assert res["reports"][0]["indicator"] == "203.0.113.5"
    assert res["reports"][0]["confidence"] == "unknown"
    assert "MY_SECRET" not in json.dumps(res)
