"""Tests for the WAF security module: inventory, config analysis, change safety."""

import pytest
from fastapi.testclient import TestClient

from core.waf_security import (
    WafChangeRefused,
    analyze_modsecurity_config,
    get_waf_inventory,
    validate_waf_change,
)
from web.server import app

WEAK_CONFIG = """
SecRuleEngine DetectionOnly
SecRequestBodyLimit 1000
"""

STRONG_CONFIG = """
# OWASP ModSecurity Core Rule Set v4.3.0
Include /etc/modsecurity/crs-setup.conf
Include /etc/modsecurity/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
Include /etc/modsecurity/rules/REQUEST-901-INITIALIZATION.conf
SecRuleEngine On
SecAuditEngine RelevantOnly
SecRule TX:PARANOIA_LEVEL "@lt 3" "id:901400,phase:1,pass,nolog,setvar:tx.paranoia_level=3"
SecRequestBodyLimit 13107200
"""


def test_weak_config_is_flagged():
    report = analyze_modsecurity_config(WEAK_CONFIG)
    titles = [f["title"] for f in report["findings"]]
    assert any("DetectionOnly" in t for t in titles)
    assert any("CRS not detected" in t for t in titles)
    assert any("Audit logging" in t for t in titles)
    assert report["engine_mode"] == "DetectionOnly"
    assert report["summary"]["total"] >= 3


def test_disabled_engine_is_high():
    report = analyze_modsecurity_config("SecRuleEngine Off\n")
    high = [f for f in report["findings"] if f["severity"] == "HIGH"]
    assert any("disabled" in f["title"].lower() for f in high)


def test_strong_config_has_no_high_findings():
    report = analyze_modsecurity_config(STRONG_CONFIG)
    assert report["crs_detected"] is True
    assert report["paranoia_level"] == 3
    assert not [f for f in report["findings"] if f["severity"] == "HIGH"]


def test_rule_exclusions_and_thresholds_are_flagged():
    report = analyze_modsecurity_config(
        "SecRuleEngine On\ncrs-setup.conf\n"
        "SecRuleRemoveById 920350 930100\n"
        "setvar:tx.inbound_anomaly_score_threshold=50\n"
    )
    titles = [f["title"] for f in report["findings"]]
    assert any("rule exclusions" in t.lower() for t in titles)
    assert any("anomaly threshold" in t.lower() for t in titles)


def test_inventory_reports_unconfigured_providers():
    inventory = get_waf_inventory(configured_integrations=[])
    assert inventory["configured_count"] == 0
    assert "cloudflare" in inventory["unconfigured_providers"]
    assert inventory["change_policy"]["auto_apply"] is False


def test_inventory_reports_configured_status(monkeypatch):
    inventory = get_waf_inventory(configured_integrations=[
        {"display_name": "Cloudflare Zone", "provider_id": "cloudflare", "category": "waf", "status": "CONNECTED"},
        {"display_name": "ModSec Local", "provider_id": "modsecurity", "category": "waf", "status": "AUTHENTICATION_FAILED"},
    ])
    statuses = {c["provider"]: c["status"] for c in inventory["configured"]}
    assert statuses["cloudflare"] == "HEALTHY"
    assert statuses["modsecurity"] == "AUTHENTICATION FAILED"


def test_change_requires_all_safety_controls():
    with pytest.raises(WafChangeRefused):
        validate_waf_change(approved_by="lead", backup_path="", diff="d", rollback_plan="r")
    result = validate_waf_change(
        approved_by="lead", backup_path="backup.conf", diff="- old\n+ new", rollback_plan="restore backup.conf"
    )
    assert result["approved"] is True
    assert result["auto_apply"] is False


def test_waf_api_endpoints():
    client = TestClient(app)
    overview = client.get("/api/waf/overview")
    assert overview.status_code == 200
    assert "catalog" in overview.json()

    analysis = client.post("/api/waf/modsecurity/analyze", json={"config_text": WEAK_CONFIG})
    assert analysis.status_code == 200
    assert analysis.json()["engine_mode"] == "DetectionOnly"

    refused = client.post("/api/waf/change/validate", json={"approved_by": "lead"})
    assert refused.status_code == 409
