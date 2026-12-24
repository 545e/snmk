"""Regression guardrails ensuring core VAPT, MAP V4, API, doc, and dependency contracts remain intact."""

import json
from pathlib import Path
import re

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent


def test_required_preservation_docs_and_agents_exist():
    required = [
        "AGENTS.md",
        "config/feature_inventory.json",
        "docs/FEATURE_PRESERVATION.md",
        "docs/MAP_V4_ARCHITECTURE.md",
        "docs/UI_FEATURE_INVENTORY.md",
        "docs/API_COMPATIBILITY.md",
        "docs/REGRESSION_CHECKLIST.md",
        "docs/STARTUP_TROUBLESHOOTING.md",
        "docs/KNOWN_ISSUES.md",
    ]
    missing = [p for p in required if not (ROOT / p).is_file()]
    assert not missing, f"Missing required preservation docs: {missing}"


def test_feature_inventory_schema_and_components():
    data = json.loads((ROOT / "config" / "feature_inventory.json").read_text(encoding="utf-8"))
    features = data.get("features", [])
    assert len(features) >= 10, "feature_inventory.json must register core VAPT and MAP V4 features"
    seen_ids = set()
    for feat in features:
        for key in ("id", "display_name", "category", "route", "component", "api_contract", "required"):
            assert key in feat, f"Feature missing required field '{key}': {feat}"
        assert feat["id"] not in seen_ids, f"Duplicate feature ID: {feat['id']}"
        seen_ids.add(feat["id"])
        comp_path = feat["component"].split("#", 1)[0]
        assert (ROOT / comp_path).is_file(), f"Feature '{feat['id']}' references missing component: {comp_path}"


def test_vapt_dashboard_navigation_items_preserved():
    html = (ROOT / "web" / "static" / "index.html").read_text(encoding="utf-8")
    required_nav_ids = [
        "navItemDashboard",
        "navItemMap",
        "navItemProjects",
        "navItemAssessments",
        "navItemAssets",
        "navItemVulnerabilities",
        "navItemEvidence",
        "navItemCompare",
        "navItemPcapAnalyzer",
        "navItemTools",
        "navItemWebSecurity",
        "navItemNetworkSecurity",
        "navItemApiSecurity",
        "navItemAgents",
        "navItemMobileIntel",
        "navItemCompliance",
        "navItemAiAutomation",
        "navItemApprovals",
    ]
    missing = [nid for nid in required_nav_ids if nid not in html]
    assert not missing, f"Missing VAPT navigation IDs in index.html: {missing}"


def test_map_v4_tabs_and_controls_preserved():
    panels_js = (ROOT / "web" / "static" / "map-v4-panels.js").read_text(encoding="utf-8")
    map_js = (ROOT / "web" / "static" / "map-v4.js").read_text(encoding="utf-8")

    for tab in ("phone", "email", "location", "wifi", "shared", "network", "file", "more"):
        assert f'"{tab}"' in panels_js, f"Missing MAP V4 tab '{tab}' in map-v4-panels.js"

    for ctrl_id in ("v4ZoomIn", "v4ZoomOut", "v4Recenter", "v4MyLocation", "v4Fullscreen", "v4CopyCenter"):
        assert ctrl_id in map_js, f"Missing MAP V4 control '{ctrl_id}' in map-v4.js"


def test_backend_routers_mounted_in_server():
    server_py = (ROOT / "web" / "server.py").read_text(encoding="utf-8")
    for router_name in (
        "v4_map_router",
        "v4_case_router",
        "email_security_router",
        "forensics_router",
        "metadata_router",
        "network_router",
        "phone_router",
        "websec_router",
        "compliance_router",
    ):
        assert f"app.include_router({router_name})" in server_py, f"Router {router_name} not mounted in web/server.py"


def test_requirements_and_snyk_policy_integrity():
    reqs = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
    assert "pillow" not in reqs, "Pillow must remain removed from requirements.txt"
    assert "reportlab" not in reqs, "ReportLab must remain removed from requirements.txt"
    for pkg in ("pyvips", "typst", "pypdf", "piexif", "qrcode", "email-validator", "phonenumbers"):
        assert pkg in reqs, f"Required package '{pkg}' missing from requirements.txt"

    snyk_policy = (ROOT / ".snyk").read_text(encoding="utf-8")
    assert re.search(r"^version:\s*v\d+\.\d+\.\d+\s*$", snyk_policy, re.MULTILINE), (
        ".snyk must specify a valid 3-part semver version (e.g., version: v1.25.0)"
    )


def test_core_api_endpoints_respond_without_404_or_405():
    from web.server import app

    client = TestClient(app)
    for path in ("/api/map/config", "/api/map/health", "/api/email-security/status", "/api/email-security/providers"):
        resp = client.get(path)
        assert resp.status_code in (200, 401, 403), f"GET {path} returned {resp.status_code}"

    val_resp = client.post("/api/email-security/validate", json={"email": "invalid-email"})
    assert val_resp.status_code in (200, 401, 403), f"POST /api/email-security/validate returned {val_resp.status_code}"
    if val_resp.status_code == 200:
        assert val_resp.json().get("valid") is False

    phone_resp = client.post("/api/map/phone/validate", json={"number": "+14155552671", "region": "US"})
    assert phone_resp.status_code in (200, 401, 403), f"POST /api/map/phone/validate returned {phone_resp.status_code}"
