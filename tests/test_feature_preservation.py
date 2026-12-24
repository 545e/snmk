"""Regression guardrails ensuring core VAPT, MAP V4, API, doc, and dependency contracts remain intact."""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent


def test_required_preservation_docs_and_agents_exist():
    required = [
        "AGENTS.md",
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
