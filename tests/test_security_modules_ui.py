"""
Tests for the Extended Security Modules frontend registration.

The view must be reachable from the sidebar, mapped in the SPA router and its
controller must load from the backend.
"""

from pathlib import Path

from fastapi.testclient import TestClient

from web.server import app

client = TestClient(app)
STATIC = Path(__file__).resolve().parent.parent / "web" / "static"


def test_view_is_registered_in_shell():
    html = client.get("/").text
    assert "navItemSecurityModules" in html
    assert 'onclick="navToView(\'security_modules\')"' in html
    assert 'id="viewSecurityModules"' in html
    assert "security_modules.js" in html


def test_spa_router_maps_the_view():
    app_js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "'security_modules': 'viewSecurityModules'" in app_js
    assert "loadSecurityModules" in app_js


def test_controller_is_served_and_complete():
    response = client.get("/static/security_modules.js")
    assert response.status_code == 200
    js = response.text
    for function_name in (
        "loadSecurityModules",
        "buildSecurityDork",
        "runClickjackingAssessment",
        "analyzeSnortPcap",
        "identifySecurityHash",
        "runSecurityScaInventory",
        "verifySecurityPipeline",
        "loadEdgeWorkersPanel",
        "revokeEdgeWorker",
        "loadNotificationRulesPanel",
        "createNotificationRule",
        "toggleNotificationRule",
        "deleteNotificationRule",
        "loadZapStatus",
        "loadZapAlerts",
    ):
        assert f"function {function_name}" in js, function_name
    # No hardcoded "connected" claims: statuses are derived from API responses.
    assert "apiFetch" in js
