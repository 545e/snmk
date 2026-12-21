"""Check MAP through the complete SNMK application, without external lookups."""

from fastapi.testclient import TestClient

from web.server import app


def test_full_app_map_assets_and_readiness():
    client = TestClient(app)
    health = client.get("/health/ready")
    assert health.status_code == 200
    assert health.json()["readiness"] is True
    page = client.get("/")
    assert page.status_code == 200
    assert 'id="viewMap"' in page.text
    assert "map.js" in page.text
    for filename in ("map.js", "map-basemap.js", "map-world.svg", "map-workspace.js", "map-workspace.css", "map-privacy.webp"):
        asset = client.get("/static/" + filename)
        assert asset.status_code == 200, filename
        assert asset.content
        assert "text/html" not in asset.headers["content-type"]
    for action in ("mobile", "email"):
        result = client.post(
            "/api/phone/workspace/" + action, json={}, headers={"X-SNMK-Map": "1"}
        )
        assert result.status_code in (401, 403, 422), action


def test_map_email_compatibility(monkeypatch):
    from web import map_workspace

    monkeypatch.setattr("core.app_security.is_auth_required", lambda: False)
    monkeypatch.setattr(map_workspace, "_windows", {})
    client = TestClient(app)
    legacy = "/api/map/email/validate"
    current = "/api/phone/workspace/email"
    headers = {"X-SNMK-Map": "1"}
    body = {"address": "placeholder@example.com"}
    assert client.post(legacy, json=body).status_code == 403
    for path, key in [(legacy, "email"), (legacy, "address"), (current, "address")]:
        result = client.post(path, headers=headers, json={key: body["address"]})
        assert result.status_code == 200
        assert result.json()["domain"] == "example.com"
        assert "placeholder" not in result.text
        assert "no-store" in result.headers["cache-control"]
    assert client.post(legacy, headers=headers, json={"email": "invalid"}).status_code == 422
    assert len(map_workspace._windows) == 1
