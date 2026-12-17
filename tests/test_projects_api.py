"""VAPT project CRUD API tests (isolated test database from conftest)."""
import uuid

from fastapi.testclient import TestClient

from web.server import app

client = TestClient(app)


def _create(**overrides):
    payload = {
        "workspace_id": "ws_default",
        "name": f"Project {uuid.uuid4().hex[:8]}",
        "target_scope": "app.example.test",
        "client_name": "Example Client",
        "assessment_type": "External VAPT",
        "status": "PLANNING",
        "start_date": "2026-12-01",
        "end_date": "2026-12-20",
        "owner": "Priya",
        "business_criticality": "CRITICAL",
        "team": ["priya", "arun"],
    }
    payload.update(overrides)
    return client.post("/api/v1/projects", json=payload)


def _cleanup(project_id):
    client.delete(f"/api/v1/projects/{project_id}")


def test_create_project_with_vapt_fields():
    resp = _create()
    assert resp.status_code == 200
    project = resp.json()["data"]["project"]
    try:
        assert project["status"] == "PLANNING"
        assert project["client_name"] == "Example Client"
        assert project["team"] == ["priya", "arun"]
        # Regression: target_scope used to be dropped because Project has no such field.
        assert project["authorized_domains"] == ["app.example.test"]
    finally:
        _cleanup(project["id"])


def test_create_without_scope_has_empty_domains():
    resp = _create(target_scope=None)
    project = resp.json()["data"]["project"]
    try:
        assert project["authorized_domains"] == []
    finally:
        _cleanup(project["id"])


def test_list_get_patch_delete_flow():
    project = _create().json()["data"]["project"]
    pid = project["id"]

    listing = client.get("/api/v1/projects").json()["data"]
    assert any(p["id"] == pid for p in listing)

    got = client.get(f"/api/v1/projects/{pid}")
    assert got.status_code == 200
    assert got.json()["data"]["team"] == ["priya", "arun"]

    patched = client.patch(f"/api/v1/projects/{pid}", json={
        "status": "IN_PROGRESS", "progress": 40, "phase": "testing"})
    assert patched.status_code == 200
    data = patched.json()["data"]
    assert (data["status"], data["progress"], data["phase"]) == ("IN_PROGRESS", 40, "testing")

    deleted = client.delete(f"/api/v1/projects/{pid}")
    assert deleted.status_code == 200
    missing = client.get(f"/api/v1/projects/{pid}")
    assert missing.status_code == 404
    update_missing = client.patch(f"/api/v1/projects/{pid}", json={"status": "Completed"})
    assert update_missing.status_code == 404
    repeated = client.delete(f"/api/v1/projects/{pid}")
    assert repeated.status_code == 404
    assert all(p["id"] != pid for p in client.get("/api/v1/projects").json()["data"])


def test_patch_validates_progress_range():
    project = _create().json()["data"]["project"]
    try:
        assert client.patch(f"/api/v1/projects/{project['id']}", json={"progress": 150}).status_code == 422
    finally:
        _cleanup(project["id"])


def test_get_unknown_project_is_404():
    assert client.get("/api/v1/projects/proj_does_not_exist").status_code == 404
