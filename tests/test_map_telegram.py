import time

from fastapi import FastAPI
from fastapi.testclient import TestClient

from web.map_telegram import check_session, private_router


def test_private_flow(monkeypatch):
    updates = []

    def call(method, data=None):
        if method == "getUpdates":
            return list(updates)
        if method == "getMe":
            return {"username": "demo_bot", "is_bot": True}
        return {}

    monkeypatch.setenv("TELEGRAM_LOCATION_SHARING_ENABLED", "true")
    app = FastAPI()
    app.include_router(private_router(call))
    app.dependency_overrides[check_session] = lambda: "one"
    client = TestClient(app)

    def post(action):
        return client.post("/telegram/private/" + action)

    def send(sender, **fields):
        updates.append(
            {
                "update_id": len(updates) + 1,
                "message": {
                    "chat": {"id": sender, "type": "private"},
                    "from": {"id": sender},
                    "date": int(time.time()) + 1,
                    **fields,
                },
            }
        )
        return post("refresh").json()

    token = post("start").json()["url"].split("=")[1]
    assert send(100, text="/start wrong")["stage"] == "waiting"
    assert send(100, text="/start " + token)["stage"] == "confirm"
    app.dependency_overrides[check_session] = lambda: "two"
    assert post("confirm").status_code == 409
    app.dependency_overrides[check_session] = lambda: "one"
    assert post("confirm").json()["stage"] == "linked"
    point = {"latitude": 0, "longitude": 0}
    assert "reading" not in send(100, location=point)
    assert post("location").json()["stage"] == "location"
    assert "reading" not in send(101, location=point)
    assert "reading" not in send(100, location=point, forward_origin={"type": "user"})
    assert send(100, location=point)["reading"]["latitude"] == 0
    assert "reading" not in post("refresh").json()
    assert send(100, text="/revoke")["stage"] == "disconnected"
    post("start")
    assert send(100, text="/start " + token)["stage"] == "waiting"
    assert post("unlink").json()["stage"] == "disconnected"
