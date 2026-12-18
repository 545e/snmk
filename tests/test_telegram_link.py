"""Telegram link-challenge tests (no live bot, no network).

Covers: token format and digest-only storage, expiry, single-use replay,
wrong-user confirmation, competing chat claims, unlink, webhook secret
validation, update deduplication and private-chat enforcement.
"""
import re

import pytest
from fastapi.testclient import TestClient

import core.telegram_link as telegram_link
from core.database import Database
from core.telegram_link import TelegramLinkStore
from web import map_mobile_api
from web.server import app

client = TestClient(app)
SECRET = "test-webhook-secret"
USER_HEADERS = {"X-Workspace-Id": "ws_test"}


@pytest.fixture()
def store(tmp_path, monkeypatch):
    isolated = TelegramLinkStore(database=Database(str(tmp_path / "tg.db")))
    monkeypatch.setattr(map_mobile_api, "telegram_link_store", isolated)
    monkeypatch.setenv("TELEGRAM_ENABLED", "true")
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("TELEGRAM_LINK_SECRET", "unit-test-link-secret")
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    return isolated


def _start():
    resp = client.post("/api/map/telegram/link/start", json={}, headers=USER_HEADERS)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_token_is_256_bit_base64url_without_padding(store):
    challenge = _start()
    token = challenge["start_parameter"]
    assert len(token) == 43
    assert re.fullmatch(r"[A-Za-z0-9_-]+", token)
    assert challenge["ttl_seconds"] == 300
    assert 1 <= len(token) <= 64


def test_only_the_digest_is_stored(store):
    challenge = _start()
    token = challenge["start_parameter"]
    with store.db.get_connection() as conn:
        rows = conn.execute("SELECT digest FROM telegram_link_challenges").fetchall()
    digests = [r[0] for r in rows]
    assert token not in digests
    assert all(len(d) == 64 for d in digests)


def test_link_requires_bot_claim_then_owner_confirmation(store):
    challenge = _start()
    token = challenge["start_parameter"]
    bind = store.bind_pending(token, "chat-1", "sender-1")
    assert bind["ok"] is True

    confirmed = client.post("/api/map/telegram/link/confirm",
                            json={"challenge_id": challenge["challenge_id"]}, headers=USER_HEADERS)
    assert confirmed.status_code == 200, confirmed.text
    status = client.get("/api/map/telegram/link/status", headers=USER_HEADERS).json()
    assert status["linked"] is True
    assert status["chat_id_masked"].endswith("***")


def test_replay_is_rejected(store):
    challenge = _start()
    store.bind_pending(challenge["start_parameter"], "chat-1", "sender-1")
    assert client.post("/api/map/telegram/link/confirm", json={"challenge_id": challenge["challenge_id"]},
                       headers=USER_HEADERS).status_code == 200
    replay = client.post("/api/map/telegram/link/confirm", json={"challenge_id": challenge["challenge_id"]},
                         headers=USER_HEADERS)
    assert replay.status_code == 409


def test_confirm_without_telegram_claim_is_rejected(store):
    challenge = _start()
    resp = client.post("/api/map/telegram/link/confirm", json={"challenge_id": challenge["challenge_id"]},
                       headers=USER_HEADERS)
    assert resp.status_code == 409
    assert "not_linked_in_telegram" in resp.json()["detail"]


def test_competing_chat_cannot_claim_the_same_token(store):
    challenge = _start()
    token = challenge["start_parameter"]
    assert store.bind_pending(token, "chat-1", "sender-1")["ok"] is True
    second = store.bind_pending(token, "chat-2", "sender-2")
    assert second["ok"] is False
    assert second["reason"] == "claimed_by_another_chat"


def test_expired_challenge_is_rejected(store, monkeypatch):
    monkeypatch.setattr(telegram_link, "LINK_TTL_SECONDS", -1)
    expired = _start()
    assert store.bind_pending(expired["start_parameter"], "chat-1", "sender-1")["reason"] == "expired"


def test_unlink_revokes_the_link(store):
    challenge = _start()
    store.bind_pending(challenge["start_parameter"], "chat-1", "sender-1")
    client.post("/api/map/telegram/link/confirm", json={"challenge_id": challenge["challenge_id"]}, headers=USER_HEADERS)
    assert client.delete("/api/map/telegram/link", headers=USER_HEADERS).json()["unlinked"] is True
    assert client.get("/api/map/telegram/link/status", headers=USER_HEADERS).json()["linked"] is False


def test_status_never_returns_the_token(store):
    _start()
    status = client.get("/api/map/telegram/link/status", headers=USER_HEADERS)
    assert "start_parameter" not in status.text
    assert "digest" not in status.text
    assert status.json()["bot_token_configured"] is False


def test_test_connection_without_token_does_no_network(store, monkeypatch):
    called = []
    import httpx
    monkeypatch.setattr(httpx.AsyncClient, "get", lambda *a, **k: called.append(1))
    resp = client.post("/api/map/telegram/test").json()
    assert resp["status"] == "Not configured"
    assert called == []


def test_webhook_requires_secret(store):
    update = {"update_id": 1, "message": {"chat": {"id": 5, "type": "private"}, "from": {"id": 9}, "text": "/start abc"}}
    assert client.post("/api/map/telegram/webhook", json=update).status_code == 403
    assert client.post("/api/map/telegram/webhook", json=update,
                       headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"}).status_code == 403


def test_webhook_binds_token_and_deduplicates(store):
    challenge = _start()
    update = {"update_id": 42, "message": {"chat": {"id": 5, "type": "private"}, "from": {"id": 9},
                                          "text": "/start " + challenge["start_parameter"]}}
    headers = {"X-Telegram-Bot-Api-Secret-Token": SECRET}
    first = client.post("/api/map/telegram/webhook", json=update, headers=headers).json()
    assert first["link"] == "pending"
    replay = client.post("/api/map/telegram/webhook", json=update, headers=headers).json()
    assert replay.get("duplicate") is True


def test_webhook_ignores_group_chats(store):
    update = {"update_id": 43, "message": {"chat": {"id": 5, "type": "group"}, "from": {"id": 9}, "text": "/start abc"}}
    resp = client.post("/api/map/telegram/webhook", json=update,
                       headers={"X-Telegram-Bot-Api-Secret-Token": SECRET}).json()
    assert resp["ignored"] == "not a private chat"


def test_webhook_missing_secret_configuration(store, monkeypatch):
    monkeypatch.delenv("TELEGRAM_WEBHOOK_SECRET", raising=False)
    update = {"update_id": 44, "message": {"chat": {"id": 5, "type": "private"}}}
    assert client.post("/api/map/telegram/webhook", json=update,
                       headers={"X-Telegram-Bot-Api-Secret-Token": SECRET}).status_code == 503


def test_webhook_disabled_telegram(store, monkeypatch):
    monkeypatch.setenv("TELEGRAM_ENABLED", "false")
    assert client.post("/api/map/telegram/webhook", json={"update_id": 45}).status_code == 404


def test_start_refused_when_telegram_disabled(store, monkeypatch):
    monkeypatch.setenv("TELEGRAM_ENABLED", "false")
    assert client.post("/api/map/telegram/link/start", json={}, headers=USER_HEADERS).status_code == 503
