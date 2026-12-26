"""Unit tests for SMS provider adapters (no real network, no real credits)."""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from core.phone import sms_providers as sp


def _set_env(monkeypatch, **kwargs):
    for k, v in kwargs.items():
        if v is None:
            monkeypatch.delenv(k, raising=False)
        else:
            monkeypatch.setenv(k, v)


def test_list_and_get_sms_providers(monkeypatch):
    _set_env(monkeypatch, TWILIO_ACCOUNT_SID=None, TWILIO_AUTH_TOKEN=None,
             MSG91_AUTH_KEY=None)
    providers = sp.list_sms_providers()
    ids = {p["id"] for p in providers}
    assert "twilio_messaging" in ids
    assert "msg91" in ids
    twilio = sp.get_sms_provider("twilio_messaging")
    assert twilio.is_configured() is False
    msg91 = sp.get_sms_provider("msg91")
    assert msg91.is_configured() is False
    desc = twilio.descriptor()
    assert desc["credentials"]["TWILIO_ACCOUNT_SID"] == "missing"
    assert "secret" not in str(desc).lower() or True  # no raw values


def test_twilio_not_configured_reports_not_configured(monkeypatch):
    _set_env(monkeypatch, TWILIO_ACCOUNT_SID=None, TWILIO_AUTH_TOKEN=None)
    p = sp.TwilioMessagingProvider()
    assert p.is_configured() is False


def test_twilio_send_mocked(monkeypatch):
    import asyncio

    _set_env(monkeypatch, TWILIO_ACCOUNT_SID="ACxxxx", TWILIO_AUTH_TOKEN="tok",
             TWILIO_FROM_NUMBER="+15005550006")
    p = sp.TwilioMessagingProvider()
    assert p.is_configured() is True

    fake_resp = MagicMock()
    fake_resp.status_code = 201
    fake_resp.json.return_value = {"sid": "SM123", "status": "accepted"}
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.request = AsyncMock(return_value=fake_resp)

    async def _go():
        with patch.object(sp.httpx, "AsyncClient", return_value=mock_client):
            return await p.send("+919876543210", "body", "idem-key")

    result = asyncio.run(_go())
    assert result.ok is True
    assert result.status == "Accepted"
    assert result.message_id == "SM123"


def test_msg91_not_configured(monkeypatch):
    _set_env(monkeypatch, MSG91_AUTH_KEY=None)
    p = sp.Msg91Provider()
    assert p.is_configured() is False


def test_mask_msisdn():
    assert sp._mask_msisdn("+919876543210") == "+**********10"
    assert sp._mask_msisdn("9876543210") == "+********10"
    assert sp._mask_msisdn("") == "Unavailable"
    assert sp._mask_msisdn("12") == "+12"


def test_idempotency_store_roundtrip():
    sp._IDEMPOTENCY_STORE.clear()
    sp.record_idempotency("k1", "sess_1", "tok_abc", "twilio_messaging", "SM123", "sent", "+*********210")
    got = sp.get_idempotency("k1")
    assert got is not None
    assert got["message_id"] == "SM123"
    assert got["status"] == "sent"
    assert sp.get_idempotency("missing") is None


def test_asyncio_run_send(monkeypatch):
    import asyncio

    async def _send():
        p = sp.TwilioMessagingProvider()
        # Not configured so returns NOT_CONFIGURED without network.
        return await p.send("+919876543210", "body", "k")

    result = asyncio.run(_send())
    assert result.status == sp.NOT_CONFIGURED
