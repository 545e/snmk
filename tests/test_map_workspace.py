"""Offline integration checks for SNMK MAP."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from web import map_workspace as mw
from web.phone_api import router


@pytest.fixture()
def client(monkeypatch):
    app = FastAPI()
    app.include_router(router)
    monkeypatch.setattr("core.app_security.is_auth_required", lambda: False)
    with mw._guard:
        mw._windows.clear()
    with TestClient(app, headers={"X-SNMK-Map": "1"}) as c:
        yield c


ROOT = "/api/phone/workspace/"


@pytest.mark.parametrize("failure", ["transport", "malformed", "missing"])
def test_bot_failure_redacts_token_and_closes_connection(monkeypatch, failure):
    import http.client
    import traceback
    from unittest.mock import Mock

    token = "12345:dummy_private_value"
    monkeypatch.setenv("TELEGRAM_ENABLED", "true")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", token)
    monkeypatch.setattr("core.app_security.is_auth_required", lambda: True)
    connection = Mock()
    monkeypatch.setattr(http.client, "HTTPSConnection", Mock(return_value=connection))
    if failure == "transport":
        connection.request.side_effect = OSError("/bot" + token + "/getMe")
    else:
        connection.getresponse.return_value.read.return_value = (
            b"{}" if failure == "missing" else token.encode()
        )
    with pytest.raises(mw.HTTPException) as caught:
        mw._bot_call("getMe")
    assert caught.value.status_code == 502
    assert token not in "".join(traceback.format_exception(caught.value))
    connection.close.assert_called_once_with()


@pytest.mark.parametrize("number", ["9876543210", "+91 98765 43210"])
def test_phone(client, number):
    response = client.post(ROOT + "mobile", json={"number": number, "region": "IN"})
    assert response.status_code == 200, response.text
    assert "no-store" in response.headers["Cache-Control"]
    data = response.json()
    assert data["country"] == "India" and data["status"] == "Valid format"
    assert number not in response.text and "latitude" not in data


@pytest.mark.parametrize("value", ["", "0911\n", "bad123", "1" * 41])
def test_bad_phone(client, value):
    assert (
        client.post(ROOT + "mobile", json={"number": value, "region": "IN"}).status_code
        == 422
    )


def test_email(client):
    r = client.post(ROOT + "email", json={"address": "One+tag@BÜCHER.de"})
    assert r.status_code == 200 and r.json()["ascii"] == "xn--bcher-kva.de"
    assert "One" not in r.text
    assert (
        client.post(
            ROOT + "email", json={"address": "a@site.org", "region": "IN"}
        ).status_code
        == 422
    )


@pytest.mark.parametrize(
    "value", ["a@b", "abc", "a@site.org,b@site.org", "a@site.org\r\nbcc:"]
)
def test_email_invalid(client, value):
    assert client.post(ROOT + "email", json={"address": value}).status_code == 422


def test_public(client, monkeypatch):
    async def data(url, params):
        return {"search": [{"id": "Q123", "label": "Example"}, {"id": "bad"}]}

    monkeypatch.setattr(mw, "public_json", data)
    monkeypatch.setenv("WIKIDATA_ENABLED", "true")
    assert (
        len(
            client.post(
                ROOT + "public", json={"query": "Example", "source": "wikidata"}
            ).json()["results"]
        )
        == 1
    )
    assert (
        client.post(
            ROOT + "public", json={"query": "a@b.org", "source": "wikidata"}
        ).status_code
        == 422
    )


def test_catalogue(client, monkeypatch):
    async def data(url, params):
        assert not params
        return [
            {"Title": "Example", "DataClasses": ["Phone numbers"], "Extra": "ignored"}
        ]

    monkeypatch.setattr(mw, "public_json", data)
    monkeypatch.setenv("BREACH_CATALOGUE_ENABLED", "true")
    r = client.post(ROOT + "catalogue", json={})
    assert r.json()["results"][0]["Title"] == "Example"
    assert "Extra" not in r.text


def test_no_key(client, monkeypatch):
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    assert client.get(ROOT + "status").json()["Telegram"] is False
    assert client.post(ROOT + "telegram/test", json={}).status_code == 403
