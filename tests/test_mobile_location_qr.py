"""Offline coverage of the phone helper QR payload."""

import qrcode
from fastapi import Request, Response

from web.map_v4_api import phone_location_qr


def test_mobile_location_qr_omits_query_and_session_data():
    request = Request({
        "type": "http",
        "scheme": "https",
        "server": ("phone.example", 443),
        "path": "/api/map/phone/location-qr",
        "headers": [],
        "query_string": b"test=private",
    })
    response = Response()
    payload = phone_location_qr(request, response)
    assert "no-store" in response.headers["Cache-Control"]
    assert payload["url"] == "https://phone.example/static/mobile-location.html"
    expected = qrcode.QRCode(border=4)
    expected.add_data(payload["url"])
    assert payload["matrix"] == expected.get_matrix()
