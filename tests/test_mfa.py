"""Tests for TOTP MFA (RFC 6238) and its login integration."""

from unittest.mock import patch

from fastapi.testclient import TestClient

import core.app_security as security
import core.mfa as mfa
from web.server import app

# RFC 6238 test key: ASCII "12345678901234567890".
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def _fresh_secret():
    return mfa.generate_totp_secret()


def test_rfc6238_test_vector():
    # Appendix B: T=59 -> 94287082 (8 digits); the 6-digit code is 287082.
    assert mfa.totp_code(RFC_SECRET, timestamp=59, digits=8) == "94287082"
    assert mfa.totp_code(RFC_SECRET, timestamp=59) == "287082"


def test_verify_accepts_current_code_and_rejects_wrong():
    secret = _fresh_secret()
    code = mfa.totp_code(secret)
    assert mfa.verify_totp(secret, code) is True
    assert mfa.verify_totp(secret, "000000" if code != "000000" else "111111") is False


def test_verify_accepts_adjacent_step_within_window():
    secret = _fresh_secret()
    past = mfa.totp_code(secret, timestamp=1000000)
    assert mfa.verify_totp(secret, past, timestamp=1000030) is True


def test_replay_is_rejected():
    secret = _fresh_secret()
    code = mfa.totp_code(secret)
    assert mfa.verify_totp(secret, code) is True
    assert mfa.verify_totp(secret, code) is False, "a used code must not be accepted twice"


def test_provisioning_uri():
    uri = mfa.provisioning_uri("ABC234", account="operator", issuer="SNMK")
    assert uri.startswith("otpauth://totp/SNMK:operator?secret=ABC234")
    assert "issuer=SNMK" in uri


def test_password_login_requires_totp_when_configured():
    secret = _fresh_secret()
    with patch.multiple(
        security,
        SWA_AUTH_ENABLED=True,
        SWA_MASTER_API_KEY="",
        SWA_OPERATOR_PASSWORD="correct-password",
        SWA_OPERATOR_PASSWORD_HASH="",
        SWA_OPERATOR_TOTP_SECRET=secret,
        SWA_DEFAULT_ROLE="auditor",
    ):
        missing = security.create_login_session(identity="op", password="correct-password")
        assert missing[0] is False

        wrong = security.create_login_session(identity="op", password="correct-password", totp="000000")
        assert wrong[0] is False

        good_code = mfa.totp_code(secret)
        ok, token, role, _ = security.create_login_session(
            identity="op", password="correct-password", totp=good_code
        )
        assert ok is True
        assert role == "auditor"
        assert token


def test_recovery_codes_are_stored_hashed_and_single_use(tmp_path, monkeypatch):
    monkeypatch.setattr(mfa, "RECOVERY_STORE_PATH", str(tmp_path / "recovery.json"))
    codes = mfa.generate_recovery_codes(3)
    assert mfa.store_recovery_codes(codes) == 3
    assert mfa.recovery_codes_remaining() == 3

    stored = (tmp_path / "recovery.json").read_text(encoding="utf-8")
    assert codes[0] not in stored, "recovery codes must never be stored in cleartext"

    assert mfa.redeem_recovery_code(codes[0]) is True
    assert mfa.redeem_recovery_code(codes[0]) is False, "each code works exactly once"
    assert mfa.recovery_codes_remaining() == 2


def test_login_accepts_a_recovery_code_when_totp_is_configured(tmp_path, monkeypatch):
    monkeypatch.setattr(mfa, "RECOVERY_STORE_PATH", str(tmp_path / "recovery.json"))
    codes = mfa.generate_recovery_codes(2)
    mfa.store_recovery_codes(codes)
    secret = _fresh_secret()
    with patch.multiple(
        security,
        SWA_AUTH_ENABLED=True,
        SWA_MASTER_API_KEY="",
        SWA_OPERATOR_PASSWORD="pw",
        SWA_OPERATOR_PASSWORD_HASH="",
        SWA_OPERATOR_TOTP_SECRET=secret,
        SWA_DEFAULT_ROLE="auditor",
    ):
        ok, _, _, _ = security.create_login_session(
            identity="op", password="pw", recovery_code=codes[0]
        )
        assert ok is True
        reused, _, _, _ = security.create_login_session(
            identity="op", password="pw", recovery_code=codes[0]
        )
        assert reused is False


def test_mfa_status_and_setup_api(tmp_path, monkeypatch):
    monkeypatch.setattr(mfa, "RECOVERY_STORE_PATH", str(tmp_path / "recovery.json"))
    client = TestClient(app)
    status = client.get("/api/auth/mfa/status")
    assert status.status_code == 200
    assert "configured" in status.json()

    setup = client.post("/api/auth/mfa/setup")
    assert setup.status_code == 200
    body = setup.json()
    assert body["otpauth_uri"].startswith("otpauth://totp/")
    assert len(body["recovery_codes"]) == 8
    assert body["env_variable"] == "SNMK_OPERATOR_TOTP_SECRET"
    # The generated codes are immediately redeemable.
    assert mfa.recovery_codes_remaining() == 8
    assert mfa.redeem_recovery_code(body["recovery_codes"][0]) is True
