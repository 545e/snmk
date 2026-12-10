"""Tests for ``core.secret_validation`` and its GhostJS integration.

The module must:

* recognise a provider from the value's documented public shape;
* say ``None`` when the shape cannot be verified offline;
* never return or log the raw secret value;
* never claim a live check was performed.

The integration test asserts the scanner's findings carry the new
``secret_kind`` / ``format_valid`` fields.
"""

import json

import pytest

from core.js_intelligence import JavaScriptSecretScanner
from core.secret_validation import classify_secret, decode_jwt_structure, mask_secret


# --------------------------------------------------------------------------
# Masking
# --------------------------------------------------------------------------
class TestMasking:
    def test_long_value_keeps_only_edges(self):
        masked = mask_secret("sk_live_1234567890abcdef")
        assert masked.startswith("sk_l")
        assert masked.endswith("cdef")
        assert "1234567890" not in masked

    def test_short_value_fully_masked(self):
        assert mask_secret("abc123") == "******"

    def test_empty_value(self):
        assert mask_secret("") == ""


# --------------------------------------------------------------------------
# Provider identity
# --------------------------------------------------------------------------
class TestProviderIdentity:
    def test_aws_access_key_id(self):
        out = classify_secret("AWS Access Key", "AKIAZ7XK2QW9LMN4PQR5")
        assert out["kind"] == "aws_access_key_id"
        assert out["format_valid"] is True
        assert out["live_check"] == "not_performed"

    def test_aws_wrong_case_is_not_an_access_key(self):
        out = classify_secret("AWS Access Key", "akiaZ7XK2QW9LMN4PQR5")
        assert out["kind"] == "generic"
        assert out["format_valid"] is None

    def test_github_pat(self):
        out = classify_secret("GitHub Token", "ghp_" + "A1b2C3d4E5f6G7h8I9j0" * 2)
        assert out["kind"] == "github_token"
        assert out["format_valid"] is True

    def test_github_fine_grained_pat(self):
        out = classify_secret("GitHub Token", "github_pat_" + "A1b2C3d4E5" * 4)
        assert out["kind"] == "github_token"

    def test_stripe_live_vs_test(self):
        live = classify_secret("Stripe Key", "sk_live_" + "a1B2c3D4e5F6")
        test = classify_secret("Stripe Key", "sk_test_" + "a1B2c3D4e5F6")
        assert live["kind"] == test["kind"] == "stripe_key"
        assert "live mode key" in " ".join(live["notes"])
        assert "test key" in " ".join(test["notes"])

    def test_openai_project_key(self):
        out = classify_secret("OpenAI Key", "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2")
        assert out["kind"] == "openai_key"

    def test_slack_token(self):
        out = classify_secret("Slack Token", "xoxb-1234567890-abcdefghij")
        assert out["kind"] == "slack_token"

    def test_google_api_key(self):
        out = classify_secret("Google API Key", "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q")
        assert out["kind"] == "google_api_key"

    def test_twilio_sid(self):
        out = classify_secret("Twilio SID", "AC" + "0123456789abcdef" * 2)
        assert out["kind"] == "twilio_sid"

    def test_sendgrid_key(self):
        value = "SG." + "A" * 22 + "." + "B" * 43
        out = classify_secret("SendGrid Key", value)
        assert out["kind"] == "sendgrid_key"

    def test_unknown_shape_is_honest(self):
        out = classify_secret("Mystery", "Zx9Qw8Er7Ty6Ui5Op4")
        assert out["kind"] == "generic"
        assert out["format_valid"] is None

    def test_aws_secret_access_key_candidate(self):
        value = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzQ4w2E7hN1"
        out = classify_secret("AWS Secret Access Key", value)
        assert out["kind"] == "aws_secret_access_key_candidate"
        assert out["format_valid"] is None


# --------------------------------------------------------------------------
# JWT structure - values must never leak
# --------------------------------------------------------------------------
def _b64(obj: dict) -> str:
    import base64
    raw = json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


class TestJwt:
    def test_structure_is_decoded_without_values(self):
        token = (
            _b64({"alg": "HS256", "typ": "JWT"})
            + "."
            + _b64({"sub": "user-123", "email": "victim@example.com", "exp": 1700000000})
            + ".signaturepart"
        )
        out = decode_jwt_structure(token)
        assert out["valid"] is True
        assert out["alg"] == "HS256"
        assert out["typ"] == "JWT"
        assert out["claim_names"] == ["email", "exp", "sub"]
        assert out["exp"] == 1700000000
        # Values must never be returned.
        blob = json.dumps(out)
        assert "victim@example.com" not in blob
        assert "user-123" not in blob

    def test_malformed_jwt(self):
        assert decode_jwt_structure("not.a.jwt")["valid"] is False

    def test_classify_jwt_never_returns_claims(self):
        token = (
            _b64({"alg": "none"})
            + "."
            + _b64({"password": "hunter2", "exp": 1})
            + ".signaturepart"
        )
        out = classify_secret("JWT", token)
        assert out["kind"] == "jwt"
        assert out["format_valid"] is True
        assert "hunter2" not in json.dumps(out)


# --------------------------------------------------------------------------
# Database URIs and private keys
# --------------------------------------------------------------------------
class TestOtherShapes:
    def test_mongodb_uri_with_password(self):
        value = "mongodb://admin:Sup3rS3cret@db.example.net:27017/app"
        out = classify_secret("MongoDB URI", value)
        assert out["kind"] == "database_uri"
        notes = " ".join(out["notes"])
        assert "embeds a password" in notes
        assert "Sup3rS3cret" not in json.dumps(out)

    def test_private_key_header(self):
        value = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA1234567890abcdef\n"
            "-----END RSA PRIVATE KEY-----"
        )
        out = classify_secret("Private Key", value)
        assert out["kind"] == "private_key"
        assert out["format_valid"] is True


# --------------------------------------------------------------------------
# Global invariants
# --------------------------------------------------------------------------
SAMPLES = [
    "AKIAZ7XK2QW9LMN4PQR5",
    "ghp_" + "A1b2C3d4E5f6G7h8I9j0" * 2,
    "sk_live_a1B2c3D4e5F6",
    "mongodb://admin:Sup3rS3cret@db.example.net:27017/app",
]

@pytest.mark.parametrize("value", SAMPLES)
def test_raw_value_never_returned(value):
    out = classify_secret("hint", value)
    assert value not in json.dumps(out)


@pytest.mark.parametrize("value", SAMPLES)
def test_live_check_is_never_claimed(value):
    assert classify_secret("hint", value)["live_check"] == "not_performed"


# --------------------------------------------------------------------------
# GhostJS scanner integration
# --------------------------------------------------------------------------
class TestScannerIntegration:
    def test_scan_findings_carry_validation_fields(self):
        source = 'const awsId = "AKIAZ7XK2QW9LMN4PQR5";\n'
        findings = JavaScriptSecretScanner().scan(source, "https://app.example.test/main.js")
        aws = [f for f in findings if f.get("secret_kind") == "aws_access_key_id"]
        assert aws, findings
        finding = aws[0]
        assert finding["format_valid"] is True
        assert finding["masked_value"].startswith("AKIA")
        assert "AKIAZ7XK2QW9LMN4PQR5" not in finding["masked_value"]


# --------------------------------------------------------------------------
# Opt-in live validation (network fully mocked)
# --------------------------------------------------------------------------
import urllib.error

import core.secret_validation as secret_validation
from core.secret_validation import _RejectRedirects, validate_online


class _FakeResponse:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeOpener:
    def __init__(self, error=None):
        self.requests = []
        self.error = error

    def open(self, request, timeout=None):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return _FakeResponse()


def _install_opener(monkeypatch, opener):
    monkeypatch.setattr(
        secret_validation.urllib.request, "build_opener", lambda *a, **k: opener
    )
    return opener


class TestOnlineValidation:
    TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" * 2

    def test_no_consent_means_no_network(self, monkeypatch):
        def fail(*a, **k):
            raise AssertionError("network must not be used without consent")

        monkeypatch.setattr(secret_validation.urllib.request, "build_opener", fail)
        out = validate_online("github_token", self.TOKEN)
        assert out["checked"] is False
        assert out["reason"] == "consent_required"

    def test_unknown_kind_has_no_endpoint(self, monkeypatch):
        def fail(*a, **k):
            raise AssertionError("no endpoint should be contacted")

        monkeypatch.setattr(secret_validation.urllib.request, "build_opener", fail)
        out = validate_online("mystery_kind", "whatever", consent=True)
        assert out["reason"] == "no_safe_endpoint"

    def test_active_credential(self, monkeypatch):
        opener = _install_opener(monkeypatch, _FakeOpener())
        out = validate_online("github_token", self.TOKEN, consent=True)
        assert out["status"] == "active"
        assert out["http_status"] == 200
        request = opener.requests[0]
        # Fixed allowlisted URL, credential only in the header.
        assert request.full_url == "https://api.github.com/user"
        assert request.get_header("Authorization") == f"Bearer {self.TOKEN}"
        assert self.TOKEN not in request.full_url
        # And never echoed in the result.
        assert self.TOKEN not in json.dumps(out)

    def test_rejected_credential(self, monkeypatch):
        err = urllib.error.HTTPError("https://api.github.com/user", 401, "Unauthorized", {}, None)
        _install_opener(monkeypatch, _FakeOpener(error=err))
        out = validate_online("github_token", self.TOKEN, consent=True)
        assert out["status"] == "inactive"
        assert out["http_status"] == 401

    def test_rate_limit_is_unknown(self, monkeypatch):
        err = urllib.error.HTTPError("https://api.openai.com/v1/models", 429, "Too Many", {}, None)
        _install_opener(monkeypatch, _FakeOpener(error=err))
        out = validate_online("openai_key", "sk-proj-" + "A1b2C3d4" * 4, consent=True)
        assert out["status"] == "unknown"
        assert out["reason"] == "provider rate limit"

    def test_network_error_is_unknown_and_silent(self, monkeypatch):
        _install_opener(monkeypatch, _FakeOpener(error=TimeoutError("timed out")))
        out = validate_online("github_token", self.TOKEN, consent=True)
        assert out["status"] == "unknown"
        assert out["reason"] == "network error (TimeoutError)"
        assert self.TOKEN not in json.dumps(out)

    def test_redirects_are_refused(self):
        assert _RejectRedirects().redirect_request(None, None, 302, "Found", {}, "https://evil.test/") is None
