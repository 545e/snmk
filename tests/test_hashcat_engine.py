"""
Tests for the Hashcat offline audit adapter: hash identification, masked
output, mandatory authorization and honest unavailable state.
"""

import asyncio

import pytest
from fastapi.testclient import TestClient

from core.hashcat_engine import HashcatEngine, HashcatError, mask_secret
from web.server import app

client = TestClient(app)

MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"
BCRYPT = "$2b$12$1234567890123456789012uABCDEFGHIJKLMNOPQRSTUVWXYZ0123"


def test_mask_secret_never_returns_plaintext():
    masked = mask_secret("hunter2")
    assert "hunter2" not in masked
    assert masked == "h*****2 (7 chars)"
    assert mask_secret("ab") == "** (2 chars)"


def test_identify_common_hashes():
    md5 = HashcatEngine.identify_hash(MD5)
    assert {"mode": 0, "name": "MD5"} in md5["candidates"]
    assert {"mode": 1000, "name": "NTLM"} in md5["candidates"]  # same shape, honestly reported

    bcrypt = HashcatEngine.identify_hash(BCRYPT)
    assert bcrypt["candidates"] == [{"mode": 3200, "name": "bcrypt"}]

    assert HashcatEngine.identify_hash("not-a-hash")["candidates"] == []
    with pytest.raises(HashcatError):
        HashcatEngine.identify_hash("")


def test_audit_requires_explicit_authorization(tmp_path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("password\n")
    hash_file = tmp_path / "hashes.txt"
    hash_file.write_text(MD5 + "\n")
    with pytest.raises(HashcatError):
        asyncio.run(HashcatEngine.run_audit(
            hash_file=str(hash_file), wordlist=str(wordlist), hash_mode=0, authorized=False,
        ))


def test_audit_is_unavailable_without_binary(tmp_path, monkeypatch):
    monkeypatch.setattr(HashcatEngine, "find_binary", staticmethod(lambda: None))
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("password\n")
    result = asyncio.run(HashcatEngine.run_audit(
        hash_file=str(tmp_path / "hashes.txt"), wordlist=str(wordlist), hash_mode=1, authorized=True,
    ))
    assert result["status"] == "UNAVAILABLE"
    assert result["cracked"] == 0
    assert "not installed" in result["message"].lower()


def test_api_status_and_audit_validation():
    status = client.get("/api/hashcat/status")
    assert status.status_code == 200
    assert "installed" in status.json()

    rejected = client.post(
        "/api/hashcat/audit",
        json={"hash_file": "x", "wordlist": "y", "hash_mode": 0, "authorized": False},
    )
    assert rejected.status_code == 422  # hash_mode must be >= 1

    rejected = client.post(
        "/api/hashcat/audit",
        json={"hash_file": "x", "wordlist": "y", "hash_mode": 0, "authorized": True},
    )
    assert rejected.status_code == 422
