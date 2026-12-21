from core.credentials import CredentialManager, mask_secret


def test_credentials_round_trip_uses_authenticated_encryption():
    vault = CredentialManager(master_key=b"x" * 32)
    ciphertext, salt = vault.encrypt("test-secret-value")
    assert ciphertext
    assert salt
    assert vault.decrypt(ciphertext, salt) == "test-secret-value"
    assert ciphertext != "test-secret-value"


def test_secret_mask_never_returns_plaintext():
    masked = mask_secret("super-secret-api-key")
    assert "super-secret-api-key" not in masked
    assert "***" in masked
