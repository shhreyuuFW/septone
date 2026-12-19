"""Unit tests for PIIRedactor, CredentialVault, log scrubbing, and ScanRunner privacy."""

from __future__ import annotations

import base64
import logging
import os

import httpx
import pytest
import respx

from septone.core.config import SafetyProfile, SeptoneSettings
from septone.core.logging import PIIRedactingLogFilter
from septone.engine.runner import ScanRunner
from septone.models.operation import OperationGraph, OperationNode
from septone.security.redactor import (
    PIIRedactor,
    PIIType,
    is_valid_aadhaar,
    is_valid_luhn,
    is_valid_ssn,
    is_valid_verhoeff,
    shannon_entropy,
    verhoeff_check_digit,
)
from septone.security.vault import CredentialVault, VaultError


def _make_luhn_pan(prefix15: str) -> str:
    """Compute a valid 16-digit Luhn number from a 15-digit prefix."""
    for check in range(10):
        candidate = f"{prefix15}{check}"
        if is_valid_luhn(candidate):
            return candidate
    raise AssertionError("Failed to generate Luhn PAN")


def _make_valid_aadhaar(prefix11: str = "23456789012") -> str:
    return f"{prefix11}{verhoeff_check_digit(prefix11)}"


def test_luhn_verhoeff_ssn_and_entropy_validators() -> None:
    valid_pan = _make_luhn_pan("411111111111111")
    invalid_pan = f"{valid_pan[:-1]}{(int(valid_pan[-1]) + 1) % 10}"
    assert is_valid_luhn(valid_pan) is True
    assert is_valid_luhn(invalid_pan) is False
    assert is_valid_luhn("0000000000000000") is False

    valid_aadhaar = _make_valid_aadhaar("34567890123")
    invalid_aadhaar = f"{valid_aadhaar[:-1]}{(int(valid_aadhaar[-1]) + 1) % 10}"
    assert is_valid_verhoeff(valid_aadhaar) is True
    assert is_valid_aadhaar(valid_aadhaar) is True
    assert is_valid_aadhaar(invalid_aadhaar) is False
    # Leading 0 or 1 is invalid for Aadhaar even with valid Verhoeff digit
    assert is_valid_aadhaar(_make_valid_aadhaar("12345678901")) is False

    assert is_valid_ssn("123-45-6789") is True
    assert is_valid_ssn("000-45-6789") is False
    assert is_valid_ssn("666-45-6789") is False
    assert is_valid_ssn("901-45-6789") is False
    assert is_valid_ssn("123-00-6789") is False
    assert is_valid_ssn("123-45-0000") is False

    assert shannon_entropy("aaaaaaaaaaaaaaaa") == 0.0
    assert shannon_entropy("xK9#mP2$vL8@qR5!") > 3.5


def test_pii_redactor_checksum_and_entropy_gating() -> None:
    redactor = PIIRedactor(hmac_key=b"unit-test-hmac-key-32-bytes-long")
    valid_pan = _make_luhn_pan("550000000000000")
    valid_aadhaar = _make_valid_aadhaar("45678901234")
    not_a_pan = "1234567890123456"
    assert not is_valid_luhn(not_a_pan)
    bad_aadhaar = f"99998888777{(verhoeff_check_digit('99998888777') + 1) % 10}"

    sample = (
        f"card={valid_pan}, order_id={not_a_pan}, "
        f"aadhaar={valid_aadhaar[:4]} {valid_aadhaar[4:8]} {valid_aadhaar[8:]}, "
        f"doc_num={bad_aadhaar}, ssn=123-45-6789, invalid_ssn=666-12-3456, "
        "email=alice.dev@example.org"
    )
    res = redactor.redact_text(sample)

    assert valid_pan not in res.redacted_text
    assert valid_aadhaar not in res.redacted_text
    assert "123-45-6789" not in res.redacted_text
    assert "alice.dev@example.org" not in res.redacted_text

    # Expected masked formats & non-PII preservation
    assert f"{valid_pan[:4]}-XXXX-XXXX-{valid_pan[-4:]}" in res.redacted_text
    assert f"XXXX-XXXX-{valid_aadhaar[-4:]}" in res.redacted_text
    assert "XXX-XX-6789" in res.redacted_text
    assert "a***@example.org" in res.redacted_text
    assert not_a_pan in res.redacted_text
    assert bad_aadhaar in res.redacted_text
    assert "666-12-3456" in res.redacted_text

    # Idempotency on already-redacted output
    res_twice = redactor.redact_text(res.redacted_text)
    assert res_twice.redacted_text == res.redacted_text


def test_pii_redactor_secrets_and_correlation_hmac() -> None:
    key_a = b"hmac-key-alpha-00000000000000001"
    key_b = b"hmac-key-bravo-00000000000000002"
    redactor_a = PIIRedactor(hmac_key=key_a)
    redactor_b = PIIRedactor(hmac_key=key_b)

    aws_val = "AKIA" + ("1234567890ABCDEF")
    gh_val = "ghp_" + ("AbCdEf123456" * 3)
    stripe_val = "sk_live_" + ("XyZ987654321" * 2)
    jwt_val = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    pem_val = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    db_val = "postgresql://dbuser:s3cr3tP@ss!@db.internal:5432/prod"
    high_entropy_val = "Z9xQ7mK2pL4vR8tN3wB6"
    low_entropy_val = "aaaaaaaaaaaaaaaa"
    json_pw_val = "CorrectHorse99!"

    payload = (
        f"aws={aws_val} gh={gh_val} stripe={stripe_val} jwt={jwt_val} "
        f"db={db_val} api_key={high_entropy_val} dummy_key api_key={low_entropy_val} "
        f'{{"password": "{json_pw_val}"}} {pem_val}'
    )

    out_a = redactor_a.redact_text(payload)
    for secret_str in (
        aws_val,
        gh_val,
        stripe_val,
        jwt_val,
        db_val,
        high_entropy_val,
        json_pw_val,
        "MIIEpAIBAAKCAQEA",
    ):
        assert secret_str not in out_a.redacted_text

    # Low-entropy repeated placeholder is preserved
    assert f"api_key={low_entropy_val}" in out_a.redacted_text

    # Correlation HMAC consistency across payloads and distinction across keys
    same_a = redactor_a.redact_text(f"jwt={jwt_val}")
    diff_b = redactor_b.redact_text(f"jwt={jwt_val}")
    jwt_match_1 = next(m for m in out_a.matches if m.pii_type is PIIType.JWT)
    jwt_match_2 = next(m for m in same_a.matches if m.pii_type is PIIType.JWT)
    jwt_match_b = next(m for m in diff_b.matches if m.pii_type is PIIType.JWT)
    assert jwt_match_1.hmac_digest == jwt_match_2.hmac_digest
    assert len(jwt_match_1.hmac_digest) == 12
    assert jwt_match_1.hmac_digest != jwt_match_b.hmac_digest


async def test_scan_runner_redacts_evidence_before_persistence() -> None:
    pan = _make_luhn_pan("453201511283036")
    jwt_val = (
        "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpY2UifQ."
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    )
    cookie_val = "session_id=topsecretcookie999"

    op = OperationNode(
        operation_id="getUsersDebug",
        method="GET",
        path="/users/v1/_debug",
        base_url="http://vampi.local:5002",
        requires_auth=True,
        security_schemes=("bearerAuth",),
    )
    graph = OperationGraph(base_url="http://vampi.local:5002", operations=[op])
    settings = SeptoneSettings(_env_file=None, safety_profile=SafetyProfile.SAFE_ACTIVE)
    runner = ScanRunner(settings=settings)

    with respx.mock(assert_all_called=True) as mock:
        mock.get("http://vampi.local:5002/users/v1/_debug").mock(
            return_value=httpx.Response(
                200,
                json={"card": pan, "token": jwt_val, "email": "victim@corp.example"},
                headers={"Set-Cookie": cookie_val},
            )
        )
        result = await runner.run(graph)

    assert len(result.findings) == 1
    serialized = result.model_dump_json()
    assert pan not in serialized
    assert jwt_val not in serialized
    assert cookie_val not in serialized
    assert "victim@corp.example" not in serialized
    assert f"{pan[:4]}-XXXX-XXXX-{pan[-4:]}" in serialized
    assert "[REDACTED:HEADER:hmac:" in serialized


def test_pii_redacting_log_filter() -> None:
    pan = _make_luhn_pan("411111111111111")
    log_filter = PIIRedactingLogFilter(PIIRedactor(hmac_key=b"log-filter-key"))
    record = logging.LogRecord(
        name="septone.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Leaked email %s and card %s",
        args=("bob@example.com", pan),
        exc_info=None,
    )
    assert log_filter.filter(record) is True
    rendered = record.getMessage()
    assert "bob@example.com" not in rendered
    assert pan not in rendered
    assert "b***@example.com" in rendered


def test_credential_vault_aes_256_gcm_lifecycle() -> None:
    master_key = CredentialVault.generate_master_key()
    vault = CredentialVault(master_key)

    secret_val = "tok_" + base64.urlsafe_b64encode(os.urandom(18)).decode("ascii")
    enc_1 = vault.encrypt_str(secret_val, aad="tenant:acme")
    enc_2 = vault.encrypt_str(secret_val, aad="tenant:acme")
    assert enc_1.startswith(CredentialVault.ENVELOPE_PREFIX)
    assert enc_1 != enc_2  # Fresh CSPRNG nonce on every encryption
    assert vault.decrypt_str(enc_1, aad="tenant:acme") == secret_val
    assert vault.decrypt_str(enc_2, aad="tenant:acme") == secret_val

    # Dict round-trip
    creds = {"bearer": secret_val, "role": "admin"}
    enc_dict = vault.encrypt_dict(creds, aad="scan:123")
    assert vault.decrypt_dict(enc_dict, aad="scan:123") == creds

    # Wrong AAD fails integrity check
    with pytest.raises(VaultError):
        vault.decrypt_str(enc_1, aad="tenant:other")

    # Tampered ciphertext fails integrity check
    tampered_payload = bytearray(
        base64.urlsafe_b64decode(
            enc_1[len(CredentialVault.ENVELOPE_PREFIX) :] + "=="
        )
    )
    tampered_payload[-1] ^= 0xFF
    tampered_token = CredentialVault.ENVELOPE_PREFIX + base64.urlsafe_b64encode(
        bytes(tampered_payload)
    ).decode("ascii")
    with pytest.raises(VaultError):
        vault.decrypt_str(tampered_token, aad="tenant:acme")

    # Invalid key lengths rejected
    with pytest.raises(VaultError):
        CredentialVault(b"too-short")
    with pytest.raises(VaultError):
        CredentialVault("not-base64!")

    # Passphrase HKDF derivation round-trip
    salt = os.urandom(16)
    derived_vault = CredentialVault.from_passphrase("correct-passphrase", salt=salt)
    token = derived_vault.encrypt_str("vault-secret")
    assert CredentialVault.from_passphrase("correct-passphrase", salt=salt).decrypt_str(token) == (
        "vault-secret"
    )
    with pytest.raises(VaultError):
        CredentialVault.from_passphrase("correct-passphrase", salt=b"short")
