"""AES-256-GCM credential vault for encrypting stored target tokens and secrets."""

from __future__ import annotations

import base64
import binascii
import json
import secrets
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class VaultError(ValueError):
    """Raised when vault key derivation, encryption, or decryption fails."""


class CredentialVault:
    """Authenticated encryption wrapper (AES-256-GCM) for stored credentials."""

    ENVELOPE_PREFIX = "sptv1:"
    KEY_BYTES = 32
    NONCE_BYTES = 12
    MIN_TAG_BYTES = 16

    def __init__(self, master_key: bytes | str) -> None:
        if isinstance(master_key, str):
            raw = master_key.strip()
            padded = raw + ("=" * ((4 - (len(raw) % 4)) % 4))
            try:
                decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
                raise VaultError("Master key string must be valid base64url.") from exc
            key_bytes = decoded
        elif isinstance(master_key, bytes):
            key_bytes = master_key
        else:
            raise VaultError("Master key must be bytes or base64url string.")

        if len(key_bytes) != self.KEY_BYTES:
            raise VaultError(
                f"AES-256-GCM requires exactly {self.KEY_BYTES} key bytes; got {len(key_bytes)}."
            )

        self._aesgcm = AESGCM(key_bytes)

    @staticmethod
    def generate_master_key() -> str:
        """Generate a CSPRNG 256-bit master key encoded as base64url."""
        return base64.urlsafe_b64encode(secrets.token_bytes(CredentialVault.KEY_BYTES)).decode(
            "ascii"
        )

    @classmethod
    def from_passphrase(cls, passphrase: str, *, salt: bytes) -> CredentialVault:
        """Derive a 256-bit vault key from a passphrase and >=16-byte salt via HKDF-SHA256."""
        if not passphrase:
            raise VaultError("Passphrase cannot be empty.")
        if len(salt) < 16:
            raise VaultError("HKDF salt must be at least 16 bytes.")

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=cls.KEY_BYTES,
            salt=salt,
            info=b"septone-credential-vault-v1",
        )
        derived = hkdf.derive(passphrase.encode("utf-8"))
        return cls(derived)

    def encrypt_str(self, plaintext: str, *, aad: str = "") -> str:
        """Encrypt `plaintext` with a fresh 96-bit CSPRNG nonce and optional AAD."""
        nonce = secrets.token_bytes(self.NONCE_BYTES)
        aad_bytes = aad.encode("utf-8") if aad else None
        ciphertext = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad_bytes)
        encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
        return f"{self.ENVELOPE_PREFIX}{encoded}"

    def decrypt_str(self, token: str, *, aad: str = "") -> str:
        """Verify envelope and decrypt `token` with optional AAD."""
        if not token.startswith(self.ENVELOPE_PREFIX):
            raise VaultError("Invalid vault token prefix.")

        payload_b64 = token[len(self.ENVELOPE_PREFIX) :]
        padded = payload_b64 + ("=" * ((4 - (len(payload_b64) % 4)) % 4))
        try:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
            raise VaultError("Corrupted vault token encoding.") from exc

        if len(raw) < self.NONCE_BYTES + self.MIN_TAG_BYTES:
            raise VaultError("Vault token is truncated.")

        nonce = raw[: self.NONCE_BYTES]
        ciphertext = raw[self.NONCE_BYTES :]
        aad_bytes = aad.encode("utf-8") if aad else None

        try:
            plaintext_bytes = self._aesgcm.decrypt(nonce, ciphertext, aad_bytes)
            return plaintext_bytes.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError) as exc:
            raise VaultError("Vault decryption or integrity verification failed.") from exc

    def encrypt_dict(self, data: dict[str, Any], *, aad: str = "") -> str:
        """Serialize a mapping to JSON and encrypt it."""
        serialized = json.dumps(data, separators=(",", ":"), sort_keys=True)
        return self.encrypt_str(serialized, aad=aad)

    def decrypt_dict(self, token: str, *, aad: str = "") -> dict[str, Any]:
        """Decrypt a vault token and validate that the payload is a JSON object."""
        plaintext = self.decrypt_str(token, aad=aad)
        try:
            loaded = json.loads(plaintext)
        except json.JSONDecodeError as exc:
            raise VaultError("Decrypted vault payload is not valid JSON.") from exc
        if not isinstance(loaded, dict):
            raise VaultError("Decrypted vault payload must be a JSON object.")
        return loaded
