from __future__ import annotations

import base64
import hashlib
import os
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.config import get_settings


class VaultError(Exception):
    """Raised when vault encryption or decryption fails."""


class EncryptedVault:
    """AES-256-GCM authenticated encryption vault for BYOK API keys & authorized test accounts."""

    VERSION_PREFIX = "v1:aes256gcm:"
    NONCE_BYTES = 12

    def __init__(self, master_key: Optional[str] = None) -> None:
        raw_key = master_key or get_settings().vault_master_key
        if not raw_key or len(raw_key) < 16:
            raise VaultError("VAULT_MASTER_KEY must be at least 16 characters")
        self._key = hashlib.sha256(raw_key.encode("utf-8")).digest()
        self._aesgcm = AESGCM(self._key)

    def encrypt(self, plaintext: str, aad: Optional[str] = None) -> str:
        """Encrypt plaintext with random 96-bit nonce and optional associated data (e.g. org_id)."""
        if plaintext is None:
            raise VaultError("Cannot encrypt None value")
        nonce = os.urandom(self.NONCE_BYTES)
        aad_bytes = aad.encode("utf-8") if aad else None
        ciphertext = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad_bytes)
        blob = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
        return f"{self.VERSION_PREFIX}{blob}"

    def decrypt(self, token: str, aad: Optional[str] = None) -> str:
        """Decrypt an AES-256-GCM sealed payload and verify authentication tag."""
        if not token or not token.startswith(self.VERSION_PREFIX):
            raise VaultError("Invalid vault ciphertext format")
        encoded = token[len(self.VERSION_PREFIX):]
        try:
            raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
            if len(raw) <= self.NONCE_BYTES:
                raise VaultError("Ciphertext payload too short")
            nonce = raw[: self.NONCE_BYTES]
            ciphertext = raw[self.NONCE_BYTES :]
            aad_bytes = aad.encode("utf-8") if aad else None
            plaintext = self._aesgcm.decrypt(nonce, ciphertext, aad_bytes)
            return plaintext.decode("utf-8")
        except VaultError:
            raise
        except Exception as exc:
            raise VaultError(f"Vault decryption failed (tampered ciphertext or wrong AAD/key): {exc}") from exc

    @staticmethod
    def mask_secret(value: str) -> str:
        """Return a safe display preview without exposing the secret."""
        if not value:
            return "****"
        if len(value) <= 8:
            return "*" * len(value)
        return f"{value[:4]}...{value[-4:]}"


def get_vault(master_key: Optional[str] = None) -> EncryptedVault:
    return EncryptedVault(master_key=master_key)
