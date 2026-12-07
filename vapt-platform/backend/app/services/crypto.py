"""Encryption of secrets stored in the database (SSO client secrets, scan credentials, connector tokens).

Values are encrypted with Fernet (AES-128-CBC + HMAC-SHA256). The key comes from DATA_ENCRYPTION_KEY
(a urlsafe-base64 32-byte Fernet key). When it is not set, a key is derived from JWT_SECRET so existing
installs keep working; set DATA_ENCRYPTION_KEY in production so the two secrets can be rotated apart.

Encrypted values carry the prefix "enc:v1:". Values without it are legacy plaintext and are returned
unchanged by decrypt_secret(), so data written before encryption still reads correctly.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

PREFIX = "enc:v1:"


@lru_cache(maxsize=1)
def _fernet() -> Fernet:
    configured = os.getenv("DATA_ENCRYPTION_KEY", "").strip()
    if configured:
        return Fernet(configured.encode())
    from app.services.security import SECRET_KEY

    derived = hmac.new(SECRET_KEY.encode(), b"vap-data-encryption-v1", hashlib.sha256).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_secret(value: str | None) -> str | None:
    if value is None or value == "":
        return value
    if str(value).startswith(PREFIX):
        return value
    return PREFIX + _fernet().encrypt(str(value).encode()).decode()


def decrypt_secret(value: str | None) -> str | None:
    if not value or not str(value).startswith(PREFIX):
        return value
    try:
        return _fernet().decrypt(str(value)[len(PREFIX):].encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("A stored secret could not be decrypted. Was DATA_ENCRYPTION_KEY changed?") from exc


def is_encrypted(value: str | None) -> bool:
    return bool(value) and str(value).startswith(PREFIX)


def hash_token(value: str) -> str:
    """One-way hash for bearer-style secrets (enrollment tokens, one-time codes)."""
    return hashlib.sha256(value.encode()).hexdigest()


def tokens_match(stored_hash: str | None, presented: str | None) -> bool:
    if not stored_hash or not presented:
        return False
    return hmac.compare_digest(stored_hash, hash_token(presented))
