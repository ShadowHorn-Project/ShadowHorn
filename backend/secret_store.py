"""Authenticated encryption-at-rest and masking helpers for ShadowHorn API keys.

Uses Python standard library primitives only (HKDF-like SHA-256 key derivation +
HMAC-SHA256 CTR stream encryption + Encrypt-then-MAC authentication) so zero
extra native dependencies are required while protecting stored API keys in
MongoDB against casual database exposure.

Stored format: ``enc:v1:<urlsafe_b64(16B nonce || 32B hmac_tag || ciphertext)>``
Legacy plaintext strings (without ``enc:v1:`` prefix) are decrypted transparently
for seamless backward compatibility with existing installations.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets

logger = logging.getLogger(__name__)

ENC_PREFIX = "enc:v1:"
_NONCE_LEN = 16
_TAG_LEN = 32


def _derive_subkeys(master_secret: str) -> tuple[bytes, bytes]:
    master = master_secret.encode("utf-8")
    enc_key = hmac.new(master, b"shadowhorn-secret-store-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"shadowhorn-secret-store-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    produced = 0
    while produced < length:
        block = hmac.new(
            enc_key,
            nonce + counter.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        blocks.append(block)
        produced += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_secret(plaintext: str, master_secret: str) -> str:
    """Encrypt a non-empty secret string with authenticated encryption."""
    if not isinstance(plaintext, str):
        return ""
    value = plaintext.strip()
    if not value:
        return ""
    if value.startswith(ENC_PREFIX):
        return value
    enc_key, mac_key = _derive_subkeys(master_secret)
    nonce = secrets.token_bytes(_NONCE_LEN)
    raw = value.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(raw))
    ct = bytes(a ^ b for a, b in zip(raw, stream))
    tag = hmac.new(mac_key, b"v1" + nonce + ct, hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(nonce + tag + ct).decode("ascii")
    return f"{ENC_PREFIX}{token}"


def decrypt_secret(stored: str, master_secret: str) -> str:
    """Decrypt an ``enc:v1:`` secret, or return legacy plaintext as-is."""
    if not isinstance(stored, str) or not stored:
        return ""
    if not stored.startswith(ENC_PREFIX):
        return stored
    try:
        blob = base64.urlsafe_b64decode(stored[len(ENC_PREFIX):].encode("ascii"))
        if len(blob) < _NONCE_LEN + _TAG_LEN:
            logger.warning("Stored encrypted API key is truncated; ignoring.")
            return ""
        nonce = blob[:_NONCE_LEN]
        tag = blob[_NONCE_LEN : _NONCE_LEN + _TAG_LEN]
        ct = blob[_NONCE_LEN + _TAG_LEN :]
        enc_key, mac_key = _derive_subkeys(master_secret)
        expected_tag = hmac.new(mac_key, b"v1" + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            logger.warning("Stored encrypted API key failed integrity check (JWT_SECRET changed?).")
            return ""
        stream = _keystream(enc_key, nonce, len(ct))
        pt = bytes(a ^ b for a, b in zip(ct, stream))
        return pt.decode("utf-8")
    except Exception:
        logger.warning("Failed to decrypt stored API key.")
        return ""


def mask_secret(value: str) -> str:
    """Return a non-recoverable masked preview safe to display in the Settings UI."""
    if not isinstance(value, str):
        return ""
    v = value.strip()
    if not v:
        return ""
    if len(v) <= 8:
        return "••••••••"
    return f"{v[:4]}••••••••{v[-4:]}"
