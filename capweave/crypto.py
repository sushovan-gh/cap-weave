"""Cryptographic primitives for CapWeave (Ed25519, SHA-256, canonical JSON)."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def b64u_encode(data: bytes) -> str:
    """Encode bytes using URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(data: str) -> bytes:
    """Decode URL-safe base64 string (with or without padding)."""
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def canonical_json(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON serialization for signing and hashing."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def sha256_canonical(obj: Any) -> str:
    """Return SHA-256 hex digest of canonical JSON representation."""
    return sha256_hex(canonical_json(obj))


def random_id(prefix: str = "n", nbytes: int = 12) -> str:
    """Generate a collision-resistant random identifier."""
    return f"{prefix}_{secrets.token_hex(nbytes)}"


def random_nonce(nbytes: int = 16) -> str:
    """Generate a fresh cryptographic nonce."""
    return b64u_encode(secrets.token_bytes(nbytes))


@dataclass(frozen=True)
class KeyPair:
    """Ed25519 signing keypair with compact base64url encodings."""

    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey

    @classmethod
    def generate(cls) -> "KeyPair":
        priv = Ed25519PrivateKey.generate()
        return cls(private_key=priv, public_key=priv.public_key())

    @classmethod
    def from_private_b64(cls, priv_b64: str) -> "KeyPair":
        raw = b64u_decode(priv_b64)
        priv = Ed25519PrivateKey.from_private_bytes(raw)
        return cls(private_key=priv, public_key=priv.public_key())

    @property
    def private_b64(self) -> str:
        raw = self.private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return b64u_encode(raw)

    @property
    def public_b64(self) -> str:
        raw = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return b64u_encode(raw)

    def sign(self, message: bytes) -> str:
        return b64u_encode(self.private_key.sign(message))

    def sign_canonical(self, domain: str, obj: Any) -> str:
        payload = domain.encode("utf-8") + b"|" + canonical_json(obj)
        return self.sign(payload)


def verify_signature(public_b64: str, message: bytes, signature_b64: str) -> bool:
    """Verify an Ed25519 signature given a base64url raw public key."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(b64u_decode(public_b64))
        pub.verify(b64u_decode(signature_b64), message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def verify_canonical_signature(
    public_b64: str, domain: str, obj: Any, signature_b64: str
) -> bool:
    """Verify a domain-separated Ed25519 signature over canonical JSON."""
    payload = domain.encode("utf-8") + b"|" + canonical_json(obj)
    return verify_signature(public_b64, payload, signature_b64)
