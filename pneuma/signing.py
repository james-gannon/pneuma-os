"""Ed25519 signing helpers."""

from __future__ import annotations

from dataclasses import dataclass

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey


@dataclass(frozen=True)
class KeyPair:
    signing_key: SigningKey

    @property
    def public_key_bytes(self) -> bytes:
        return bytes(self.signing_key.verify_key)

    @property
    def secret_bytes(self) -> bytes:
        return bytes(self.signing_key)

    @classmethod
    def generate(cls) -> "KeyPair":
        return cls(SigningKey.generate())

    @classmethod
    def from_secret(cls, secret: bytes) -> "KeyPair":
        if len(secret) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        return cls(SigningKey(secret))


def sign(secret: bytes, message: bytes) -> bytes:
    sk = SigningKey(secret)
    return sk.sign(message).signature


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        VerifyKey(public_key).verify(message, signature)
        return True
    except (BadSignatureError, ValueError):
        return False
