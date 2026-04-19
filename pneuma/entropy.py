"""Entropy helpers: owner commitments and VRF input construction."""

from __future__ import annotations

import hashlib

_COMMIT_TAG = b"pneuma-commit-v1/"
_SEED_INPUT_TAG = b"pneuma-seed-input-v1/"


def owner_commitment(owner_entropy: bytes, salt: bytes) -> bytes:
    if len(owner_entropy) != 32 or len(salt) != 32:
        raise ValueError("owner_entropy and salt must each be 32 bytes")
    return hashlib.sha256(_COMMIT_TAG + owner_entropy + salt).digest()


def vrf_input(
    *,
    beacon_value: bytes,
    owner_entropy: bytes,
    owner_salt: bytes,
    owner_pk: bytes,
    issued_at_utc: str,
) -> bytes:
    h = hashlib.sha256()
    h.update(_SEED_INPUT_TAG)
    # length-prefixed fields so no pair of inputs can collide
    for field in (
        beacon_value,
        owner_entropy,
        owner_salt,
        owner_pk,
        issued_at_utc.encode("ascii"),
    ):
        h.update(len(field).to_bytes(4, "big"))
        h.update(field)
    return h.digest()
