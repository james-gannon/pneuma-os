"""Pneuma VRF suite `pneuma-vrf-v1`.

Built on Ed25519's deterministic signatures (RFC 8032). Given the same
(secret_key, message) pair, Ed25519 produces a unique 64-byte signature; we
treat that signature as the VRF proof and SHA-256 of a domain-separated
form as the VRF output.

This is intentionally simple for a reference implementation. Production
deployments SHOULD upgrade to RFC 9381 ECVRF; the manifest carries an
explicit `vrf.suite` field so suites can coexist.
"""

from __future__ import annotations

import hashlib
import hmac

from .signing import sign, verify

SUITE = "pneuma-vrf-v1"
_INPUT_TAG = b"pneuma-vrf-v1/"
_OUTPUT_TAG = b"pneuma-vrf-v1/out/"


def _tagged(message: bytes) -> bytes:
    return _INPUT_TAG + message


def _derive_output(proof: bytes) -> bytes:
    return hashlib.sha256(_OUTPUT_TAG + proof).digest()


def prove(secret: bytes, message: bytes) -> tuple[bytes, bytes]:
    """Return (proof, output). Output is 32 bytes of VRF randomness."""
    proof = sign(secret, _tagged(message))
    return proof, _derive_output(proof)


def verify_vrf(public_key: bytes, message: bytes, proof: bytes, output: bytes) -> bool:
    if not verify(public_key, _tagged(message), proof):
        return False
    return hmac.compare_digest(_derive_output(proof), output)
