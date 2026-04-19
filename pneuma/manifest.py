"""Soul manifest construction and ID derivation."""

from __future__ import annotations

import base64
import hashlib

from . import DERIVATION_ALGORITHM, PNEUMA_VERSION, VRF_SUITE
from .derive import SPEC_VERSION
from .jcs import canonicalize

_SOUL_ID_LEN = 26


def _b32_lower(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").lower().rstrip("=")


def compute_soul_id(birth: dict) -> str:
    digest = hashlib.sha256(canonicalize(birth)).digest()
    return "pneuma:" + _b32_lower(digest)[:_SOUL_ID_LEN]


def build_birth(
    *,
    issued_at: str,
    beacon: dict,
    owner_commitment_hex: str,
    owner_entropy_hex: str,
    owner_salt_hex: str,
    issuer_pk_hex: str,
    vrf_input_hex: str,
    vrf_proof_hex: str,
    vrf_output_hex: str,
    core: dict,
    owner_pk_hex: str,
) -> dict:
    return {
        "issued_at": issued_at,
        "entropy": {
            "beacon": beacon,
            "owner_commitment_hex": owner_commitment_hex,
            "owner_entropy_hex": owner_entropy_hex,
            "owner_salt_hex": owner_salt_hex,
        },
        "vrf": {
            "suite": VRF_SUITE,
            "issuer_pk_hex": issuer_pk_hex,
            "input_hex": vrf_input_hex,
            "proof_hex": vrf_proof_hex,
            "output_hex": vrf_output_hex,
        },
        "derivation": {
            "algorithm": DERIVATION_ALGORITHM,
            "spec_version": SPEC_VERSION,
        },
        "core": core,
        "owner_pk_hex": owner_pk_hex,
    }


def build_manifest(
    *,
    birth: dict,
    issuer_signature_hex: str,
    owner_signature_hex: str,
) -> dict:
    return {
        "pneuma_version": PNEUMA_VERSION,
        "soul_id": compute_soul_id(birth),
        "birth": birth,
        "issuer_signature_hex": issuer_signature_hex,
        "owner_signature_hex": owner_signature_hex,
    }
