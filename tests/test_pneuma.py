"""End-to-end tests for the Pneuma reference implementation."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone

import pytest

from pneuma import derive, vrf
from pneuma.entropy import owner_commitment, vrf_input
from pneuma.forge import BeaconValue, CeremonyInputs, mint
from pneuma.signing import KeyPair
from pneuma.verify import verify_manifest


# ---------------------------------------------------------------------------
# Deterministic fixtures. Using fixed keys + beacon keeps the test stable and
# makes the output independent of the runtime RNG.
# ---------------------------------------------------------------------------

_OWNER_SECRET = bytes.fromhex(
    "11111111111111111111111111111111" "11111111111111111111111111111111"
)
_ISSUER_SECRET = bytes.fromhex(
    "22222222222222222222222222222222" "22222222222222222222222222222222"
)
_OWNER_ENTROPY = bytes.fromhex(
    "33333333333333333333333333333333" "33333333333333333333333333333333"
)
_OWNER_SALT = bytes.fromhex(
    "44444444444444444444444444444444" "44444444444444444444444444444444"
)
_BEACON_VALUE = bytes.fromhex(
    "55555555555555555555555555555555" "55555555555555555555555555555555"
)
_ISSUED_AT = "2026-04-19T12:00:00Z"


def _fixed_inputs() -> CeremonyInputs:
    return CeremonyInputs(
        issued_at=_ISSUED_AT,
        beacon=BeaconValue(source="test:fixed", round=1, value=_BEACON_VALUE),
        owner_entropy=_OWNER_ENTROPY,
        owner_salt=_OWNER_SALT,
        issuer=KeyPair.from_secret(_ISSUER_SECRET),
        owner=KeyPair.from_secret(_OWNER_SECRET),
    )


# ---------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------


def test_vrf_roundtrip():
    kp = KeyPair.from_secret(_ISSUER_SECRET)
    msg = b"hello pneuma"
    proof, output = vrf.prove(kp.secret_bytes, msg)
    assert vrf.verify_vrf(kp.public_key_bytes, msg, proof, output)
    assert len(output) == 32


def test_vrf_rejects_tampered_output():
    kp = KeyPair.from_secret(_ISSUER_SECRET)
    msg = b"hello pneuma"
    proof, output = vrf.prove(kp.secret_bytes, msg)
    tampered = bytes([output[0] ^ 1]) + output[1:]
    assert not vrf.verify_vrf(kp.public_key_bytes, msg, proof, tampered)


def test_vrf_rejects_wrong_pk():
    kp = KeyPair.from_secret(_ISSUER_SECRET)
    other = KeyPair.from_secret(_OWNER_SECRET)
    msg = b"hello pneuma"
    proof, output = vrf.prove(kp.secret_bytes, msg)
    assert not vrf.verify_vrf(other.public_key_bytes, msg, proof, output)


def test_owner_commitment_deterministic():
    a = owner_commitment(_OWNER_ENTROPY, _OWNER_SALT)
    b = owner_commitment(_OWNER_ENTROPY, _OWNER_SALT)
    assert a == b


# ---------------------------------------------------------------------------
# Derivation
# ---------------------------------------------------------------------------


def test_derive_core_is_deterministic():
    seed = bytes(range(32))
    a = derive.derive_core(seed)
    b = derive.derive_core(seed)
    assert a == b


def test_derive_core_shape():
    seed = bytes(range(32))
    core = derive.derive_core(seed)
    assert set(core["ocean"].keys()) == {
        "openness", "conscientiousness", "extraversion", "agreeableness", "neuroticism"
    }
    assert len(core["quirks"]) == 5
    assert len(set(core["quirks"])) == 5  # no duplicates
    assert core["voice"]["pace"] in {"slow", "measured", "quick"}
    assert core["voice"]["vocabulary_register"] in {"formal", "neutral", "casual"}


def test_derive_core_changes_with_seed():
    a = derive.derive_core(bytes(32))
    b = derive.derive_core(bytes([1]) + bytes(31))
    assert a != b


# ---------------------------------------------------------------------------
# Full ceremony roundtrip
# ---------------------------------------------------------------------------


def test_mint_then_verify_succeeds():
    manifest = mint(_fixed_inputs())
    result = verify_manifest(manifest)
    assert result.ok, result.summary()
    assert manifest["soul_id"].startswith("pneuma:")


def test_mint_is_deterministic_for_fixed_inputs():
    a = mint(_fixed_inputs())
    b = mint(_fixed_inputs())
    assert a == b


def test_tampered_core_fails_verification():
    manifest = mint(_fixed_inputs())
    tampered = copy.deepcopy(manifest)
    # Flip one trait value. Everything signed stays the same, but re-derivation
    # will now mismatch the declared core.
    tampered["birth"]["core"]["ocean"]["openness"] = "0.9999"
    result = verify_manifest(tampered)
    assert not result.ok
    names = [n for (n, _, _) in result.checks]
    # Either core.derivation fails, or signature fails — both are acceptable.
    failed = [n for (n, passed, _) in result.checks if not passed]
    assert failed, "expected at least one failed check"


def test_tampered_beacon_fails_verification():
    manifest = mint(_fixed_inputs())
    tampered = copy.deepcopy(manifest)
    tampered["birth"]["entropy"]["beacon"]["value_hex"] = ("aa" * 32)
    result = verify_manifest(tampered)
    assert not result.ok


def test_wrong_owner_signature_fails():
    manifest = mint(_fixed_inputs())
    tampered = copy.deepcopy(manifest)
    # Flip one hex char in the owner signature.
    sig = tampered["owner_signature_hex"]
    flipped = ("0" if sig[0] != "0" else "1") + sig[1:]
    tampered["owner_signature_hex"] = flipped
    result = verify_manifest(tampered)
    assert not result.ok


def test_manifest_serializes_to_stable_json():
    manifest = mint(_fixed_inputs())
    a = json.dumps(manifest, sort_keys=True)
    b = json.dumps(json.loads(a), sort_keys=True)
    assert a == b


def test_different_owner_entropy_yields_different_soul():
    base = _fixed_inputs()
    alt = CeremonyInputs(
        issued_at=base.issued_at,
        beacon=base.beacon,
        owner_entropy=bytes([1]) * 32,
        owner_salt=base.owner_salt,
        issuer=base.issuer,
        owner=base.owner,
    )
    a = mint(base)
    b = mint(alt)
    assert a["soul_id"] != b["soul_id"]
    assert a["birth"]["core"] != b["birth"]["core"]
