"""Birth-ceremony forge: mints a new Soul from entropy inputs."""

from __future__ import annotations

import os
from dataclasses import dataclass

from . import vrf
from .derive import derive_core
from .entropy import owner_commitment, vrf_input
from .jcs import canonicalize
from .manifest import build_birth, build_manifest
from .signing import KeyPair, sign


@dataclass
class BeaconValue:
    source: str
    round: int
    value: bytes  # raw beacon bytes, hex-encoded when serialized


@dataclass
class CeremonyInputs:
    issued_at: str          # ISO-8601 UTC timestamp
    beacon: BeaconValue
    owner_entropy: bytes    # 32 bytes
    owner_salt: bytes       # 32 bytes
    issuer: KeyPair
    owner: KeyPair


def fresh_owner_entropy() -> tuple[bytes, bytes]:
    """Return (owner_entropy, owner_salt), both 32 bytes."""
    return os.urandom(32), os.urandom(32)


def mint(inputs: CeremonyInputs) -> dict:
    """Run the full birth ceremony and return a signed Soul manifest."""

    owner_pk = inputs.owner.public_key_bytes
    issuer_pk = inputs.issuer.public_key_bytes

    commit = owner_commitment(inputs.owner_entropy, inputs.owner_salt)

    vinput = vrf_input(
        beacon_value=inputs.beacon.value,
        owner_entropy=inputs.owner_entropy,
        owner_salt=inputs.owner_salt,
        owner_pk=owner_pk,
        issued_at_utc=inputs.issued_at,
    )

    proof, seed = vrf.prove(inputs.issuer.secret_bytes, vinput)
    core = derive_core(seed)

    birth = build_birth(
        issued_at=inputs.issued_at,
        beacon={
            "source": inputs.beacon.source,
            "round": inputs.beacon.round,
            "value_hex": inputs.beacon.value.hex(),
        },
        owner_commitment_hex=commit.hex(),
        owner_entropy_hex=inputs.owner_entropy.hex(),
        owner_salt_hex=inputs.owner_salt.hex(),
        issuer_pk_hex=issuer_pk.hex(),
        vrf_input_hex=vinput.hex(),
        vrf_proof_hex=proof.hex(),
        vrf_output_hex=seed.hex(),
        core=core,
        owner_pk_hex=owner_pk.hex(),
    )

    birth_bytes = canonicalize(birth)
    issuer_sig = sign(inputs.issuer.secret_bytes, birth_bytes)
    owner_sig = sign(inputs.owner.secret_bytes, birth_bytes)

    return build_manifest(
        birth=birth,
        issuer_signature_hex=issuer_sig.hex(),
        owner_signature_hex=owner_sig.hex(),
    )
