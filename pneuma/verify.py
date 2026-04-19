"""Offline verification of a Soul manifest.

Re-derives every value from declared entropy and compares byte-for-byte
against the manifest. Any divergence fails verification.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import DERIVATION_ALGORITHM, PNEUMA_VERSION, VRF_SUITE, vrf
from .derive import SPEC_VERSION, derive_core
from .entropy import owner_commitment, vrf_input
from .jcs import canonicalize
from .manifest import compute_soul_id
from .signing import verify as ed25519_verify


@dataclass
class VerificationResult:
    ok: bool
    checks: list[tuple[str, bool, str]]  # (name, passed, detail)

    @property
    def failures(self) -> list[tuple[str, str]]:
        return [(n, d) for (n, passed, d) in self.checks if not passed]

    def summary(self) -> str:
        lines = [f"valid: {self.ok}"]
        for name, passed, detail in self.checks:
            mark = "ok  " if passed else "FAIL"
            lines.append(f"  [{mark}] {name}: {detail}")
        return "\n".join(lines)


def _check(results: list, name: str, passed: bool, detail: str = "") -> bool:
    results.append((name, passed, detail))
    return passed


def verify_manifest(manifest: dict) -> VerificationResult:
    checks: list[tuple[str, bool, str]] = []

    version_ok = _check(
        checks,
        "version",
        manifest.get("pneuma_version") == PNEUMA_VERSION,
        f"expected {PNEUMA_VERSION}, got {manifest.get('pneuma_version')!r}",
    )
    if not version_ok:
        return VerificationResult(ok=False, checks=checks)

    birth = manifest.get("birth")
    if not isinstance(birth, dict):
        _check(checks, "birth_present", False, "birth subtree missing")
        return VerificationResult(ok=False, checks=checks)

    # ------------------------------------------------------------------
    # Algorithm identifiers.
    # ------------------------------------------------------------------
    deriv = birth.get("derivation", {})
    _check(
        checks,
        "derivation.algorithm",
        deriv.get("algorithm") == DERIVATION_ALGORITHM and deriv.get("spec_version") == SPEC_VERSION,
        f"algorithm={deriv.get('algorithm')} spec_version={deriv.get('spec_version')}",
    )
    _check(
        checks,
        "vrf.suite",
        birth.get("vrf", {}).get("suite") == VRF_SUITE,
        f"suite={birth.get('vrf', {}).get('suite')}",
    )

    # ------------------------------------------------------------------
    # Re-derive VRF input from entropy fields.
    # ------------------------------------------------------------------
    try:
        entropy = birth["entropy"]
        beacon_hex = entropy["beacon"]["value_hex"]
        owner_entropy_bytes = bytes.fromhex(entropy["owner_entropy_hex"])
        owner_salt_bytes = bytes.fromhex(entropy["owner_salt_hex"])
        owner_pk_bytes = bytes.fromhex(birth["owner_pk_hex"])
        issuer_pk_bytes = bytes.fromhex(birth["vrf"]["issuer_pk_hex"])
        issued_at = birth["issued_at"]
        declared_commit = bytes.fromhex(entropy["owner_commitment_hex"])
        declared_input = bytes.fromhex(birth["vrf"]["input_hex"])
        declared_proof = bytes.fromhex(birth["vrf"]["proof_hex"])
        declared_output = bytes.fromhex(birth["vrf"]["output_hex"])
    except (KeyError, ValueError) as exc:
        _check(checks, "manifest_shape", False, f"malformed manifest: {exc}")
        return VerificationResult(ok=False, checks=checks)

    recomputed_commit = owner_commitment(owner_entropy_bytes, owner_salt_bytes)
    _check(
        checks,
        "owner_commitment",
        recomputed_commit == declared_commit,
        "owner entropy + salt hash matches commitment",
    )

    recomputed_input = vrf_input(
        beacon_value=bytes.fromhex(beacon_hex),
        owner_entropy=owner_entropy_bytes,
        owner_salt=owner_salt_bytes,
        owner_pk=owner_pk_bytes,
        issued_at_utc=issued_at,
    )
    _check(
        checks,
        "vrf.input",
        recomputed_input == declared_input,
        "vrf input hash matches declared",
    )

    # ------------------------------------------------------------------
    # VRF correctness.
    # ------------------------------------------------------------------
    _check(
        checks,
        "vrf.verify",
        vrf.verify_vrf(issuer_pk_bytes, declared_input, declared_proof, declared_output),
        "issuer_pk proves output for the declared input",
    )

    # ------------------------------------------------------------------
    # Trait re-derivation.
    # ------------------------------------------------------------------
    recomputed_core = derive_core(declared_output)
    declared_core = birth["core"]
    _check(
        checks,
        "core.derivation",
        canonicalize(recomputed_core) == canonicalize(declared_core),
        "core re-derived byte-identically from seed",
    )

    # ------------------------------------------------------------------
    # Signatures.
    # ------------------------------------------------------------------
    birth_bytes = canonicalize(birth)
    issuer_sig = bytes.fromhex(manifest["issuer_signature_hex"])
    owner_sig = bytes.fromhex(manifest["owner_signature_hex"])
    _check(
        checks,
        "issuer_signature",
        ed25519_verify(issuer_pk_bytes, birth_bytes, issuer_sig),
        "issuer signature over canonical birth bytes",
    )
    _check(
        checks,
        "owner_signature",
        ed25519_verify(owner_pk_bytes, birth_bytes, owner_sig),
        "owner signature over canonical birth bytes",
    )

    # ------------------------------------------------------------------
    # Soul ID.
    # ------------------------------------------------------------------
    expected_id = compute_soul_id(birth)
    _check(
        checks,
        "soul_id",
        expected_id == manifest.get("soul_id"),
        f"expected {expected_id}, got {manifest.get('soul_id')!r}",
    )

    ok = all(passed for (_, passed, _) in checks)
    return VerificationResult(ok=ok, checks=checks)
