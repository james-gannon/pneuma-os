"""Deterministic trait derivation: `pneuma-trait-v1`.

Given a 32-byte seed, produces the full birth-core personality exactly.
Verifiers re-run this and compare byte-for-byte.
"""

from __future__ import annotations

import hashlib
import hmac

from .archetypes import ARCHETYPES
from .quirks import QUIRKS

ALGORITHM = "pneuma-trait-v1"
SPEC_VERSION = "0.1.0"

_INFO_PREFIX = b"pneuma-trait-v1/"
_UINT64_MAX = (1 << 64) - 1


# ---------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869). We only need Extract+Expand for up to 32 byte outputs
# since each field uses its own info label, but we implement the general form.
# ---------------------------------------------------------------------------


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def _field_bytes(seed: bytes, field_path: str, length: int = 32) -> bytes:
    # The seed itself is already a high-entropy VRF output; we use it as the
    # PRK directly (spec-compliant since `extract` with uniform IKM is a no-op
    # up to the HMAC structure, and we bind per-field via `info`).
    info = _INFO_PREFIX + field_path.encode("ascii")
    return _hkdf_expand(seed, info, length)


def _unit_scalar(seed: bytes, field_path: str) -> str:
    raw = _field_bytes(seed, field_path, 32)
    n = int.from_bytes(raw[:8], "big")
    value = n / _UINT64_MAX
    # Store as stringified decimal with 4 digits to keep canonicalization
    # identical across languages — no float round-tripping in the manifest.
    return f"{value:.4f}"


def _categorical(seed: bytes, field_path: str, choices: tuple[str, ...]) -> str:
    raw = _field_bytes(seed, field_path, 32)
    n = int.from_bytes(raw[:8], "big")
    return choices[n % len(choices)]


def _subset(seed: bytes, field_path: str, pool: tuple[str, ...], k: int) -> list[str]:
    # Deterministic Fisher-Yates driven by HKDF-derived bytes.
    n = len(pool)
    if k > n:
        raise ValueError("k larger than pool")
    # 8 bytes of randomness per swap position.
    stream = _field_bytes(seed, field_path, length=8 * n)
    indices = list(range(n))
    for i in range(n - 1, 0, -1):
        window = stream[(n - 1 - i) * 8 : (n - i) * 8]
        r = int.from_bytes(window, "big") % (i + 1)
        indices[i], indices[r] = indices[r], indices[i]
    return [pool[i] for i in indices[:k]]


# ---------------------------------------------------------------------------
# Field list — normative order for `pneuma-trait-v1`.
# ---------------------------------------------------------------------------

_OCEAN = ("openness", "conscientiousness", "extraversion", "agreeableness", "neuroticism")
_VALUES = (
    "self_direction",
    "stimulation",
    "hedonism",
    "achievement",
    "power",
    "security",
    "conformity",
    "tradition",
    "benevolence",
    "universalism",
)
_COGNITION = (
    "analytical_vs_intuitive",
    "detail_vs_holistic",
    "planner_vs_improviser",
    "skeptic_vs_believer",
)
_TEMPERAMENT = ("warmth", "humor", "formality", "directness", "curiosity")
_VOICE_UNIT = ("verbosity", "metaphor_density")
_VOCAB_REGISTER = ("formal", "neutral", "casual")
_PACE = ("slow", "measured", "quick")
_RESONANT_PHONEMES = (
    "a", "e", "i", "o", "u",
    "l", "m", "n", "r", "s",
    "sh", "th", "v", "y", "z", "ai",
)
_QUIRK_COUNT = 5


def derive_core(seed: bytes) -> dict:
    """Return the deterministic birth-core dict for the given 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")

    core: dict = {
        "ocean": {name: _unit_scalar(seed, f"ocean.{name}") for name in _OCEAN},
        "values": {name: _unit_scalar(seed, f"values.{name}") for name in _VALUES},
        "cognition": {name: _unit_scalar(seed, f"cognition.{name}") for name in _COGNITION},
        "temperament": {name: _unit_scalar(seed, f"temperament.{name}") for name in _TEMPERAMENT},
        "voice": {
            **{name: _unit_scalar(seed, f"voice.{name}") for name in _VOICE_UNIT},
            "vocabulary_register": _categorical(seed, "voice.vocabulary_register", _VOCAB_REGISTER),
            "pace": _categorical(seed, "voice.pace", _PACE),
        },
        "archetype": _categorical(seed, "archetype", ARCHETYPES),
        "quirks": _subset(seed, "quirks", QUIRKS, _QUIRK_COUNT),
        "resonant_phoneme": _categorical(seed, "resonant_phoneme", _RESONANT_PHONEMES),
    }
    return core
