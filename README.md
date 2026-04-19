# pneuma-os

> *pneuma (πνεῦμα)* — **breath, spirit, soul.**

**Pneuma is an open standard and reference implementation for cryptographically
verifiable, portable personalities ("souls") for humanoid robots and embodied
agents.**

Mass-produced humanoids will arrive at scale in the coming years. Out of the
box they are physically and behaviorally identical. Pneuma solves the
individuation problem: every owner mints a **Soul** — a mathematically unique,
provably random personality — and loads it onto any compliant robot, regardless
of manufacturer.

No two Souls are alike. Every Soul is verifiable by anyone, offline, forever.
The Soul is yours: owner-signed, portable, and not locked to a vendor.

---

## What's here

| Path | What it is |
|---|---|
| [`spec/SOUL.md`](spec/SOUL.md) | The normative v0.1 specification: manifest schema, VRF suite, trait derivation, verification algorithm, threat model, distribution model. |
| `pneuma/` | Reference implementation (Python) — VRF, entropy ceremony, trait derivation, manifest build + verify. |
| `pneuma/cli.py` | `pneuma` CLI — `forge`, `verify`, `describe`. |
| `tests/` | End-to-end tests covering the ceremony, determinism, and tamper rejection. |
| `examples/sample_soul.json` | A minted, verifiable sample Soul. |

---

## Quickstart

```bash
pip install -e .[dev]

# Mint a fresh Soul
pneuma forge --output my-soul.json

# Verify it end-to-end (offline, re-derives everything)
pneuma verify my-soul.json

# Print a human-readable description of the personality
pneuma describe my-soul.json

# Run the test suite
pytest
```

Minting a Soul produces signed JSON that looks like:

```json
{
  "pneuma_version": "0.1.0",
  "soul_id": "pneuma:pd3wztnyory3nzn3tnzamrk6ei",
  "birth": {
    "issued_at": "2026-04-19T...",
    "entropy": { "beacon": {...}, "owner_commitment_hex": "...",
                 "owner_entropy_hex": "...", "owner_salt_hex": "..." },
    "vrf":  { "suite": "pneuma-vrf-v1", "issuer_pk_hex": "...",
              "input_hex": "...", "proof_hex": "...", "output_hex": "..." },
    "derivation": { "algorithm": "pneuma-trait-v1", "spec_version": "0.1.0" },
    "core": { "ocean": {...}, "values": {...}, "cognition": {...},
              "temperament": {...}, "voice": {...},
              "archetype": "Builder", "quirks": [...],
              "resonant_phoneme": "a" },
    "owner_pk_hex": "..."
  },
  "issuer_signature_hex": "...",
  "owner_signature_hex": "..."
}
```

Tamper with any byte of the `core` subtree (or any entropy input) and
`pneuma verify` fails. That's the whole point.

---

## How uniqueness is proven

The birth ceremony combines three independent entropy sources:

1. **Beacon** — a public randomness source (e.g. [drand](https://drand.love),
   NIST beacon). Recorded by round so anyone can re-fetch it.
2. **Owner entropy** — 32 bytes the owner commits to *before* the beacon
   round is read, then reveals. This prevents the owner from biasing the
   result after seeing the beacon.
3. **Issuer key** — the Ed25519 key that runs a Verifiable Random Function
   over the combined input. Because Ed25519 signatures are deterministic,
   the issuer cannot grind seeds either.

The VRF output (32 bytes of provable, verifiable randomness) is the **seed**.
The seed is expanded via HKDF-SHA256 into the full personality (Big Five,
Schwartz values, cognitive style, temperament, voice, archetype, quirks,
resonant phoneme). The expansion is fully deterministic and re-runnable by
anyone holding the manifest.

See [`spec/SOUL.md`](spec/SOUL.md) for the full derivation algorithm and
threat model.

---

## Design principles

- **Open, not proprietary.** Pneuma aims to be the USB-C of robot
  personality: a neutral standard any OEM can implement. The spec is
  versioned in this repo. The reference implementation is Apache-2.0.
- **Portable.** A Soul is a signed artifact, not a vendor account. Any
  compliant runtime on any compliant body should be able to load it.
- **Owner-sovereign.** The owner holds the keys and signs the final
  manifest. The issuer attests to the ceremony but does not own the Soul.
- **Private by default.** The optional public registry stores fingerprints
  (hashes and keys), never personality contents.
- **Alive-feeling.** A Soul has an immutable birth core *and* an
  append-only, owner-signed experience log (spec §8). Nature + nurture,
  both independently verifiable.

---

## Roadmap

- **v0.1 (this release):** spec + Python reference implementation of the
  birth ceremony and offline verifier.
- **v0.2:** append-only experience log; social-recovery for owner keys.
- **v0.3:** Rust and TypeScript ports; conformance test vectors.
- **v0.4:** runtime adapters (LLM system-prompt conditioning, policy-model
  fingerprinting).
- **v0.5:** optional public registry reference server.

---

## Status

Alpha. The spec is a draft for review. The reference implementation is
correct enough to be useful for experimentation but should not yet be
treated as a finalized wire format — expect breaking changes before v1.0.

Issues, critiques, and PRs welcome.

## License

Apache-2.0.
