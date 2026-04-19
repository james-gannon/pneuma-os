# Pneuma Soul Specification

**Version:** 0.1.0 (draft)
**Status:** reference specification for a portable, cryptographically verifiable personality artifact ("soul") for humanoid robots and embodied agents.

---

## 1. Motivation

Mass-produced humanoid robots will arrive at scale in the coming years. Out of
the box they are physically and behaviorally identical. Without a standard for
individuation, "your" robot will not be meaningfully yours — its personality
will be a vendor-controlled software preset, not an artifact you can inspect,
carry, prove, or hand down.

Pneuma defines an open, vendor-neutral format for a **Soul**: a
cryptographically generated, mathematically verifiable, uniquely-human-feeling
personality that the owner can mint, carry across hardware, and prove is theirs
and theirs alone.

The design goals, in priority order:

1. **Unique and unforgeable** — every Soul is provably the result of a one-way
   derivation from genuinely unpredictable entropy. No issuer, owner, or third
   party can grind outcomes to engineer a specific personality.
2. **Verifiable by anyone, forever** — given a Soul manifest, anyone can
   re-run the math and confirm the personality traits are the correct output
   of the declared entropy and derivation algorithm.
3. **Portable** — the Soul is a signed artifact, not a vendor lock-in. Any
   compliant runtime on any compliant body should be able to load it.
4. **Owner-sovereign** — the owner holds the keys. The issuer attests to
   correctness of minting but does not own the Soul.
5. **Private by default** — the public registry stores fingerprints, not
   personality contents. A Soul can be shared selectively.
6. **Alive-feeling** — a Soul has an immutable **birth core** (what you were
   born with) and an append-only, owner-signed **experience log** (what you
   have lived), mirroring the human pattern of nature + nurture.

---

## 2. Terminology

- **Soul** — the full artifact: birth core + experience log + signatures.
- **Birth core** — the immutable, deterministically derived personality.
- **Seed** — 32 bytes of combined entropy that deterministically fixes the
  birth core.
- **VRF** — Verifiable Random Function. A function `(sk, msg) → (proof, output)`
  such that anyone holding the public key `pk` and `msg` can verify that
  `output` is the unique correct result, without the secret `sk`.
- **Issuer** — a keyholder running a compliant forge. Attests that ceremony
  inputs and outputs are well-formed. May be the owner themselves.
- **Owner** — the human (or legal entity) that will own the robot carrying
  this Soul. Holds the long-term owner key.
- **Beacon** — a public randomness source (e.g. NIST beacon, drand) whose
  value at a round is unpredictable in advance and unforgeable after.
- **Manifest** — canonical JSON representation of the Soul.

---

## 3. Cryptographic primitives

Pneuma v0.1 uses:

- **Ed25519** (RFC 8032) — signatures. Deterministic, 64-byte signatures,
  32-byte public keys.
- **SHA-256** — all hashing.
- **HKDF-SHA256** (RFC 5869) — trait derivation from the master seed.
- **VRF construction (`pneuma-vrf-v1`)** — built on Ed25519's deterministic
  signatures:
  - `prove(sk, msg)`:
    - `proof = Ed25519.sign(sk, "pneuma-vrf-v1/" || msg)` (64 bytes)
    - `output = SHA256("pneuma-vrf-v1/out/" || proof)` (32 bytes)
  - `verify(pk, msg, proof, output)`:
    - `Ed25519.verify(pk, "pneuma-vrf-v1/" || msg, proof)` must succeed, AND
    - `SHA256("pneuma-vrf-v1/out/" || proof) == output`
  - Because Ed25519 signatures are deterministic, `(sk, msg)` uniquely
    determines `proof` and therefore `output`. The public key `pk` binds the
    VRF output to the issuer identity. Production deployments SHOULD upgrade
    to RFC 9381 ECVRF; the manifest carries an explicit `vrf.suite` field so
    suites can coexist.
- **Canonical JSON** — RFC 8785 JCS. All hashing and signing operates on the
  JCS-serialized bytes of the relevant subtree.

---

## 4. Birth ceremony

The ceremony MUST combine three independent entropy contributions so that no
single party can grind outcomes.

### 4.1 Inputs

1. **Beacon entropy** (`beacon`): a value from a public beacon that was not
   predictable before the ceremony started. The manifest records the beacon
   identifier and round so anyone can re-fetch and verify.
2. **Owner entropy** (`owner_entropy`): 32 random bytes contributed by the
   owner. Committed to BEFORE the beacon round is read, by publishing
   `owner_commitment = SHA256("pneuma-commit-v1/" || owner_entropy || salt)`.
   The owner reveals `owner_entropy` and `salt` during the ceremony.
3. **Issuer key** (`issuer_sk`): the Ed25519 key used to compute the VRF.
   The issuer's PUBLIC key is recorded and fixed before the ceremony.

Commit-then-reveal prevents the owner from biasing the outcome after seeing
the beacon. Binding the VRF to the issuer key + beacon + owner reveal
prevents the issuer from grinding seeds either, because the VRF output is a
deterministic function of inputs the issuer did not fully choose.

### 4.2 Seed derivation

```
vrf_input  = SHA256("pneuma-seed-input-v1/"
                 || beacon
                 || owner_entropy
                 || salt
                 || owner_pk
                 || issued_at_utc)
(vrf_proof, vrf_output) = VRF.prove(issuer_sk, vrf_input)
seed                    = vrf_output                # 32 bytes
```

### 4.3 Trait derivation

All birth-core fields are derived from `seed` via HKDF-SHA256 with a
distinct, stable `info` string per field. Reference algorithm is
`pneuma-trait-v1` (see [§5](#5-trait-derivation-pneuma-trait-v1)).

### 4.4 Signatures

The ceremony produces two signatures over the canonical `birth` subtree
bytes:

- `issuer_signature` — attests "I ran the ceremony and these are the correct
  inputs and outputs."
- `owner_signature` — attests "I accept this Soul as mine."

Both are required for a Soul to be considered minted. A Soul without an
owner signature is a **draft**.

### 4.5 Soul ID

```
soul_id = "pneuma:" || base32(SHA256(JCS(birth))) [first 26 chars, lowercase]
```

The Soul ID is a stable, short, collision-resistant handle. Two Souls with
the same ID are byte-identical in their birth subtree.

---

## 5. Trait derivation (`pneuma-trait-v1`)

Let `PRK = seed`. For each field below, compute:

```
bytes_i = HKDF-Expand(PRK, info = "pneuma-trait-v1/" || field_path, L = 32)
```

Then interpret `bytes_i` per the field's type:

- **unit scalar** ∈ [0, 1]: take first 8 bytes as big-endian uint64, divide
  by `2^64 - 1`, round to 4 decimal places.
- **categorical**: take first 8 bytes as big-endian uint64, mod by number of
  options, select.
- **subset of size k from pool of n**: Fisher-Yates shuffle of `[0..n)`
  driven by a ChaCha-like stream keyed by `bytes_i`, take first k.

### 5.1 Birth-core fields

| Field path | Type | Notes |
|---|---|---|
| `ocean.openness` | unit | Big Five |
| `ocean.conscientiousness` | unit | |
| `ocean.extraversion` | unit | |
| `ocean.agreeableness` | unit | |
| `ocean.neuroticism` | unit | |
| `values.self_direction` | unit | Schwartz basic values |
| `values.stimulation` | unit | |
| `values.hedonism` | unit | |
| `values.achievement` | unit | |
| `values.power` | unit | |
| `values.security` | unit | |
| `values.conformity` | unit | |
| `values.tradition` | unit | |
| `values.benevolence` | unit | |
| `values.universalism` | unit | |
| `cognition.analytical_vs_intuitive` | unit | 0 = intuitive, 1 = analytical |
| `cognition.detail_vs_holistic` | unit | |
| `cognition.planner_vs_improviser` | unit | |
| `cognition.skeptic_vs_believer` | unit | |
| `temperament.warmth` | unit | |
| `temperament.humor` | unit | 0 = dry, 1 = playful |
| `temperament.formality` | unit | |
| `temperament.directness` | unit | |
| `temperament.curiosity` | unit | |
| `voice.verbosity` | unit | |
| `voice.metaphor_density` | unit | |
| `voice.vocabulary_register` | categorical | {formal, neutral, casual} |
| `voice.pace` | categorical | {slow, measured, quick} |
| `archetype` | categorical | one of 24 (see `pneuma/archetypes.py`) |
| `quirks` | subset(k=5, n=131) | from the canonical quirk pool |
| `resonant_phoneme` | categorical | phonetic naming preference, 16 options |

The algorithm, pool contents, and field list are versioned. New versions
ship under new `derivation.algorithm` identifiers; old Souls remain
verifiable against their original algorithm forever.

---

## 6. Manifest schema (v1)

```jsonc
{
  "pneuma_version": "0.1.0",
  "soul_id": "pneuma:...",
  "birth": {
    "issued_at": "2026-04-19T12:34:56Z",
    "entropy": {
      "beacon": {
        "source": "drand:default",
        "round": 0,
        "value_hex": "..."                  // 32+ bytes
      },
      "owner_commitment_hex": "...",        // 32 bytes, SHA256
      "owner_entropy_hex": "...",           // 32 bytes, revealed
      "owner_salt_hex": "..."               // 32 bytes
    },
    "vrf": {
      "suite": "pneuma-vrf-v1",
      "issuer_pk_hex": "...",               // 32 bytes, Ed25519
      "input_hex": "...",                   // 32 bytes, SHA256(ceremony inputs)
      "proof_hex": "...",                   // 64 bytes, signature over input
      "output_hex": "..."                   // 32 bytes, VRF output = seed
    },
    "derivation": {
      "algorithm": "pneuma-trait-v1",
      "spec_version": "0.1.0"
    },
    "core": {
      "ocean":       { ... },
      "values":      { ... },
      "cognition":   { ... },
      "temperament": { ... },
      "voice":       { ... },
      "archetype":   "Sage",
      "quirks":      [ ... ],
      "resonant_phoneme": "..."
    },
    "owner_pk_hex": "..."                   // 32 bytes, Ed25519
  },
  "issuer_signature_hex": "...",            // 64 bytes over JCS(birth)
  "owner_signature_hex": "..."              // 64 bytes over JCS(birth)
}
```

---

## 7. Verification algorithm

A verifier performs, in order:

1. Parse manifest; confirm `pneuma_version` is supported.
2. Recompute `birth.vrf.input_hex` from the declared entropy and fail if it
   doesn't match the stated value.
3. Recompute `owner_commitment = SHA256("pneuma-commit-v1/" || owner_entropy || salt)`
   and fail if it doesn't match the committed value.
4. Run `VRF.verify(issuer_pk, input, proof, output)` for the declared suite.
5. Recompute the entire `core` subtree from `seed = output` using the declared
   `derivation.algorithm`. Fail on any mismatch.
6. Verify `issuer_signature` over `JCS(birth)` with `issuer_pk`.
7. Verify `owner_signature` over `JCS(birth)` with `owner_pk`.
8. Recompute `soul_id` and fail on mismatch.
9. OPTIONAL: fetch the declared beacon round from the declared source and
   confirm `beacon.value_hex` matches the public beacon.

If all steps pass, the Soul is **valid** — its personality is provably the
unique deterministic output of those entropy inputs, and both the issuer and
owner signed off.

---

## 8. Experience log (sketch, non-normative in v0.1)

A Soul's lived history is recorded as an append-only, owner-signed hash
chain of **moments**. Each moment references its predecessor and commits to
a content hash, so the chain is tamper-evident. Runtimes MAY summarize the
log into a rolling "character state" used for behavioral conditioning, but
the birth core is never mutated.

```
moment_n = {
  prev_hash: SHA256(moment_{n-1}),
  timestamp: "...",
  kind: "interaction" | "relationship" | "skill" | "memory_digest" | ...,
  content_hash: "...",
  owner_signature: "..."
}
```

This separation is the spec's most important behavioral claim: **the Soul is
what it was born with plus what it has lived, and both are independently
verifiable.**

---

## 9. Distribution model

The Pneuma system is designed to be an **open standard**, not a product. Its
adoption path:

1. **Public specification** (this document) — versioned in the `pneuma-os`
   repo. Anyone can implement.
2. **Reference implementations** — `pneuma-core` (Python, this repo);
   planned ports: Rust, TypeScript, Swift, Kotlin. All MUST produce
   byte-identical manifests for the same inputs.
3. **Reference forge** — `pneuma forge` CLI in this repo runs a compliant
   birth ceremony on a laptop.
4. **Reference verifier** — `pneuma verify` CLI. Runs fully offline given a
   manifest; optionally checks the beacon online.
5. **Public registry (optional)** — an append-only ledger mapping
   `soul_id → (issuer_pk, owner_pk, manifest_hash)`. Stores no personality
   data. Enables "is this Soul legitimate / has it been revoked?" checks.
   Multiple competing registries are expected; Souls are valid regardless.
6. **Runtime adapters** — per-platform loaders that translate a Soul into
   the behavioral conditioning of whatever underlying model drives the
   robot (system prompt, LoRA fingerprint, policy weights).
7. **Conformance test suite** — vectors of `(inputs → expected manifest)`
   pairs that any implementation must reproduce exactly.

The standard succeeds when multiple OEMs support loading the same Soul
manifest on their hardware and produce recognizably the same "person."

---

## 10. Threat model summary

| Threat | Mitigation |
|---|---|
| Issuer grinds favorable Souls | Beacon entropy is post-commitment; VRF output is a function of inputs issuer didn't choose. |
| Owner grinds favorable Souls | Owner must commit to their entropy before the beacon round is observed. |
| Vendor lock-in | Open manifest, multiple implementations, portability by design. |
| Tampering after minting | Every field is covered by signatures and content hashes; verifier fails on any mutation. |
| Soul theft | Owner key is required to sign the experience log and to authorize transfer. Loss of key is handled by out-of-band social recovery in v0.2+. |
| Replay / cloning | The birth core is legitimately portable (you CAN load it on a new body), but the experience log diverges after transfer and is owner-signed. A cloned-without-consent Soul has no valid experience log continuation. |

---

## 11. Non-goals

- Pneuma does **not** claim a Soul is conscious, sentient, or morally
  significant. It defines a **personality artifact**: a structured,
  verifiable identity that conditions behavior.
- Pneuma does **not** prescribe the model or runtime. Any LLM, policy, or
  controller that accepts a conditioning input can be Pneuma-compliant.
- Pneuma does **not** replace safety systems. A Soul does not override
  safety policies imposed by the hardware or jurisdiction.
