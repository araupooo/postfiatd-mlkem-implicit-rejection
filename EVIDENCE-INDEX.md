# Evidence Index

Pinned upstream: `postfiatorg/postfiatd` commit
`0085a1ff885d6a446369cf73a4430f75af22be55`. Primary algorithm source:
NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism
Standard* (ML-KEM.KeyGen/Encaps/Decaps, implicit rejection in
decapsulation). Harness implementation: kyber-py 1.2.0 (pure Python,
FIPS 203, educational, not constant-time), DRBG seeded for
determinism.

Command for all executed cases: `bash run_all.sh`; unedited output
in `evidence/harness.log` with full SHA-256 digests of keys,
ciphertexts, and secrets per case.

## Source inventory

- Searched at the pinned commit (sparse checkout, 2026-12-18):
  `src/xrpld/app/tx/detail`, `src/xrpld/app/misc`,
  `src/xrpld/app/ledger`, `src/libxrpl/crypto`, `src/libxrpl/protocol`,
  `include/xrpl/protocol`, `include/xrpl/crypto`, `include/xrpl/basics`
  for `ml-kem|mlkem|kyber` (case-insensitive): **no matches**.
  Label: documented absence in searched areas; whole-tree absence is
  **unproven** (sparse checkout, not a full-tree grep).
- Ecosystem intent (documented only): Post Fiat documentation
  describes post-quantum messaging with hybrid X-Wing
  `X25519 + ML-KEM-768` envelopes (postfiat.org). That is L1/messaging
  scope, not postfiatd code at the pinned commit.

## A. Acceptance claims (verified by harness)

| ID | Claim | Basis | Cases |
|---|---|---|---|
| A1 | ML-KEM-512 sizes ek/dk/ct/secret = 800/1632/768/32 | FIPS 203 Table 2 | `sizes-ML-KEM-512` |
| A2 | ML-KEM-768 sizes = 1184/2400/1088/32 | FIPS 203 Table 2 | `sizes-ML-KEM-768` |
| A3 | ML-KEM-1024 sizes = 1568/3168/1568/32 | FIPS 203 Table 2 | `sizes-ML-KEM-1024` |
| A4 | Valid decapsulation recovers the encapsulated secret, all parameter sets | FIPS 203 Decaps | `valid-decapsulation-*` |
| A5 | Seeded DRBG reproduction is byte-identical | harness determinism | `deterministic-seed-reproducible` |
| A6 | Every decapsulation path returns exactly 32 bytes (constant shape) | FIPS 203 | `constant-shape-output` |

## N. Negative / implicit-rejection claims (verified by harness)

| ID | Claim | Basis | Cases |
|---|---|---|---|
| N1 | First-byte-modified ciphertext: no error, 32-byte pseudorandom secret ≠ original | FIPS 203 implicit rejection | `implicit-rejection-first-byte` |
| N2 | Last-byte and middle-byte modifications: same contract | FIPS 203 | `implicit-rejection-last-byte`, `implicit-rejection-middle-byte` |
| N3 | All-zero ciphertext of correct length: implicit rejection, no error | FIPS 203 | `implicit-rejection-all-zero-ciphertext` |
| N4 | Rejected secret is deterministic for a given bad ciphertext (no randomness oracle) | FIPS 203 (PRF of z and ciphertext) | `implicit-rejection-deterministic-*` |
| N5 | Wrong decapsulation key: implicit rejection, no error | FIPS 203 | `wrong-decapsulation-key-implicit-rejection` |
| N6 | Truncated/extended/empty ciphertext fails explicit type validation (`ValueError`), distinct from implicit rejection | kyber-py validation | `truncated-ciphertext`, `extended-ciphertext`, `empty-ciphertext` |
| N7 | Malformed encapsulation key (short/long) fails validation | kyber-py validation | `malformed-encapsulation-key-short/long` |
| N8 | Malformed decapsulation key fails validation | kyber-py validation | `malformed-decapsulation-key` |
| N9 | All-zero encapsulation key of correct length encapsulates with correct output shape (modulus-check behaviour noted, not asserted safe) | observed | `zero-encapsulation-key-shape` |

## S. Scoped safety/invariant claims

| ID | Invariant | Basis |
|---|---|---|
| S1 | No error oracle: correct-length invalid inputs are indistinguishable in shape and error behaviour from valid ones at the API level | N1-N5, A6 |
| S2 | Length validation is a separate, explicit path; an integration must not map it into a distinguishable protocol error that reintroduces an oracle | N6-N8 |
| S3 | Implicit rejection is deterministic per (key, ciphertext); replaying a bad ciphertext yields the same rejected secret | N4 |

## I. Integrity claims

| ID | Claim | Cases |
|---|---|---|
| I1 | Key files match committed SHA-256 manifest | `manifest-README.md`, `manifest-EVIDENCE-INDEX.md`, `manifest-SAFETY-BOUNDARY.md` |
| I2 | Tamper detected with full recorded/actual digests | `manifest-tamper-detected` |

## Documented-only / unproven

- **Documented only:** X-Wing ML-KEM-768 messaging intent in the
  wider ecosystem; absence of ML-KEM in searched postfiatd areas.
- **Unproven:** whole-tree absence in postfiatd; constant-time /
  side-channel behaviour (kyber-py is explicitly not constant-time);
  FIPS 203 compliance of any production implementation; integration
  safety in any specific protocol. See `SAFETY-BOUNDARY.md`.
