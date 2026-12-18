# Safety Boundary — What This Pack Does Not Prove

- **Not a production implementation assessment.** kyber-py is an
  educational pure-Python FIPS 203 implementation, explicitly not
  constant-time and without cryptographic guarantees. Timing,
  cache, power, and fault side channels are unproven and out of
  scope; S1 (no error oracle) is an API-shape statement only.
- **No postfiatd integration exists in the searched areas** at the
  pinned commit, so nothing here proves how a future integration
  would handle rejected secrets, length-validation errors, key
  storage, or protocol-level oracles. Whole-tree absence is unproven
  (sparse checkout search).
- **Deterministic seeds are for reproducibility only.** The seeded
  DRBG keys/secrets in the log are test vectors, not key material;
  never reuse them.
- **Statistical quality** of rejected secrets is asserted by the
  FIPS 203 construction, not measured here; the harness checks
  inequality, length, and determinism, not distribution.
- **Not claimed:** FIPS 203 compliance certification, production
  readiness, mainnet safety, or that ML-KEM-768 (vs 512/1024) is the
  right parameter choice for any specific deployment.
