# Postfiatd ML-KEM Implicit-Rejection Evidence Pack

Assessment of ML-KEM (FIPS 203) implicit rejection for postfiatd key
establishment, pinned to postfiatd commit
`0085a1ff885d6a446369cf73a4430f75af22be55`, with a deterministic
harness executing the FIPS 203 decapsulation contract.

Findings in one paragraph: no ML-KEM/Kyber code was found in the
searched postfiatd source areas at the pinned commit (see
`EVIDENCE-INDEX.md` for the searched paths — absence is documented,
not proven for the whole tree); ML-KEM-768 appears in the wider Post
Fiat ecosystem as the X-Wing (`X25519 + ML-KEM-768`) messaging
envelope, documented intent rather than postfiatd code. The harness
therefore assesses the algorithm contract any integration must
preserve: valid decapsulation recovers the secret; every
correct-length modified ciphertext, all-zero ciphertext, and wrong
decapsulation key yields a deterministic pseudorandom 32-byte secret
with no error (implicit rejection, no error oracle, constant-shape
output); wrong-length inputs fail explicit type validation, a
distinct path that must not be conflated with implicit rejection.

## Contents

| File | Purpose |
|---|---|
| `EVIDENCE-INDEX.md` | Claims, labels, citations, case map |
| `ENVIRONMENT.md` | Pinned references, dependencies |
| `SAFETY-BOUNDARY.md` | What is not proven |
| `harness/model.py` | Deterministic implicit-rejection harness |
| `requirements.txt` | Pinned harness dependencies |
| `evidence/harness.log` | Unedited output, full SHA-256 per case |
| `evidence/SHA256SUMS` | SHA-256 manifest |
| `evidence/transcript.txt` | Clean-clone reproduction transcript |
| `run_all.sh` | One-command reproduction |

## Reproduce

```bash
git clone https://github.com/araupooo/postfiatd-mlkem-implicit-rejection.git
cd postfiatd-mlkem-implicit-rejection
bash run_all.sh
```

`run_all.sh` creates `.venv`, installs the pinned dependencies
(`kyber-py==1.2.0`, `pycryptodome==4.8.0`), verifies the committed
manifest before regeneration, runs the harness, and re-verifies.
Expected: exit `0`, `cases=28 passed=28`, `harness=PASS`. The DRBG is
seeded, so key/ciphertext/secret digests in the log are reproducible
byte-for-byte. kyber-py is an educational pure-Python implementation
and is not constant-time; this pack assesses the decapsulation
contract, not side-channel resistance (see `SAFETY-BOUNDARY.md`).
