# Execution Environment

Recorded 2026-12-19 (UTC).

| Item | Value |
|---|---|
| Upstream repository | `https://github.com/postfiatorg/postfiatd` |
| Pinned commit | `0085a1ff885d6a446369cf73a4430f75af22be55` |
| Algorithm standard | NIST FIPS 203 (ML-KEM) |
| Harness implementation | kyber-py 1.2.0 + pycryptodome 4.8.0 (DRBG), pinned in `requirements.txt` |
| This pack | `https://github.com/araupooo/postfiatd-mlkem-implicit-rejection` |
| OS / runtime | Linux x86_64, Python 3.12.3 |
| Determinism | AES-256-CTR DRBG seeded per case; digests reproducible |
| Secrets | Test-vector seeds only; no real key material |

Verification: `bash run_all.sh` (venv + pinned deps, manifest check
before regeneration, harness, manifest re-check; exit 0,
`cases=28 passed=28`, `harness=PASS`). CI runs the same plus a
tamper-abort job.
