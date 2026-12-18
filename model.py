#!/usr/bin/env python3
"""ML-KEM implicit-rejection harness (FIPS 203), deterministic.

Uses kyber-py 1.2.0 (pure-Python FIPS 203 implementation, educational,
not constant-time) with its AES-256-CTR DRBG seeded for reproducibility.
Outcomes checked are the FIPS 203 decapsulation contract: valid
ciphertext recovers the shared secret; any modified ciphertext of the
correct length yields a pseudorandom 32-byte secret with no error
(implicit rejection); wrong-length inputs fail type validation.
"""
import hashlib
import json
import pathlib
import sys

from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

RESULTS = []


def digest(b):
    return hashlib.sha256(b).hexdigest()


def case(name, category, inputs, got, want):
    ok = got == want
    d = hashlib.sha256(
        json.dumps([name, inputs, got, want], sort_keys=True).encode()
    ).hexdigest()
    RESULTS.append(ok)
    print(
        f"case={name} category={category} input={json.dumps(inputs, sort_keys=True)} "
        f"observed={got} expected={want} status={'PASS' if ok else 'FAIL'} sha256={d}"
    )


def seeded_keypair(kem, seed_byte):
    kem.set_drbg_seed(bytes([seed_byte]) * 48)
    return kem.keygen()


def main():
    # Parameter-set sizes, FIPS 203 Table 2 (ek / dk / ct / shared secret)
    for kem, name, sizes in [
        (ML_KEM_512, "ML-KEM-512", (800, 1632, 768, 32)),
        (ML_KEM_768, "ML-KEM-768", (1184, 2400, 1088, 32)),
        (ML_KEM_1024, "ML-KEM-1024", (1568, 3168, 1568, 32)),
    ]:
        ek, dk = seeded_keypair(kem, 0x11)
        kem.set_drbg_seed(b"\x22" * 48)
        secret, ct = kem.encaps(ek)
        case(f"sizes-{name}", "acceptance",
             {"ek": len(ek), "dk": len(dk), "ct": len(ct), "secret": len(secret)},
             (len(ek), len(dk), len(ct), len(secret)), sizes)
        case(f"valid-decapsulation-{name}", "acceptance",
             {"ct_sha256": digest(ct), "secret_sha256": digest(secret)},
             kem.decaps(dk, ct) == secret, True)

    kem = ML_KEM_768
    ek, dk = seeded_keypair(kem, 0x07)
    kem.set_drbg_seed(b"\x09" * 48)
    secret, ct = kem.encaps(ek)
    case("deterministic-seed-reproducible", "acceptance",
         {"ek_sha256": digest(ek), "ct_sha256": digest(ct)},
         digest(ek), digest(seeded_keypair(kem, 0x07)[0]))

    # Implicit rejection: modified ciphertext, correct length, no error
    for label, mutate in [
        ("first-byte", lambda b: bytes([b[0] ^ 1]) + b[1:]),
        ("last-byte", lambda b: b[:-1] + bytes([b[-1] ^ 0x80])),
        ("middle-byte", lambda b: b[:544] + bytes([b[544] ^ 0xFF]) + b[545:]),
        ("all-zero-ciphertext", lambda b: bytes(len(b))),
    ]:
        bad = mutate(ct)
        rejected = kem.decaps(dk, bad)  # must not raise
        case(f"implicit-rejection-{label}", "negative",
             {"bad_ct_sha256": digest(bad),
              "rejected_secret_sha256": digest(rejected)},
             (len(rejected), rejected == secret), (32, False))
        # Deterministic: same bad ciphertext -> same rejected secret
        case(f"implicit-rejection-deterministic-{label}", "negative",
             {"bad_ct_sha256": digest(bad)},
             kem.decaps(dk, bad) == rejected, True)

    # Wrong decapsulation key: implicit rejection, not an error
    _, dk_wrong = seeded_keypair(kem, 0x33)
    wrong = kem.decaps(dk_wrong, ct)
    case("wrong-decapsulation-key-implicit-rejection", "negative",
         {"wrong_secret_sha256": digest(wrong)},
         (len(wrong), wrong == secret), (32, False))

    # Constant-shape output: every decapsulation returns 32 bytes
    shapes = {len(kem.decaps(dk, ct)), len(kem.decaps(dk, bytes(len(ct)))),
              len(kem.decaps(dk_wrong, ct))}
    case("constant-shape-output", "acceptance",
         {"output_lengths": sorted(shapes)}, sorted(shapes), [32])

    # Length/type validation is explicit, distinct from implicit rejection
    for label, fn in [
        ("truncated-ciphertext", lambda: kem.decaps(dk, ct[:-1])),
        ("extended-ciphertext", lambda: kem.decaps(dk, ct + b"\x00")),
        ("empty-ciphertext", lambda: kem.decaps(dk, b"")),
        ("malformed-encapsulation-key-short", lambda: kem.encaps(ek[:-1])),
        ("malformed-encapsulation-key-long", lambda: kem.encaps(ek + b"\x00")),
        ("malformed-decapsulation-key", lambda: kem.decaps(dk[:-1], ct)),
    ]:
        try:
            fn()
            outcome = "no-error"
        except ValueError:
            outcome = "ValueError"
        case(label, "negative", {"case": label}, outcome, "ValueError")

    # All-zero encapsulation key of correct length: encapsulates
    # (modulus check behaviour documented in the index, not asserted safe)
    kem.set_drbg_seed(b"\x44" * 48)
    z_secret, z_ct = kem.encaps(bytes(len(ek)))
    case("zero-encapsulation-key-shape", "negative",
         {"ct_sha256": digest(z_ct)},
         (len(z_secret), len(z_ct)), (32, 1088))

    # Integrity manifest
    root = pathlib.Path(__file__).resolve().parents[1]
    recorded = {}
    manifest = root / "evidence" / "SHA256SUMS"
    if manifest.exists():
        for line in manifest.read_text().splitlines():
            d, _, path = line.partition("  ")
            recorded[path.strip()] = d
    for name in ["README.md", "EVIDENCE-INDEX.md", "SAFETY-BOUNDARY.md"]:
        actual = hashlib.sha256((root / name).read_bytes()).hexdigest()
        case(f"manifest-{name}", "integrity",
             {"file": name, "sha256": actual}, actual, recorded.get(name, ""))
    tampered = hashlib.sha256((root / "README.md").read_bytes() + b"tamper").hexdigest()
    case("manifest-tamper-detected", "integrity",
         {"file": "README.md", "tampered_sha256": tampered},
         tampered != recorded.get("README.md"), True)
    print(f"manifest-tamper recorded={recorded.get('README.md')} actual={tampered}")

    print(f"cases={len(RESULTS)} passed={sum(RESULTS)}")
    print("harness=PASS" if all(RESULTS) else "harness=FAIL")
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
