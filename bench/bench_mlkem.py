#!/usr/bin/env python3
"""ML-KEM-768/1024 size + timing benchmark (FIPS 203).

Uses kyber-py (pure Python) so it runs anywhere; timings are therefore
an upper bound, NOT native-code performance. Sizes are exact per
FIPS 203 Table 2 and asserted. Also verifies encaps/decaps agreement
and implicit rejection (tampered ciphertext -> different secret, no
error), per FIPS 203 decapsulation behaviour.
"""
import hashlib
import statistics
import time

from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

# FIPS 203 Table 2: (encapsulation key, ciphertext, shared secret) bytes
EXPECTED = {"ML-KEM-768": (1184, 1088, 32), "ML-KEM-1024": (1568, 1568, 32)}
N = 20


def bench(name, kem):
    ek, dk = kem.keygen()
    ss, ct = kem.encaps(ek)
    assert kem.decaps(dk, ct) == ss, "decaps mismatch"
    bad = bytearray(ct)
    bad[0] ^= 1
    ss_bad = kem.decaps(dk, bytes(bad))
    implicit_rejection = ss_bad != ss
    sizes = (len(ek), len(ct), len(ss))
    assert sizes == EXPECTED[name], (name, sizes)
    print(f"{name} ek_bytes={sizes[0]} ct_bytes={sizes[1]} ss_bytes={sizes[2]}")
    print(f"{name} decaps_agrees=True implicit_rejection={implicit_rejection}")
    print(f"{name} ek_sha256={hashlib.sha256(ek).hexdigest()}")
    for op, fn in [("keygen", lambda: kem.keygen()),
                   ("encaps", lambda: kem.encaps(ek)),
                   ("decaps", lambda: kem.decaps(dk, ct))]:
        times = []
        for _ in range(N):
            t0 = time.perf_counter()
            fn()
            times.append((time.perf_counter() - t0) * 1000)
        print(f"{name} {op}_ms_median={statistics.median(times):.3f} "
              f"min={min(times):.3f} n={N}")
    # Hybrid handshake size model: X25519 share (32) + ML-KEM ek/ct
    print(f"{name} hybrid_client_hello_key_share_bytes={32 + sizes[0]}")
    print(f"{name} hybrid_server_key_share_bytes={32 + sizes[1]}")


if __name__ == "__main__":
    print("implementation=kyber-py pure-python (timings are upper bound)")
    bench("ML-KEM-768", ML_KEM_768)
    bench("ML-KEM-1024", ML_KEM_1024)
    print("bench=PASS")
