#!/usr/bin/env python3
"""Downgrade / negotiation policy model for hybrid peer handshake.

Policy: a peer that advertises hybrid support (capability bit in the
signed handshake headers) MUST negotiate hybrid; a classical-only
result for such a peer is a downgrade and is rejected. Peers with no
hybrid capability are accepted classical-only during migration, but
flagged. The negotiated result is bound into the session signature
transcript, so stripping the hybrid offer in transit changes the
transcript and fails signature verification (modelled here as a
transcript-hash mismatch).
"""
import hashlib
import json

CASES = [
    # name, peer_advertises_hybrid, negotiated, transcript_intact, expected
    ("hybrid-both", True, "x25519+mlkem768", True, "ACCEPT hybrid"),
    ("downgrade-stripped", True, "x25519", True, "REJECT downgrade"),
    ("legacy-peer", False, "x25519", True, "ACCEPT classical-legacy-flagged"),
    ("transcript-tampered", True, "x25519+mlkem768", False,
     "REJECT transcript-mismatch"),
    ("unknown-group", True, "unknown-group", True, "REJECT unknown-group"),
]
KNOWN = {"x25519", "x25519+mlkem768", "x25519+mlkem1024"}


def negotiate(advertises_hybrid, negotiated, transcript_intact):
    if negotiated not in KNOWN:
        return "REJECT unknown-group"
    if not transcript_intact:
        return "REJECT transcript-mismatch"
    if advertises_hybrid and negotiated == "x25519":
        return "REJECT downgrade"
    if negotiated == "x25519":
        return "ACCEPT classical-legacy-flagged"
    return "ACCEPT hybrid"


if __name__ == "__main__":
    ok = True
    for name, adv, neg, intact, expected in CASES:
        transcript = json.dumps(
            {"advertises_hybrid": adv, "negotiated": neg},
            sort_keys=True).encode()
        digest = hashlib.sha256(transcript).hexdigest()
        result = negotiate(adv, neg, intact)
        passed = result == expected
        ok = ok and passed
        print(f"case={name} advertises_hybrid={adv} negotiated={neg} "
              f"transcript_intact={intact} transcript_sha256={digest} "
              f"result={result} expected={expected} "
              f"{'PASS' if passed else 'FAIL'}")
    print(f"negotiation={'PASS' if ok else 'FAIL'}")
    raise SystemExit(0 if ok else 1)
