# Postfiatd PQ peer-handshake migration assessment

Commit-pinned assessment of postfiatd's peer handshake, node identity
keys, and TLS transport, with a hybrid classical + ML-KEM migration
design. Pinned upstream: postfiatorg/postfiatd
`0085a1ff885d6a446369cf73a4430f75af22be55`.

- `assessment.md` — inventory with file:line permalinks, migration
  phases, severity findings, remediation order, unmeasured items.
- `bench/bench_mlkem.py` — ML-KEM-768/1024 sizes (asserted vs
  FIPS 203 Table 2), encaps/decaps agreement, implicit rejection,
  timing upper bounds (kyber-py pure Python), hybrid share sizes.
- `negotiation/negotiate.py` — five downgrade/negotiation policy
  cases with transcript hashes.
- `evidence/` — unedited logs + SHA256SUMS.

Reproduce from a clean clone:

```bash
bash run_all.sh
```

Creates a local venv, installs pinned `kyber-py==1.2.0`, runs bench +
negotiation, checksums evidence. CI runs the same on a clean runner.
