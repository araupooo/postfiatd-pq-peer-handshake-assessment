#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv
.venv/bin/pip install -q "kyber-py==1.2.0"
.venv/bin/python bench/bench_mlkem.py | tee evidence/bench.log
python3 negotiation/negotiate.py | tee evidence/negotiation.log
( cd evidence && sha256sum bench.log negotiation.log > SHA256SUMS )
cat evidence/SHA256SUMS
echo "run_all=PASS"
