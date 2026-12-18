#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
  .venv/bin/pip -q install -r requirements.txt
fi
if [ -f evidence/SHA256SUMS ]; then
  sha256sum -c evidence/SHA256SUMS
fi
.venv/bin/python harness/model.py | tee evidence/harness.log
grep -q '^harness=PASS$' evidence/harness.log
sha256sum README.md EVIDENCE-INDEX.md SAFETY-BOUNDARY.md ENVIRONMENT.md \
  requirements.txt harness/model.py evidence/harness.log > evidence/SHA256SUMS
sha256sum -c evidence/SHA256SUMS
