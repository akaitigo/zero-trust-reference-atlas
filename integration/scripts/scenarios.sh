#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
cd "$repo_root"

integration/scripts/up.sh >/dev/null

go run ./cmd/ztintegration \
  --compose integration/compose.yaml \
  --output evidence/definitive/integration-scenarios.json

python3 scripts/generate_evidence_dependency.py \
  --record-rerun run.container-integration \
  --record-rerun run.closure-plan
