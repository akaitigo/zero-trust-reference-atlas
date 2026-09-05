#!/bin/sh
set -eu

repository_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repository_root"

cleanup() {
  docker compose -f integration/compose.yaml -p zero-trust-definitive-lab down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

integration/scripts/up.sh
run_input=$(mktemp -d /private/tmp/zero-trust-tranche-002.XXXXXX)
GOCACHE="$repository_root/.cache/go-build" go run ./cmd/ztdedicated --tranche-id zt-tranche-002 --output "$run_input"
python3 scripts/report_dedicated_tranche.py --tranche-id zt-tranche-002 --run-input "$run_input"
python3 scripts/generate_reference_proofs.py
python3 scripts/generate_evidence_dependency.py \
  --record-rerun run.dedicated-tranches \
  --record-rerun run.reference-proofs \
  --record-rerun run.closure-plan
