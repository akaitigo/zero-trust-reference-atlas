#!/bin/sh
set -eu

repository_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repository_root"

required_services="keycloak notification opa openfga posture authz authz-openfga resource envoy envoy-openfga otel runner"
run_input=$(mktemp -d /private/tmp/zero-trust-tranche-005.XXXXXX)
minimum_free_bytes=6442450944
exclusive_slot_grant=${ZERO_TRUST_TRANCHE_005_EXCLUSIVE_SLOT:-}
observed_free_bytes_before_start=$(df -Pk / | awk 'NR==2 {print $4 * 1024}')

if [ "$exclusive_slot_grant" != "granted" ]; then
  printf '%s\n' "exclusive heavy runtime slot not granted for zt-tranche-005" >&2
  exit 2
fi

case "$observed_free_bytes_before_start" in
  ''|*[!0-9]*)
    printf '%s\n' "preflight free-bytes probe returned a non-numeric value" >&2
    exit 2
    ;;
esac

if [ "$observed_free_bytes_before_start" -lt "$minimum_free_bytes" ]; then
  printf '%s\n' "insufficient free bytes for zt-tranche-005: observed=${observed_free_bytes_before_start} minimum=${minimum_free_bytes}" >&2
  exit 2
fi

cleanup() {
  docker compose -f integration/compose.yaml down >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

printf '%s\n' "preflight-capacity-report exclusive_slot_grant=${exclusive_slot_grant} minimum_free_bytes=${minimum_free_bytes} free_bytes=${observed_free_bytes_before_start} services=${required_services} runner=zt-tranche-005 reporter=zt-tranche-005 evidence_root=evidence/scenarios/dedicated-runtime-tranches/zt-tranche-005"
integration/scripts/up.sh
docker compose -f integration/compose.yaml ps ${required_services} >/dev/null
GOCACHE="$repository_root/.cache/go-build" go run ./cmd/ztdedicated --tranche-id zt-tranche-005 --output "$run_input"
python3 scripts/report_dedicated_tranche.py --tranche-id zt-tranche-005 --run-input "$run_input"
python3 scripts/generate_reference_proofs.py
python3 scripts/generate_evidence_dependency.py \
  --record-rerun run.dedicated-tranches \
  --record-rerun run.reference-proofs \
  --record-rerun run.closure-plan
