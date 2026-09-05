#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
cd "$repo_root"

go run ./cmd/ztpki --output integration/runtime/pki --validity 30m
docker compose -f integration/compose.yaml restart resource envoy

printf '%s\n' 'Workload credentialをrotationし、ResourceとEnvoyを再起動しました。Volumeは削除していません。'
