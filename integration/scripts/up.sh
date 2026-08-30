#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
cd "$repo_root"

mkdir -p integration/runtime/telemetry evidence/definitive
go run ./cmd/ztpki --output integration/runtime/pki --validity 30m
docker compose -f integration/compose.yaml up -d --build --force-recreate

printf '%s\n' 'Definitive integration laneを起動しました。ContainerとNetworkは削除していません。'
