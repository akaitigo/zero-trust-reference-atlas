#!/usr/bin/env python3
"""tranche-005を未実行の専用Runtime計画として決定論的に生成する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "inventory/tranche-005-runtime-plan.json"
SCHEMA = "schemas/tranche-runtime-plan.schema.json"
FIXTURE = "fixtures/tranche-005/plan-negative.fixture.json"
TRANCHE_ID = "zt-tranche-005"
PROFILES = ["keycloak-opa-envoy-otel", "keycloak-openfga-envoy-otel"]
BEHAVIORS = [
    "data.in-transit",
    "device.inventory-binding",
    "device.posture-outage",
    "device.quarantine-remediation",
]
RUNNER = "cmd/ztdedicated/main.go"
REPORTER = "scripts/report_dedicated_tranche.py"
HARNESS = "integration/scripts/tranche-005.sh"
ORACLES = {
    "data.in-transit": {
        "assertions": [
            "plaintext-or-untrusted-transport-rejected",
            "mtls-peer-identity-validated",
            "authorized-encrypted-path-remains-available",
        ],
        "failure_stimulus": "attempt protected-resource access without a trusted transport identity",
    },
    "device.inventory-binding": {
        "assertions": [
            "request-device-and-inventory-identity-mismatch-rejected",
            "matching-inventory-bound-path-remains-available",
            "decision-correlates-device-identity",
        ],
        "failure_stimulus": "present a valid subject token with a mismatched device inventory identity",
    },
    "device.posture-outage": {
        "assertions": [
            "unavailable-or-stale-posture-does-not-permit",
            "failure-mode-is-explicit-and-policy-bound",
            "posture-recovery-requires-fresh-evaluation",
        ],
        "failure_stimulus": "make the posture signal unavailable for a protected request",
    },
    "device.quarantine-remediation": {
        "assertions": [
            "quarantined-device-denied-protected-resource",
            "remediation-path-remains-available",
            "quarantine-cannot-bypass-policy-enforcement",
        ],
        "failure_stimulus": "request a protected resource from a quarantined device while probing the remediation path",
    },
}


def sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def binding(relative: str) -> dict[str, str]:
    return {"path": relative, "digest": sha(ROOT / relative)}


def load_json(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def runtime_readiness() -> dict[str, Any]:
    runner = (ROOT / RUNNER).read_text(encoding="utf-8")
    runner_accepts = re.search(r'case\s+[^\n]*"zt-tranche-005"', runner) is not None
    supported_tranches = sorted(set(re.findall(r'"(zt-tranche-\d+)"', runner)))
    fail_closed = (
        'fmt.Fprintln(os.Stderr, "エラー: unsupported tranche:", trancheID)' in runner
        and "os.Exit(2)" in runner
    )
    harness_present = (ROOT / HARNESS).is_file() and not (ROOT / HARNESS).is_symlink()
    handlers = [
        {"behavior_id": behavior_id, "implemented": f'case "{behavior_id}":' in runner}
        for behavior_id in BEHAVIORS
    ]
    blockers = []
    if not runner_accepts:
        blockers.append(
            {
                "id": "gap.tranche-005.runner-selection",
                "path": RUNNER,
                "required": "zt-tranche-005をfailure Scenarioとして明示受理するrunner選択",
            }
        )
    if not harness_present:
        blockers.append(
            {
                "id": "gap.tranche-005.harness",
                "path": HARNESS,
                "required": "隔離compose起動からatomic reporterまでを固定する専用Harness",
            }
        )
    missing_handlers = [item["behavior_id"] for item in handlers if not item["implemented"]]
    if missing_handlers:
        blockers.append(
            {
                "id": "gap.tranche-005.dedicated-handlers",
                "path": RUNNER,
                "required": "4 Behavior固有の刺激・Oracle・回復検証handler",
                "behavior_ids": missing_handlers,
            }
        )
    ready = runner_accepts and harness_present and not missing_handlers
    compose = yaml.safe_load((ROOT / "integration/compose.yaml").read_text(encoding="utf-8"))
    return {
        "ready": ready,
        "runner_accepts_tranche": runner_accepts,
        "harness_present": harness_present,
        "dedicated_surface_handlers": handlers,
        "blockers": blockers,
        "execution_route": {
            "harness_path": HARNESS,
            "runner_path": RUNNER,
            "reporter_path": REPORTER,
            "compose_path": "integration/compose.yaml",
            "compose_project": "zero-trust-definitive-lab",
            "required_services": list(compose["services"]),
            "runner_command": "go run ./cmd/ztdedicated --tranche-id zt-tranche-005 --output <staging-directory>",
            "reporter_command": "python3 scripts/report_dedicated_tranche.py --tranche-id zt-tranche-005 --run-input <staging-directory>",
            "evidence_root": "evidence/scenarios/dedicated-runtime-tranches/zt-tranche-005",
        },
        "planned_runner_selection_contract": {
            "path": RUNNER,
            "requested_tranche_id": TRANCHE_ID,
            "requested_scenario": "failure",
            "required_cli_flags": ["--tranche-id", "--output"],
            "supported_tranche_ids": supported_tranches,
            "requested_tranche_supported": runner_accepts,
            "unsupported_tranche_fail_closed": fail_closed,
            "status": "supported-unverified" if runner_accepts else "missing-tranche-case",
        },
        "planned_harness_contract": {
            "path": HARNESS,
            "present": harness_present,
            "status": "missing" if not harness_present else "present-unverified",
            "required_phases": [
                "preflight-capacity-report",
                "compose-up",
                "service-health-check",
                "dedicated-runner-execution",
                "atomic-reporter-publication",
                "compose-down",
            ],
            "publish_contract": {
                "atomic_publish_required": True,
                "retain_prior_success_on_failure": True,
                "mixed-generation_forbidden": True,
            },
        },
        "execution_prerequisites": {
            "heavy_runtime_allowed_now": False,
            "preflight_status": "blocked",
            "compose_start_requires_explicit_slot": True,
            "compose_start_requires_capacity_report": True,
            "minimum_free_bytes": None,
            "blocked_reasons": [
                {
                    "id": "gap.tranche-005.preflight.heavy-slot",
                    "required": "専用heavy runtime slotが明示割当されるまでcomposeを開始しない",
                },
                {
                    "id": "gap.tranche-005.preflight.capacity-floor",
                    "required": "minimum_free_bytesを文書化するまで容量不足判定を解除しない",
                },
                {
                    "id": "gap.tranche-005.preflight.capacity-report",
                    "required": "free bytesとservice/command/evidence rootを同一preflight reportへ固定する",
                },
            ],
            "required_capacity_report_fields": [
                "observed_free_bytes_before_start",
                "compose_services",
                "runner_command",
                "reporter_command",
                "evidence_root",
            ],
        },
    }


def build_document() -> dict[str, Any]:
    closure = load_json("evidence/scenarios/closure-plan.json")
    matrix = yaml.safe_load((ROOT / "verification.matrix.yaml").read_text(encoding="utf-8"))
    tranche = next(item for item in closure["tranches"] if item["id"] == TRANCHE_ID)
    matrix_by_id = {item["proof_obligation_id"]: item for item in matrix["rows"]}
    cells = []
    for row_id in tranche["row_ids"]:
        row = matrix_by_id[row_id]
        behavior_id = row["behavior_id"]
        for profile in PROFILES:
            cells.append(
                {
                    "id": f"cell.{behavior_id}.failure.{profile}",
                    "proof_obligation_id": row_id,
                    "behavior_id": behavior_id,
                    "scenario": "failure",
                    "variant_profile_id": profile,
                    "status": "planned",
                    "completion_eligible": False,
                    "semantic_credit": 0,
                    "authority_atomic_binding": None,
                    "execution_contract": {
                        "dedicated_runtime_required": True,
                        "first_attempt_required": True,
                        "attempts": 1,
                        "retries": 0,
                        "atomic_publish_required": True,
                        "retain_prior_success_on_failure": True,
                    },
                    "required_runtime_roles": ["identity", "policy", "enforcement", "telemetry"],
                    "required_artifacts": ["token", "decision", "log", "trace", "metric"],
                    "required_bindings": ["source_digest", "harness_digest", "runtime_identity"],
                    "oracle": {
                        "id": f"oracle.{behavior_id}.failure.{profile}",
                        "dedicated": True,
                        **ORACLES[behavior_id],
                    },
                }
            )
    return {
        "schema_version": 1,
        "id": "zero-trust-tranche-005-runtime-plan-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "tranche_id": TRANCHE_ID,
        "status": "planned-runtime-required",
        "runtime_execution_performed": False,
        "compose_started": False,
        "human_review_performed": False,
        "semantic_credit": 0,
        "completion_effect": "none",
        "bindings": {
            "schema": binding(SCHEMA),
            "negative_fixture": binding(FIXTURE),
            "closure_plan": binding("evidence/scenarios/closure-plan.json"),
            "scenario_index": binding("evidence/scenarios/index.json"),
            "verification_matrix": binding("verification.matrix.yaml"),
            "root_candidate": binding("inventory/core-v2-root-candidate.json"),
            "prior_tranche_contract": binding("evidence/contracts/tranche-004.contract.json"),
            "reference_system": binding("integration/reference-system.yaml"),
            "compose_definition": binding("integration/compose.yaml"),
            "dedicated_runtime_runner": binding(RUNNER),
            "dedicated_tranche_reporter": binding(REPORTER),
            "identity_device_runtime": binding("cmd/ztcomponent/main.go"),
            "opa_policy": binding("integration/opa/zero_trust.rego"),
            "openfga_contract": binding("integration/openfga/README.md"),
        },
        "runtime_readiness": runtime_readiness(),
        "counts": {
            "behavior_rows": 4,
            "variant_profiles": 2,
            "required_cells": 8,
            "runtime_closed_cells": 0,
            "runtime_gap_cells": 8,
            "completion_eligible_cells": 0,
        },
        "cells": cells,
    }


def render() -> bytes:
    return (json.dumps(build_document(), ensure_ascii=False, indent=2) + "\n").encode()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = render()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != data:
            raise RuntimeError("tranche-005 runtime planがstaleです")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        temporary = OUTPUT.with_suffix(".json.tmp")
        temporary.write_bytes(data)
        os.replace(temporary, OUTPUT)
    print("tranche-005計画検証済み: behaviors=4 variants=2 cells=8 runtime=false semantic-credit=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
