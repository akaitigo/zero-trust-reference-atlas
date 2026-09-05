#!/usr/bin/env python3
"""tranche-005を未実行の専用Runtime計画として決定論的に生成する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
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
HARNESS_PARENT_ENTRYPOINT = "integration/scripts/up.sh"
EXCLUSIVE_SLOT_ENV = "ZERO_TRUST_TRANCHE_005_EXCLUSIVE_SLOT"
EXCLUSIVE_SLOT_REQUIRED_VALUE = "granted"
MINIMUM_FREE_BYTES = 6 * 1024 * 1024 * 1024
OBSERVED_FREE_BYTES_COMMAND = "df -Pk / | awk 'NR==2 {print $4 * 1024}'"
REFERENCE_HARNESS_SCRIPTS = [
    "integration/scripts/tranche-001.sh",
    "integration/scripts/tranche-002.sh",
    "integration/scripts/tranche-003.sh",
    "integration/scripts/tranche-004.sh",
    "integration/scripts/tranche-014.sh",
    "integration/scripts/tranche-024.sh",
    "integration/scripts/tranche-047.sh",
    "integration/scripts/tranche-070.sh",
]
POST_RUN_REFRESH_RUN_IDS = [
    "run.dedicated-tranches",
    "run.reference-proofs",
    "run.closure-plan",
]
POST_RUN_REQUIRED_OUTPUTS = [
    "evidence/scenarios/dedicated-runtime-tranches/zt-tranche-005/results.json",
    "evidence/scenarios/index.json",
    "evidence/scenarios/closure-plan.json",
    "evidence/dependency-graph.json",
    "evidence/rerun-ledger.json",
]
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
HANDLER_FUNCTIONS = {
    "data.in-transit": "runDataInTransitCell",
    "device.inventory-binding": "runDeviceInventoryBindingCell",
    "device.posture-outage": "runDevicePostureOutageCell",
    "device.quarantine-remediation": "runDeviceQuarantineRemediationCell",
}


def go_env() -> dict[str, str]:
    return {
        **os.environ,
        "GOCACHE": str(ROOT / ".cache/go-build"),
        "GOMODCACHE": str(ROOT / ".cache/go-mod"),
    }


def sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def binding(relative: str) -> dict[str, str]:
    return {"path": relative, "digest": sha(ROOT / relative)}


def load_json(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def load_runner_selection_contract() -> dict[str, Any]:
    result = subprocess.run(
        ["go", "run", "./cmd/ztdedicated", "--print-dispatch-contract"],
        cwd=ROOT,
        env=go_env(),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"runner dispatch contract introspection failed: {result.stderr.strip() or result.stdout.strip()}")
    return json.loads(result.stdout)


def runtime_readiness() -> dict[str, Any]:
    runner = (ROOT / RUNNER).read_text(encoding="utf-8")
    runner_contract = load_runner_selection_contract()
    runner_accepts = runner_contract["requested_tranche_supported"]
    harness_file = ROOT / HARNESS
    harness_exists = harness_file.is_file() and not harness_file.is_symlink()
    harness_script = harness_file.read_text(encoding="utf-8") if harness_exists else ""
    handlers = [
        {
            "behavior_id": behavior_id,
            "path": RUNNER,
            "source_digest": sha(ROOT / RUNNER),
            "dispatch_case": f'case "{behavior_id}":',
            "handler_function": HANDLER_FUNCTIONS[behavior_id],
            "required_assertions": ORACLES[behavior_id]["assertions"],
            "implemented": (
                f'case "{behavior_id}":' in runner
                and f"func {HANDLER_FUNCTIONS[behavior_id]}(" in runner
            ),
        }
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
    compose = yaml.safe_load((ROOT / "integration/compose.yaml").read_text(encoding="utf-8"))
    required_services = list(compose["services"])
    harness_service_scope_bound = all(service in harness_script for service in required_services)
    harness_staging_root_confined = "/private/tmp/zero-trust-tranche-005.XXXXXX" in harness_script and 'mktemp -d /private/tmp/zero-trust-tranche-005.XXXXXX' in harness_script
    harness_live_root_write_forbidden = '--output "$run_input"' in harness_script and "evidence/scenarios/dedicated-runtime-tranches/zt-tranche-005" not in harness_script.partition("--output")[2]
    harness_cleanup_declared = "docker compose -f integration/compose.yaml down" in harness_script and "trap cleanup EXIT INT TERM" in harness_script
    harness_runner_declared = 'go run ./cmd/ztdedicated --tranche-id zt-tranche-005 --output "$run_input"' in harness_script
    harness_reporter_declared = 'python3 scripts/report_dedicated_tranche.py --tranche-id zt-tranche-005 --run-input "$run_input"' in harness_script
    harness_exclusive_slot_gate_declared = (
        f'exclusive_slot_grant=${{{EXCLUSIVE_SLOT_ENV}:-}}' in harness_script
        and 'if [ "$exclusive_slot_grant" != "granted" ]; then' in harness_script
        and "exclusive heavy runtime slot not granted for zt-tranche-005" in harness_script
    )
    harness_minimum_free_bytes_declared = (
        f"minimum_free_bytes={MINIMUM_FREE_BYTES}" in harness_script
    )
    harness_capacity_check_declared = (
        f"observed_free_bytes_before_start=$({OBSERVED_FREE_BYTES_COMMAND})" in harness_script
        and 'if [ "$observed_free_bytes_before_start" -lt "$minimum_free_bytes" ]; then' in harness_script
        and "insufficient free bytes for zt-tranche-005" in harness_script
    )
    harness_preflight_report_declared = (
        "preflight-capacity-report " in harness_script
        and "exclusive_slot_grant=${exclusive_slot_grant}" in harness_script
        and "minimum_free_bytes=${minimum_free_bytes}" in harness_script
        and "free_bytes=${observed_free_bytes_before_start}" in harness_script
    )
    harness_present = harness_exists and all(
        [
            harness_service_scope_bound,
            harness_staging_root_confined,
            harness_live_root_write_forbidden,
            harness_cleanup_declared,
            harness_runner_declared,
            harness_reporter_declared,
            harness_exclusive_slot_gate_declared,
            harness_minimum_free_bytes_declared,
            harness_capacity_check_declared,
            harness_preflight_report_declared,
        ]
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
    implementation_ready = runner_accepts and harness_present and not missing_handlers
    execution_prerequisites = {
        "heavy_runtime_allowed_now": False,
        "preflight_status": "blocked",
        "compose_start_requires_explicit_slot": True,
        "compose_start_requires_capacity_report": True,
        "minimum_free_bytes": MINIMUM_FREE_BYTES,
        "blocked_reasons": [
            {
                "id": "gap.tranche-005.preflight.heavy-slot",
                "required": f"{EXCLUSIVE_SLOT_ENV}={EXCLUSIVE_SLOT_REQUIRED_VALUE} のsame-run grantが得られるまでcomposeを開始しない",
            },
            {
                "id": "gap.tranche-005.preflight.capacity-check",
                "required": f"same-run preflightで observed_free_bytes_before_start >= {MINIMUM_FREE_BYTES} を確認するまでcomposeを開始しない",
            },
            {
                "id": "gap.tranche-005.preflight.capacity-report",
                "required": "exclusive slot / minimum_free_bytes / free bytes / service / command / evidence root を同一preflight reportへ固定する",
            },
        ],
        "required_capacity_report_fields": [
            "exclusive_slot_grant",
            "minimum_free_bytes",
            "observed_free_bytes_before_start",
            "compose_services",
            "runner_command",
            "reporter_command",
            "evidence_root",
        ],
    }
    return {
        "ready": implementation_ready and execution_prerequisites["preflight_status"] == "ready",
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
        "planned_runner_selection_contract": runner_contract,
        "planned_harness_contract": {
            "path": HARNESS,
            "present": harness_exists,
            "status": (
                "missing" if not harness_exists else "present-unverified" if harness_present else "present-invalid"
            ),
            "script_digest": sha(ROOT / HARNESS) if harness_exists else None,
            "directory_binding": binding(HARNESS_PARENT_ENTRYPOINT),
            "reference_entrypoints": [binding(path) for path in REFERENCE_HARNESS_SCRIPTS],
            "required_services": required_services,
            "staging_root_template": "/private/tmp/zero-trust-tranche-005.XXXXXX",
            "forbidden_output_prefix": "evidence/scenarios/dedicated-runtime-tranches/zt-tranche-005",
            "service_scope_bound": harness_service_scope_bound,
            "staging_root_confined": harness_staging_root_confined,
            "live_root_write_forbidden": harness_live_root_write_forbidden,
            "compose_cleanup_declared": harness_cleanup_declared,
            "runner_command_declared": harness_runner_declared,
            "reporter_command_declared": harness_reporter_declared,
            "exclusive_slot_gate_declared": harness_exclusive_slot_gate_declared,
            "minimum_free_bytes_declared": harness_minimum_free_bytes_declared,
            "capacity_check_declared": harness_capacity_check_declared,
            "preflight_report_declared": harness_preflight_report_declared,
            "preflight_contract": {
                "exclusive_slot_env": EXCLUSIVE_SLOT_ENV,
                "exclusive_slot_required_value": EXCLUSIVE_SLOT_REQUIRED_VALUE,
                "minimum_free_bytes": MINIMUM_FREE_BYTES,
                "observed_free_bytes_command": OBSERVED_FREE_BYTES_COMMAND,
                "required_report_fields": [
                    "exclusive_slot_grant",
                    "minimum_free_bytes",
                    "observed_free_bytes_before_start",
                    "compose_services",
                    "runner_command",
                    "reporter_command",
                    "evidence_root",
                ],
                "fail_closed_on_missing_slot": True,
                "fail_closed_on_slot_mismatch": True,
                "fail_closed_on_capacity_below_minimum": True,
                "same_run_capacity_binding_required": True,
            },
            "single_run_contract": {
                "runner_invocations": 1,
                "reporter_invocations": 1,
                "exact_cells": 8,
                "attempts_per_cell": 1,
                "retries": 0,
                "same_run_identity_field": "run_session_id",
                "shared_tranche_id": TRANCHE_ID,
                "required_variant_profiles": PROFILES,
                "required_behavior_ids": BEHAVIORS,
                "runner_command": "go run ./cmd/ztdedicated --tranche-id zt-tranche-005 --output <staging-directory>",
                "reporter_command": "python3 scripts/report_dedicated_tranche.py --tranche-id zt-tranche-005 --run-input <staging-directory>",
            },
            "post_run_refresh_contract": {
                "commands": [
                    "python3 scripts/generate_reference_proofs.py",
                    "python3 scripts/generate_evidence_dependency.py --record-rerun run.dedicated-tranches --record-rerun run.reference-proofs --record-rerun run.closure-plan",
                ],
                "run_ids": POST_RUN_REFRESH_RUN_IDS,
                "required_outputs": POST_RUN_REQUIRED_OUTPUTS,
            },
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
                "publish_on_full_pass_only": True,
                "retain_prior_success_on_failure": True,
                "mixed-generation_forbidden": True,
                "same_run_identity_required": True,
            },
        },
        "execution_prerequisites": execution_prerequisites,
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
