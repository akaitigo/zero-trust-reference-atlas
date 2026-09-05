#!/usr/bin/env python3

from __future__ import annotations

import copy
import json
import unittest

import generate_tranche_005_plan as generator
import verify_tranche_005_plan as verifier


def assign(target: dict, field: str, value) -> None:
    parts = field.split(".")
    current = target
    for part in parts[:-1]:
        current = current[int(part)] if isinstance(current, list) else current[part]
    final = parts[-1]
    if isinstance(current, list):
        current[int(final)] = value
    else:
        current[final] = value


def lookup(target: dict, field: str):
    current = target
    for part in field.split("."):
        current = current[int(part)] if isinstance(current, list) else current[part]
    return current


class Tranche005PlanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.document = generator.build_document()
        cls.fixture = json.loads((generator.ROOT / generator.FIXTURE).read_text(encoding="utf-8"))

    def test_current_plan_remains_open_and_exact(self) -> None:
        verifier.verify_document(copy.deepcopy(self.document))
        self.assertEqual(8, self.document["counts"]["runtime_gap_cells"])
        self.assertEqual(0, self.document["counts"]["runtime_closed_cells"])
        self.assertEqual("none", self.document["completion_effect"])
        readiness = self.document["runtime_readiness"]
        self.assertFalse(readiness["ready"])
        self.assertTrue(readiness["runner_accepts_tranche"])
        self.assertTrue(readiness["harness_present"])
        self.assertEqual(4, len(readiness["dedicated_surface_handlers"]))
        self.assertTrue(all(item["path"] == "cmd/ztdedicated/main.go" for item in readiness["dedicated_surface_handlers"]))
        self.assertTrue(all(item["source_digest"].startswith("sha256:") for item in readiness["dedicated_surface_handlers"]))
        self.assertTrue(all(item["dispatch_case"].startswith('case "') for item in readiness["dedicated_surface_handlers"]))
        self.assertTrue(all(item["handler_function"].startswith("run") for item in readiness["dedicated_surface_handlers"]))
        self.assertTrue(all(len(item["required_assertions"]) == 3 for item in readiness["dedicated_surface_handlers"]))
        self.assertTrue(all(item["implemented"] for item in readiness["dedicated_surface_handlers"]))
        self.assertEqual(0, len(readiness["blockers"]))
        self.assertEqual(
            {
                "path": "cmd/ztdedicated/main.go",
                "requested_tranche_id": "zt-tranche-005",
                "requested_scenario": "failure",
                "required_cli_flags": ["--tranche-id", "--output"],
                "supported_tranche_ids": [
                    "zt-tranche-001",
                    "zt-tranche-002",
                    "zt-tranche-003",
                    "zt-tranche-004",
                    "zt-tranche-005",
                    "zt-tranche-014",
                    "zt-tranche-024",
                    "zt-tranche-047",
                    "zt-tranche-070",
                ],
                "requested_tranche_supported": True,
                "rejects_unknown_flags": True,
                "rejects_duplicate_flags": True,
                "rejects_empty_values": True,
                "rejects_malformed_tranche_ids": True,
                "rejects_positional_args": True,
                "output_requires_explicit_staging_root": True,
                "canonical_live_root_forbidden_prefix": "evidence/scenarios/dedicated-runtime-tranches",
                "unsupported_tranche_fail_closed": True,
                "status": "supported-unverified",
            },
            readiness["planned_runner_selection_contract"],
        )
        self.assertEqual(
            {
                "path": "integration/scripts/tranche-005.sh",
                "present": True,
                "status": "present-unverified",
                "script_digest": self.document["runtime_readiness"]["planned_harness_contract"]["script_digest"],
                "directory_binding": {
                    "path": "integration/scripts/up.sh",
                    "digest": self.document["runtime_readiness"]["planned_harness_contract"]["directory_binding"]["digest"],
                },
                "reference_entrypoints": self.document["runtime_readiness"]["planned_harness_contract"]["reference_entrypoints"],
                "required_services": [
                    "keycloak",
                    "notification",
                    "opa",
                    "openfga",
                    "posture",
                    "authz",
                    "authz-openfga",
                    "resource",
                    "envoy",
                    "envoy-openfga",
                    "otel",
                    "runner",
                ],
                "staging_root_template": "/private/tmp/zero-trust-tranche-005.XXXXXX",
                "forbidden_output_prefix": "evidence/scenarios/dedicated-runtime-tranches/zt-tranche-005",
                "service_scope_bound": True,
                "staging_root_confined": True,
                "live_root_write_forbidden": True,
                "compose_cleanup_declared": True,
                "runner_command_declared": True,
                "reporter_command_declared": True,
                "exclusive_slot_gate_declared": True,
                "minimum_free_bytes_declared": True,
                "capacity_check_declared": True,
                "preflight_report_declared": True,
                "preflight_contract": {
                    "exclusive_slot_env": "ZERO_TRUST_TRANCHE_005_EXCLUSIVE_SLOT",
                    "exclusive_slot_required_value": "granted",
                    "minimum_free_bytes": 6442450944,
                    "observed_free_bytes_command": "df -Pk / | awk 'NR==2 {print $4 * 1024}'",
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
                    "shared_tranche_id": "zt-tranche-005",
                    "required_variant_profiles": [
                        "keycloak-opa-envoy-otel",
                        "keycloak-openfga-envoy-otel",
                    ],
                    "required_behavior_ids": [
                        "data.in-transit",
                        "device.inventory-binding",
                        "device.posture-outage",
                        "device.quarantine-remediation",
                    ],
                    "runner_command": "go run ./cmd/ztdedicated --tranche-id zt-tranche-005 --output <staging-directory>",
                    "reporter_command": "python3 scripts/report_dedicated_tranche.py --tranche-id zt-tranche-005 --run-input <staging-directory>",
                },
                "post_run_refresh_contract": {
                    "commands": [
                        "python3 scripts/generate_reference_proofs.py",
                        "python3 scripts/generate_evidence_dependency.py --record-rerun run.dedicated-tranches --record-rerun run.reference-proofs --record-rerun run.closure-plan",
                    ],
                    "run_ids": [
                        "run.dedicated-tranches",
                        "run.reference-proofs",
                        "run.closure-plan",
                    ],
                    "required_outputs": [
                        "evidence/scenarios/dedicated-runtime-tranches/zt-tranche-005/results.json",
                        "evidence/scenarios/index.json",
                        "evidence/scenarios/closure-plan.json",
                        "evidence/dependency-graph.json",
                        "evidence/rerun-ledger.json",
                    ],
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
            readiness["planned_harness_contract"],
        )
        self.assertEqual(
            {
                "heavy_runtime_allowed_now": False,
                "preflight_status": "blocked",
                "compose_start_requires_explicit_slot": True,
                "compose_start_requires_capacity_report": True,
                "minimum_free_bytes": 6442450944,
                "blocked_reasons": [
                    {
                        "id": "gap.tranche-005.preflight.heavy-slot",
                        "required": "ZERO_TRUST_TRANCHE_005_EXCLUSIVE_SLOT=granted のsame-run grantが得られるまでcomposeを開始しない",
                    },
                    {
                        "id": "gap.tranche-005.preflight.capacity-check",
                        "required": "same-run preflightで observed_free_bytes_before_start >= 6442450944 を確認するまでcomposeを開始しない",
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
            },
            readiness["execution_prerequisites"],
        )
        self.assertEqual([], [item["id"] for item in readiness["blockers"]])

    def test_negative_mutations_are_rejected(self) -> None:
        self.assertEqual(60, len(self.fixture["mutations"]))
        for mutation in self.fixture["mutations"]:
            with self.subTest(mutation=mutation["id"]):
                candidate = copy.deepcopy(self.document)
                if mutation.get("operation") == "remove-last":
                    lookup(candidate, mutation["field"]).pop()
                else:
                    value = lookup(candidate, mutation["value_from"]) if "value_from" in mutation else mutation["value"]
                    assign(candidate, mutation["field"], value)
                with self.assertRaisesRegex(RuntimeError, mutation["expected_error"]):
                    verifier.verify_document(candidate)

    def test_each_cell_has_a_distinct_oracle_and_runtime_artifact_contract(self) -> None:
        oracles = {cell["oracle"]["id"] for cell in self.document["cells"]}
        self.assertEqual(8, len(oracles))
        for cell in self.document["cells"]:
            self.assertEqual(["token", "decision", "log", "trace", "metric"], cell["required_artifacts"])
            self.assertFalse(cell["completion_eligible"])

    def test_each_behavior_projects_exactly_two_variants_without_runtime_credit(self) -> None:
        expected_profiles = {"keycloak-opa-envoy-otel", "keycloak-openfga-envoy-otel"}
        grouped = {}
        for cell in self.document["cells"]:
            grouped.setdefault(cell["behavior_id"], []).append(cell)
            self.assertEqual("planned", cell["status"])
            self.assertEqual(0, cell["semantic_credit"])
        self.assertEqual(4, len(grouped))
        for behavior_id, cells in grouped.items():
            with self.subTest(behavior_id=behavior_id):
                self.assertEqual(2, len(cells))
                self.assertEqual(expected_profiles, {cell["variant_profile_id"] for cell in cells})

    def test_preflight_block_keeps_ready_false_even_with_zero_implementation_blockers(self) -> None:
        readiness = self.document["runtime_readiness"]
        self.assertEqual([], readiness["blockers"])
        self.assertFalse(readiness["ready"])
        self.assertFalse(self.document["runtime_execution_performed"])
        self.assertEqual(0, self.document["semantic_credit"])
        self.assertEqual("none", self.document["completion_effect"])
        self.assertEqual("blocked", readiness["execution_prerequisites"]["preflight_status"])
        self.assertEqual("run_session_id", readiness["planned_harness_contract"]["single_run_contract"]["same_run_identity_field"])
        self.assertEqual(8, readiness["planned_harness_contract"]["single_run_contract"]["exact_cells"])
        self.assertEqual(6442450944, readiness["execution_prerequisites"]["minimum_free_bytes"])
        self.assertEqual("ZERO_TRUST_TRANCHE_005_EXCLUSIVE_SLOT", readiness["planned_harness_contract"]["preflight_contract"]["exclusive_slot_env"])


if __name__ == "__main__":
    unittest.main()
