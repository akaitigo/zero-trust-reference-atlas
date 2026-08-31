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
        self.assertFalse(readiness["runner_accepts_tranche"])
        self.assertFalse(readiness["harness_present"])
        self.assertEqual(4, len(readiness["dedicated_surface_handlers"]))
        self.assertTrue(all(not item["implemented"] for item in readiness["dedicated_surface_handlers"]))
        self.assertEqual(3, len(readiness["blockers"]))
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
                    "zt-tranche-014",
                    "zt-tranche-024",
                    "zt-tranche-047",
                    "zt-tranche-070",
                ],
                "requested_tranche_supported": False,
                "unsupported_tranche_fail_closed": True,
                "status": "missing-tranche-case",
            },
            readiness["planned_runner_selection_contract"],
        )
        self.assertEqual(
            {
                "path": "integration/scripts/tranche-005.sh",
                "present": False,
                "status": "missing",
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
            readiness["planned_harness_contract"],
        )
        self.assertEqual(
            {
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
            readiness["execution_prerequisites"],
        )

    def test_negative_mutations_are_rejected(self) -> None:
        self.assertEqual(27, len(self.fixture["mutations"]))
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


if __name__ == "__main__":
    unittest.main()
