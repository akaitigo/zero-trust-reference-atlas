#!/usr/bin/env python3

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

import verify_tranche_004_contract as contract


ROOT = Path(__file__).resolve().parents[1]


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


class Tranche004ContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = json.loads(contract.RESULTS.read_text(encoding="utf-8"))
        cls.fixture = json.loads(contract.FIXTURE.read_text(encoding="utf-8"))

    def test_current_evidence_satisfies_contract(self) -> None:
        result = contract.verify_report(copy.deepcopy(self.report))
        self.assertEqual(8, len(result["oracle_ids"]))
        self.assertEqual(72, len(result["artifact_paths"]))

    def test_declared_negative_mutations_are_rejected(self) -> None:
        self.assertEqual(5, len(self.fixture["mutations"]))
        for mutation in self.fixture["mutations"]:
            with self.subTest(mutation=mutation["id"]):
                candidate = copy.deepcopy(self.report)
                cell = next(item for item in candidate["tests"] if item["surface_id"] == mutation["surface_id"])
                value = lookup(cell, mutation["value_from"]) if "value_from" in mutation else mutation["value"]
                assign(cell, mutation["field"], value)
                with self.assertRaisesRegex(RuntimeError, mutation["expected_error"]):
                    contract.verify_report(candidate)

    def test_recorded_source_digest_tamper_is_rejected_across_cells(self) -> None:
        candidate = copy.deepcopy(self.report)
        cell = next(item for item in candidate["tests"] if item["surface_id"] == "data.egress-obligation")
        cell["source_bindings"][0]["digest"] = "sha256:" + ("0" * 64)
        with self.assertRaisesRegex(RuntimeError, "source capture binding consistency"):
            contract.verify_report(candidate)

    def test_matrix_and_closure_bindings_are_current(self) -> None:
        artifact = json.loads(contract.render_contract())
        self.assertEqual("none", artifact["completion_effect"])
        self.assertFalse(artifact["runtime_rerun_performed"])
        for item in artifact["bindings"].values():
            self.assertEqual(item, contract.binding(item["path"]))


if __name__ == "__main__":
    unittest.main()
