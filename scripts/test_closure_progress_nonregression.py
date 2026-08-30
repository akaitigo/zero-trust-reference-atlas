#!/usr/bin/env python3
"""Closure Planの加法進捗契約をnegative fixtureで固定する。"""

from __future__ import annotations

import copy
import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("evidence_dependency", ROOT / "scripts/generate_evidence_dependency.py")
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ClosureProgressNonRegressionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.previous = MODULE.load_json(ROOT / "evidence/scenarios/closure-plan.json")
        self.baseline = MODULE.load_json(ROOT / "baseline/scenario-closure-progress-v1.json")

    def errors(self, candidate: dict) -> str:
        return "\n".join(MODULE.closure_progress_errors(self.previous, candidate, self.baseline))

    def test_closed_tranche_deletion_is_rejected(self) -> None:
        candidate = copy.deepcopy(self.previous)
        candidate["runtime_closed_tranches"].remove(candidate["runtime_closed_tranches"][0])
        self.assertIn("closed tranche deletion", self.errors(candidate))

    def test_row_status_downgrade_is_rejected(self) -> None:
        candidate = copy.deepcopy(self.previous)
        row = next(item for item in candidate["rows"] if item["status"] == "runtime-closed")
        row["status"] = "planned"
        self.assertIn("row status downgrade", self.errors(candidate))

    def test_proof_binding_disappearance_is_rejected(self) -> None:
        candidate = copy.deepcopy(self.previous)
        row = next(item for item in candidate["rows"] if item["status"] == "runtime-closed")
        row["proof_path"] = "evidence/scenarios/behaviors/missing.proof.json"
        self.assertIn("proof binding disappearance", self.errors(candidate))

    def test_completed_count_decrease_is_rejected(self) -> None:
        candidate = copy.deepcopy(self.previous)
        candidate["summary"]["completed_rows"] -= 1
        candidate["summary"]["planned_rows"] += 1
        errors = self.errors(candidate)
        self.assertIn("completed count decrease", errors)
        self.assertIn("planned count increase", errors)


if __name__ == "__main__":
    unittest.main()
