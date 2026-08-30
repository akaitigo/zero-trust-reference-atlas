#!/usr/bin/env python3

from __future__ import annotations

import copy
import json
import unittest

import generate_core_v2_root_candidate as generator
import verify_core_v2_root_candidate as verifier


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


class CoreV2RootCandidateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.candidate = generator.build_document()
        cls.fixture = generator.load_json("fixtures/core-v2-root-candidate/negative.fixture.json")

    def test_current_candidate_matches_locked_denominators(self) -> None:
        verifier.verify_document(copy.deepcopy(self.candidate))
        self.assertEqual(91, len(self.candidate["behavior_candidates"]))
        self.assertEqual(910, self.candidate["candidate_summary"]["matrix_rows"])
        self.assertEqual(2786, self.candidate["authority_state"]["pending_human"])
        self.assertEqual(0, self.candidate["authority_state"]["semantic_credit"])
        self.assertEqual(33, self.candidate["coverage_state"]["covered_targets"])
        self.assertFalse(self.candidate["coverage_state"]["target_counts_count_as_surface_items"])

    def test_all_behavior_candidates_project_ten_matrix_rows(self) -> None:
        row_ids = []
        for item in self.candidate["behavior_candidates"]:
            self.assertEqual(generator.SCENARIOS, item["matrix"]["scenarios"])
            self.assertEqual(10, len(item["matrix"]["row_ids"]))
            row_ids.extend(item["matrix"]["row_ids"])
        self.assertEqual(910, len(row_ids))
        self.assertEqual(910, len(set(row_ids)))

    def test_declared_false_promotion_and_shrink_mutations_are_rejected(self) -> None:
        self.assertEqual(10, len(self.fixture["mutations"]))
        for mutation in self.fixture["mutations"]:
            with self.subTest(mutation=mutation["id"]):
                candidate = copy.deepcopy(self.candidate)
                assign(candidate, mutation["field"], mutation["value"])
                with self.assertRaisesRegex(RuntimeError, mutation["expected_error"]):
                    verifier.verify_document(candidate)


if __name__ == "__main__":
    unittest.main()
