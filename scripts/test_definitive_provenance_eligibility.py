#!/usr/bin/env python3

from __future__ import annotations

import copy
import json
import unittest

import generate_definitive_provenance_eligibility as generator
import verify_definitive_provenance_eligibility as verifier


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


class DefinitiveProvenanceEligibilityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.document = generator.build_document()
        cls.fixture = generator.load_json(generator.FIXTURE)

    def test_current_projection_preserves_denominators(self) -> None:
        verifier.verify_document(copy.deepcopy(self.document))
        summary = self.document["summary"]
        self.assertEqual(910, summary["rows"])
        self.assertEqual(36, summary["runtime_closed_rows"])
        self.assertEqual(72, summary["closed_variant_execution_cells"])
        self.assertEqual(0, summary["authority_atomic_rows"])
        self.assertEqual(0, summary["completion_eligible_rows"])

    def test_every_row_remains_non_promotable(self) -> None:
        for row in self.document["rows"]:
            self.assertFalse(row["bounded_provenance"]["definitive_credit"])
            self.assertFalse(row["authority"]["atomic"])
            self.assertIsNone(row["authority"]["human_decision_id"])
            self.assertFalse(row["completion_eligible"])
            self.assertEqual(0, row["semantic_credit"])

    def test_negative_mutations_are_rejected(self) -> None:
        self.assertEqual(14, len(self.fixture["mutations"]))
        for mutation in self.fixture["mutations"]:
            with self.subTest(mutation=mutation["id"]):
                candidate = copy.deepcopy(self.document)
                if mutation.get("operation") == "remove-last":
                    candidate[mutation["field"]].pop()
                else:
                    value = lookup(candidate, mutation["value_from"]) if "value_from" in mutation else mutation["value"]
                    assign(candidate, mutation["field"], value)
                with self.assertRaisesRegex(RuntimeError, mutation["expected_error"]):
                    verifier.verify_document(candidate)


if __name__ == "__main__":
    unittest.main()
