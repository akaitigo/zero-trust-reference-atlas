#!/usr/bin/env python3

from __future__ import annotations

import copy
import json
import unittest

import generate_definitive_provenance_gap as generator
import verify_definitive_provenance_gap as verifier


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


class DefinitiveProvenanceGapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.document = generator.build_document()
        cls.fixture = generator.load_json(generator.FIXTURE)

    def test_current_bounded_provenance_is_current_but_not_definitive(self) -> None:
        verifier.verify_document(copy.deepcopy(self.document))
        bounded = self.document["bounded_artifact_provenance"]
        self.assertEqual(31, bounded["current_digest_bindings"])
        self.assertEqual(31, bounded["declared_artifacts"])
        self.assertFalse(bounded["provenance_entries_count_as_definitive_closure"])

    def test_definitive_denominators_remain_open(self) -> None:
        denominator = self.document["definitive_denominator"]
        self.assertEqual(72, denominator["closed_variant_execution_cells"])
        self.assertEqual(1820, denominator["required_variant_execution_cells"])
        self.assertEqual(0, denominator["authority_atomic_rows"])
        self.assertEqual(0, denominator["completion_eligible_rows"])
        self.assertFalse(denominator["next_tranche_runtime_executed"])

    def test_negative_mutations_are_rejected(self) -> None:
        self.assertEqual(11, len(self.fixture["mutations"]))
        for mutation in self.fixture["mutations"]:
            with self.subTest(mutation=mutation["id"]):
                candidate = copy.deepcopy(self.document)
                if mutation.get("operation") == "remove-last":
                    candidate[mutation["field"]].pop()
                else:
                    assign(candidate, mutation["field"], mutation["value"])
                with self.assertRaisesRegex(RuntimeError, mutation["expected_error"]):
                    verifier.verify_document(candidate)


if __name__ == "__main__":
    unittest.main()
