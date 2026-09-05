#!/usr/bin/env python3
"""Bounded provenanceがDefinitive closureへ偽昇格しないことを検証する。"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import generate_definitive_provenance_gap as generator


ROOT = generator.ROOT
INPUT = generator.OUTPUT


def verify_binding(item: Any) -> None:
    if not isinstance(item, dict) or set(item) != {"path", "digest"}:
        raise RuntimeError("provenance gap binding contract mismatch")
    relative = item.get("path")
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise RuntimeError("provenance gap binding path mismatch")
    target = ROOT / relative
    if not target.is_file() or target.is_symlink() or generator.sha(target) != item.get("digest"):
        raise RuntimeError("provenance gap binding digest mismatch")


def verify_document(candidate: dict[str, Any]) -> None:
    expected = generator.build_document()
    schema = json.loads((ROOT / generator.SCHEMA).read_text(encoding="utf-8"))
    if schema.get("additionalProperties") is not False or set(candidate) != set(schema["required"]):
        raise RuntimeError("provenance gap Schema shape mismatch")
    if candidate.get("status") != expected["status"]:
        raise RuntimeError("provenance gap status mismatch")
    if candidate.get("completion_effect") != "none":
        raise RuntimeError("completion effect must remain none")
    promotion = candidate.get("promotion", {})
    if promotion.get("semantic_credit") != 0:
        raise RuntimeError("semantic credit must remain zero")
    if promotion.get("eligible") is not False or promotion.get("human_review_performed") is not False or promotion.get("runtime_execution_performed") is not False:
        raise RuntimeError("provenance gap promotion mismatch")

    bounded = candidate.get("bounded_artifact_provenance", {})
    if bounded.get("provenance_entries_count_as_definitive_closure") is not False:
        raise RuntimeError("bounded provenance must not count as definitive closure")
    if bounded != expected["bounded_artifact_provenance"]:
        raise RuntimeError("bounded provenance digest contract mismatch")
    if bounded["invalid_or_missing_bindings"] != 0:
        raise RuntimeError("bounded provenance contains stale bindings")

    denominator = candidate.get("definitive_denominator", {})
    if denominator.get("root_surface_inventory_published") is not False:
        raise RuntimeError("root Surface Inventory must remain unpublished")
    if denominator.get("human_reviewed") != 0 or denominator.get("pending_human") != 2786:
        raise RuntimeError("Authority denominator mismatch")
    if denominator.get("next_tranche_runtime_executed") is not False:
        raise RuntimeError("next tranche must remain unexecuted")
    if denominator != expected["definitive_denominator"]:
        raise RuntimeError("Definitive denominator mismatch")
    if candidate.get("gaps") != expected["gaps"]:
        raise RuntimeError("provenance gap set mismatch")
    if candidate.get("bindings") != expected["bindings"]:
        raise RuntimeError("provenance gap binding set mismatch")
    for item in candidate["bindings"].values():
        verify_binding(item)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default=str(INPUT))
    args = parser.parse_args()
    candidate = json.loads(Path(args.input).read_text(encoding="utf-8"))
    verify_document(candidate)
    print("Definitive provenance gap契約検証済み: gaps=6 semantic-credit=0 promotion=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
