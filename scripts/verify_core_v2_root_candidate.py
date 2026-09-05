#!/usr/bin/env python3
"""Core v2 root候補が未Review状態を偽昇格せず正本denominatorへ一致することを検証する。"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import generate_core_v2_root_candidate as generator


ROOT = generator.ROOT
INPUT = generator.OUTPUT


def verify_binding(item: Any) -> None:
    if not isinstance(item, dict) or set(item) != {"path", "digest"}:
        raise RuntimeError("candidate binding contract mismatch")
    relative = item.get("path")
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise RuntimeError("candidate binding path mismatch")
    target = ROOT / relative
    if not target.is_file() or target.is_symlink() or generator.sha(target) != item.get("digest"):
        raise RuntimeError("candidate binding digest mismatch")


def verify_document(candidate: dict[str, Any]) -> None:
    expected = generator.build_document()
    schema = json.loads((ROOT / generator.SCHEMA).read_text(encoding="utf-8"))
    expected_keys = set(schema["required"])
    if schema.get("additionalProperties") is not False or set(candidate) != expected_keys:
        raise RuntimeError("candidate Schema shape mismatch")
    for key in ("schema_version", "id", "atlas_id", "epoch", "status", "artifact_kind", "completion_effect"):
        if candidate.get(key) != expected[key]:
            raise RuntimeError("candidate Schema constant mismatch")

    publication = candidate.get("publication", {})
    surface = publication.get("surface_inventory", {})
    if surface.get("published") is not False or surface.get("core_schema_eligible") is not False:
        raise RuntimeError("root Surface Inventory must remain unpublished")
    if (ROOT / "surface.inventory.yaml").exists():
        raise RuntimeError("root Surface Inventory must remain unpublished")
    matrix_publication = publication.get("verification_matrix", {})
    if matrix_publication.get("published") is not True or matrix_publication.get("core_schema_eligible") is not True:
        raise RuntimeError("Verification Matrix publication contract mismatch")
    if matrix_publication.get("completion_eligible") is not False:
        raise RuntimeError("Verification Matrix must remain completion-ineligible")

    authority = candidate.get("authority_state", {})
    if authority.get("semantic_credit") != 0:
        raise RuntimeError("semantic credit must remain zero")
    if any(authority.get(key) != 0 for key in ("human_reviewed", "decisions", "included", "promoted_surface_artifacts", "promoted_atomic_behaviors")):
        raise RuntimeError("Human Review state mismatch")
    if authority.get("authority_semantics_exhaustive") is not False:
        raise RuntimeError("Authority semantics must remain incomplete")
    expected_authority = expected["authority_state"]
    if authority != expected_authority:
        raise RuntimeError("Authority denominator mismatch")

    coverage = candidate.get("coverage_state", {})
    if coverage.get("target_counts_count_as_surface_items") is not False or coverage.get("semantic_credit") != 0:
        raise RuntimeError("coverage target counts must not promote Surface Inventory")
    if coverage != expected["coverage_state"]:
        raise RuntimeError("coverage denominator mismatch")

    summary = candidate.get("candidate_summary", {})
    expected_summary = expected["candidate_summary"]
    if summary.get("matrix_rows") != expected_summary["matrix_rows"] or summary.get("behavior_candidates") != expected_summary["behavior_candidates"]:
        raise RuntimeError("Verification Matrix denominator mismatch")
    if summary.get("runtime_closed_rows") != expected_summary["runtime_closed_rows"] or summary.get("runtime_gap_rows") != expected_summary["runtime_gap_rows"]:
        raise RuntimeError("runtime closure count mismatch")
    if summary != expected_summary:
        raise RuntimeError("candidate summary mismatch")

    behaviors = candidate.get("behavior_candidates")
    if not isinstance(behaviors, list) or len(behaviors) != 91:
        raise RuntimeError("behavior candidate denominator mismatch")
    for item in behaviors:
        if (
            item.get("human_reviewed") is not False
            or item.get("promotion_eligible") is not False
            or item.get("authority_atomic_binding") is not None
            or item.get("semantic_credit") != 0
        ):
            raise RuntimeError("unreviewed candidate promotion")
    if behaviors != expected["behavior_candidates"]:
        raise RuntimeError("behavior Matrix projection mismatch")

    bindings = candidate.get("bindings")
    if bindings != expected["bindings"]:
        raise RuntimeError("candidate binding set mismatch")
    for item in bindings.values():
        verify_binding(item)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default=str(INPUT))
    args = parser.parse_args()
    candidate = json.loads(Path(args.input).read_text(encoding="utf-8"))
    verify_document(candidate)
    summary = candidate["candidate_summary"]
    print(
        "Core v2 root候補契約検証済み: "
        f"authority-pending={candidate['authority_state']['pending_human']} "
        f"behaviors={summary['behavior_candidates']} matrix={summary['matrix_rows']} completion-effect=none"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
