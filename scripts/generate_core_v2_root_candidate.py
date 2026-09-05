#!/usr/bin/env python3
"""Core v2 root候補をHuman Review前の非昇格stagingとして決定論的に生成する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "inventory/core-v2-root-candidate.json"
SCHEMA = "schemas/core-v2-root-candidate.schema.json"
FIXTURE = "fixtures/core-v2-root-candidate/negative.fixture.json"
SCENARIOS = [
    "normal",
    "boundary",
    "refusal",
    "failure",
    "recovery",
    "migration",
    "operations",
    "security",
    "performance",
    "compatibility",
]


def sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def binding(relative: str) -> dict[str, str]:
    return {"path": relative, "digest": sha(ROOT / relative)}


def load_json(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def load_yaml(relative: str) -> dict[str, Any]:
    return yaml.safe_load((ROOT / relative).read_text(encoding="utf-8"))


def build_document() -> dict[str, Any]:
    body = load_json("authority/body-inventory.snapshot.json")
    queue = load_json("authority/review-queue.snapshot.json")
    decisions = load_json("authority/reviews/decisions.json")
    coverage = load_yaml("coverage.yaml")
    inventory = load_yaml("inventory/definitive-v2.yaml")
    matrix = load_yaml("verification.matrix.yaml")
    index = load_json("evidence/scenarios/index.json")
    closure = load_json("evidence/scenarios/closure-plan.json")

    matrix_by_behavior: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in matrix["rows"]:
        matrix_by_behavior[row["behavior_id"]].append(row)
    closure_by_id = {row["id"]: row for row in closure["rows"]}

    candidates = []
    for item in sorted(inventory["items"], key=lambda value: value["id"]):
        behavior_id = item["id"]
        rows_by_scenario = {row["scenario"]: row for row in matrix_by_behavior[behavior_id]}
        rows = [rows_by_scenario[scenario] for scenario in SCENARIOS]
        row_ids = [row["proof_obligation_id"] for row in rows]
        closed = sum(closure_by_id[row_id]["status"] == "runtime-closed" for row_id in row_ids)
        candidates.append(
            {
                "behavior_id": behavior_id,
                "domain": item["domain"],
                "coverage_state": item["state"],
                "authority_source_ids": sorted(set(item["authority_ids"])),
                "authority_atomic_binding": None,
                "human_reviewed": False,
                "promotion_eligible": False,
                "semantic_credit": 0,
                "matrix": {
                    "row_ids": row_ids,
                    "scenarios": SCENARIOS,
                    "required_rows": len(rows),
                    "runtime_closed_rows": closed,
                    "runtime_gap_rows": len(rows) - closed,
                    "completion_eligible_rows": 0,
                },
            }
        )

    body_summary = body["summary"]
    queue_summary = queue["summary"]
    index_summary = index["summary"]
    return {
        "schema_version": 1,
        "id": "zero-trust-core-v2-root-candidate-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "epoch": "2026-08-28",
        "status": "incomplete-human-review-and-runtime-gaps",
        "artifact_kind": "non-promotable-root-candidate-staging",
        "publication": {
            "surface_inventory": {
                "path": "surface.inventory.yaml",
                "published": False,
                "core_schema_eligible": False,
                "reason": "Human Review済みfinal Authority Artifactとincluded atomic behaviorが0件のためroot artifactは未発行。",
            },
            "verification_matrix": {
                "path": "verification.matrix.yaml",
                "published": True,
                "core_schema_eligible": True,
                "completion_eligible": False,
                "reason": "全91 Behavior×10 Scenarioを列挙するがAuthority atomic bindingとRuntime closureが未完のためcompletion対象外。",
            },
        },
        "bindings": {
            "candidate_schema": binding(SCHEMA),
            "negative_fixture": binding(FIXTURE),
            "sources_lock": binding("sources.lock.yaml"),
            "coverage": binding("coverage.yaml"),
            "authority_body": binding("authority/body-inventory.snapshot.json"),
            "authority_queue": binding("authority/review-queue.snapshot.json"),
            "authority_decisions": binding("authority/reviews/decisions.json"),
            "definitive_inventory": binding("inventory/definitive-v2.yaml"),
            "verification_matrix": binding("verification.matrix.yaml"),
            "scenario_index": binding("evidence/scenarios/index.json"),
            "closure_plan": binding("evidence/scenarios/closure-plan.json"),
        },
        "authority_state": {
            "locked_source_entries": body_summary["source_entries"],
            "unique_documents": body_summary["unique_documents"],
            "raw_anchors": body_summary["raw_anchors"],
            "queued_anchors": queue_summary["queued_anchors"],
            "pending_human": queue_summary["pending_human"],
            "human_reviewed": queue_summary["human_reviewed"],
            "decisions": queue_summary["decisions"],
            "included": queue_summary["included"],
            "promoted_surface_artifacts": body_summary["promoted_surfaces"],
            "promoted_atomic_behaviors": 0,
            "authority_semantics_exhaustive": body_summary["authority_semantics_exhaustive"],
            "semantic_credit": 0,
        },
        "coverage_state": {
            "authority_lock_digest": coverage["authority_lock_digest"],
            "target_sets": len(coverage["target_sets"]),
            "targets": len(coverage["targets"]),
            "covered_targets": sum(item["state"] == "covered" for item in coverage["targets"]),
            "authority_reviewed_behavior_mappings": 0,
            "target_counts_count_as_surface_items": False,
            "semantic_credit": 0,
        },
        "candidate_summary": {
            "behavior_candidates": len(candidates),
            "matrix_rows": len(matrix["rows"]),
            "scenarios_per_behavior": len(SCENARIOS),
            "variant_profiles": index_summary["variant_profiles"],
            "required_variant_execution_cells": index_summary["required_variant_execution_cells"],
            "closed_variant_execution_cells": index_summary["closed_variant_execution_cells"],
            "variant_execution_gaps": index_summary["variant_execution_gaps"],
            "runtime_closed_rows": index_summary["scenario_gap_closed_rows"],
            "runtime_gap_rows": index_summary["scenario_gap_rows"],
            "authority_atomic_rows": index_summary["authority_atomic_rows"],
            "completion_eligible_rows": index_summary["completion_eligible_rows"],
            "candidate_rows_count_as_surface_items": False,
            "candidate_rows_count_as_matrix_closure": False,
        },
        "behavior_candidates": candidates,
        "completion_effect": "none",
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
            raise RuntimeError("Core v2 root candidate stagingがstaleです")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        temporary = OUTPUT.with_suffix(".json.tmp")
        temporary.write_bytes(data)
        os.replace(temporary, OUTPUT)
    value = json.loads(data)
    summary = value["candidate_summary"]
    print(
        "Core v2 root候補検証済み: "
        f"behaviors={summary['behavior_candidates']} matrix={summary['matrix_rows']} "
        f"runtime-closed={summary['runtime_closed_rows']} semantic-credit=0 root=unpublished"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
