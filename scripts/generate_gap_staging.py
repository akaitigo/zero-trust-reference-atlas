#!/usr/bin/env python3
"""Human review前のSurface InventoryとVerification Matrix Gapを決定論的に固定する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "inventory/surface-inventory-gap.json"


def sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def binding(relative: str) -> dict[str, str]:
    path = ROOT / relative
    return {"path": relative, "digest": sha(path)}


def load_json(relative: str) -> dict:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def render() -> bytes:
    body = load_json("authority/body-inventory.snapshot.json")
    queue = load_json("authority/review-queue.snapshot.json")
    decisions = load_json("authority/reviews/decisions.json")
    index = load_json("evidence/scenarios/index.json")
    plan = load_json("evidence/scenarios/closure-plan.json")
    matrix = yaml.safe_load((ROOT / "verification.matrix.yaml").read_text(encoding="utf-8"))
    depth = yaml.safe_load((ROOT / "depth.parity.yaml").read_text(encoding="utf-8"))

    queue_summary = queue["summary"]
    index_summary = index["summary"]
    next_tranche = next((item for item in plan["tranches"] if item["runtime_status"] != "runtime-closed"), None)
    next_tranche_id = next_tranche["id"] if next_tranche else None
    next_tranche_status = next_tranche["runtime_status"] if next_tranche else "none"
    next_tranche_required_cells = next_tranche["variant_runs"] if next_tranche else 0
    value = {
        "schema_version": 1,
        "id": "zero-trust-surface-inventory-gap-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "epoch": "2026-08-28",
        "status": "incomplete-human-review-and-runtime-gaps",
        "root_inventory": {
            "path": "surface.inventory.yaml",
            "published": False,
            "publication_condition": "at-least-one-human-reviewed-final-authority-surface-artifact-and-item",
        },
        "authority_bindings": {
            "body_inventory": binding("authority/body-inventory.snapshot.json"),
            "review_queue": binding("authority/review-queue.snapshot.json"),
            "decisions": binding("authority/reviews/decisions.json"),
        },
        "denominator": {
            "eligible_documents": queue_summary["eligible_documents"],
            "raw_anchors": body["summary"]["raw_anchors"],
            "pending_human": queue_summary["pending_human"],
            "human_reviewed": queue_summary["human_reviewed"],
            "included": queue_summary["included"],
            "excluded": queue_summary["excluded"],
            "promoted_inventory_items": 0,
            "unclassified_pending": queue_summary["pending_human"],
        },
        "verification_gap": {
            "root_candidate": binding("inventory/core-v2-root-candidate.json"),
            "latest_read_only_runtime_contract": binding("evidence/contracts/tranche-004.contract.json"),
            "next_runtime_plan": binding("inventory/tranche-005-runtime-plan.json"),
            "matrix": binding("verification.matrix.yaml"),
            "scenario_index": binding("evidence/scenarios/index.json"),
            "closure_plan": binding("evidence/scenarios/closure-plan.json"),
            "matrix_rows": len(matrix["rows"]),
            "required_rows": index_summary["rows"],
            "runtime_closed_rows": index_summary["scenario_gap_closed_rows"],
            "runtime_gap_rows": index_summary["scenario_gap_rows"],
            "required_variant_execution_cells": index_summary["required_variant_execution_cells"],
            "closed_variant_execution_cells": index_summary["closed_variant_execution_cells"],
            "variant_execution_gaps": index_summary["variant_execution_gaps"],
            "authority_atomic_rows": index_summary["authority_atomic_rows"],
            "completion_eligible_rows": index_summary["completion_eligible_rows"],
            "planned_rows": plan["summary"]["planned_rows"],
            "completion_effect": "none",
        },
        "core_v2_expected_failures": {
            "definitive_audit": {
                "command": "atlas audit <repo-root> --gate definitive",
                "missing_required_root_artifact": "surface.inventory.yaml",
                "pending_human": queue_summary["pending_human"],
                "completion_effect": "none",
            }
        },
        "runtime_progress": {
            "latest_read_only_contract_id": "zero-trust-tranche-004-contract-v1",
            "next_tranche_id": next_tranche_id,
            "next_tranche_status": next_tranche_status,
            "next_tranche_required_cells": next_tranche_required_cells,
            "runtime_execution_performed": False,
            "compose_started": False,
            "semantic_credit": 0,
            "completion_effect": "none",
        },
        "depth_parity_gap": {
            "document": binding("depth.parity.yaml"),
            "completion_status": depth["completion_status"],
            "rows": len(depth["rows"]),
            "completion_effect": "none",
        },
        "completion_policy": {
            "machine_proposals_are_inventory_items": False,
            "target_counts_contribute_to_surface_completeness": False,
            "raw_anchor_counts_contribute_to_depth": False,
            "human_decision_required_for_promotion": True,
            "root_inventory_schema_complete": False,
            "root_inventory_completion_effect": "none",
        },
        "gap_reason": "Authority raw anchors remain pending human primary-source review; runtime and atomic Authority closure remain incomplete, so no final Surface Inventory item is promoted.",
    }
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = render()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != data:
            raise RuntimeError("Surface/Verification gap stagingがstaleです")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        temporary = OUTPUT.with_suffix(".json.tmp")
        temporary.write_bytes(data)
        os.replace(temporary, OUTPUT)
    value = json.loads(data)
    gap = value["verification_gap"]
    print(
        "Gap staging検証済み: "
        f"surface=unpublished pending-human={value['denominator']['pending_human']} "
        f"runtime-closed={gap['runtime_closed_rows']}/{gap['required_rows']} "
        f"eligible={gap['completion_eligible_rows']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
