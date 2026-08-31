#!/usr/bin/env python3
"""910 Matrix rowのDefinitive provenance eligibilityを非昇格状態で投影する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "inventory/definitive-provenance-eligibility.json"
SCHEMA = "schemas/definitive-provenance-eligibility.schema.json"
FIXTURE = "fixtures/definitive-provenance-eligibility/negative.fixture.json"


def sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def binding(relative: str) -> dict[str, str]:
    return {"path": relative, "digest": sha(ROOT / relative)}


def load_json(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def build_document() -> dict[str, Any]:
    plan = load_json("evidence/scenarios/closure-plan.json")
    candidate = load_json("inventory/core-v2-root-candidate.json")
    provenance_gap = load_json("inventory/definitive-provenance-gap.json")
    sources_by_behavior = {
        item["behavior_id"]: item["authority_source_ids"]
        for item in candidate["behavior_candidates"]
    }
    rows = []
    for item in plan["rows"]:
        runtime_closed = item["status"] == "runtime-closed"
        rows.append(
            {
                "id": item["id"],
                "behavior_id": item["behavior_id"],
                "scenario": item["scenario"],
                "proof_path": item["proof_path"],
                "variant_profile_ids": item["variant_profile_ids"],
                "runtime_status": item["status"],
                "runtime_variant_cells_closed": len(item["variant_profile_ids"]) if runtime_closed else 0,
                "runtime_proof_bound": runtime_closed,
                "bounded_provenance": {
                    "manifest_path": "provenance.yaml",
                    "manifest_current": provenance_gap["bounded_artifact_provenance"]["invalid_or_missing_bindings"] == 0,
                    "row_specific": False,
                    "definitive_credit": False,
                },
                "authority": {
                    "source_ids": sources_by_behavior[item["behavior_id"]],
                    "human_decision_id": None,
                    "atomic": False,
                },
                "completion_eligible": False,
                "semantic_credit": 0,
            }
        )
    runtime_closed_rows = sum(row["runtime_status"] == "runtime-closed" for row in rows)
    runtime_closed_cells = sum(row["runtime_variant_cells_closed"] for row in rows)
    return {
        "schema_version": 1,
        "id": "zero-trust-definitive-provenance-eligibility-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "status": "incomplete-no-completion-eligible-rows",
        "artifact_kind": "non-promotable-row-provenance-projection",
        "bindings": {
            "schema": binding(SCHEMA),
            "negative_fixture": binding(FIXTURE),
            "bounded_provenance": binding("provenance.yaml"),
            "provenance_gap": binding("inventory/definitive-provenance-gap.json"),
            "surface_inventory_gap": binding("inventory/surface-inventory-gap.json"),
            "root_candidate": binding("inventory/core-v2-root-candidate.json"),
            "verification_matrix": binding("verification.matrix.yaml"),
            "scenario_index": binding("evidence/scenarios/index.json"),
            "closure_plan": binding("evidence/scenarios/closure-plan.json"),
            "next_tranche_plan": binding("inventory/tranche-005-runtime-plan.json"),
        },
        "summary": {
            "rows": len(rows),
            "runtime_closed_rows": runtime_closed_rows,
            "runtime_gap_rows": len(rows) - runtime_closed_rows,
            "required_variant_execution_cells": len(rows) * 2,
            "closed_variant_execution_cells": runtime_closed_cells,
            "variant_execution_gaps": len(rows) * 2 - runtime_closed_cells,
            "bounded_provenance_current_rows": len(rows),
            "row_specific_bounded_provenance_rows": 0,
            "authority_atomic_rows": 0,
            "completion_eligible_rows": 0,
            "semantic_credit": 0,
        },
        "rows": rows,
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
            raise RuntimeError("Definitive provenance eligibility projectionがstaleです")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        temporary = OUTPUT.with_suffix(".json.tmp")
        temporary.write_bytes(data)
        os.replace(temporary, OUTPUT)
    summary = json.loads(data)["summary"]
    print(
        "Definitive provenance eligibility検証済み: "
        f"rows={summary['rows']} runtime={summary['closed_variant_execution_cells']}/"
        f"{summary['required_variant_execution_cells']} authority-atomic=0 eligible=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
