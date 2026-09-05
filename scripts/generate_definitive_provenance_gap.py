#!/usr/bin/env python3
"""既存bounded provenanceとDefinitive closureの未接続を決定論的に固定する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "inventory/definitive-provenance-gap.json"
SCHEMA = "schemas/definitive-provenance-gap.schema.json"
FIXTURE = "fixtures/definitive-provenance-gap/negative.fixture.json"


def sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def binding(relative: str) -> dict[str, str]:
    return {"path": relative, "digest": sha(ROOT / relative)}


def load_json(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def load_yaml(relative: str) -> dict[str, Any]:
    return yaml.safe_load((ROOT / relative).read_text(encoding="utf-8"))


def current_provenance_count(provenance: dict[str, Any]) -> int:
    current = 0
    for artifact in provenance["artifacts"]:
        path = ROOT / artifact["path"]
        if path.is_file() and not path.is_symlink() and sha(path) == artifact["digest"]:
            current += 1
    return current


def build_document() -> dict[str, Any]:
    provenance = load_yaml("provenance.yaml")
    gap = load_json("inventory/surface-inventory-gap.json")
    root_candidate = load_json("inventory/core-v2-root-candidate.json")
    plan = load_json("evidence/scenarios/closure-plan.json")
    next_tranche = next((item for item in plan["tranches"] if item["runtime_status"] != "runtime-closed"), None)
    declared = len(provenance["artifacts"])
    current = current_provenance_count(provenance)
    denominator = gap["denominator"]
    verification = gap["verification_gap"]
    return {
        "schema_version": 1,
        "id": "zero-trust-definitive-provenance-gap-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "status": "incomplete-definitive-provenance-gaps",
        "artifact_kind": "non-promotable-definitive-provenance-gap",
        "bindings": {
            "schema": binding(SCHEMA),
            "negative_fixture": binding(FIXTURE),
            "bounded_provenance": binding("provenance.yaml"),
            "surface_inventory_gap": binding("inventory/surface-inventory-gap.json"),
            "root_candidate": binding("inventory/core-v2-root-candidate.json"),
            "verification_matrix": binding("verification.matrix.yaml"),
            "scenario_index": binding("evidence/scenarios/index.json"),
            "closure_plan": binding("evidence/scenarios/closure-plan.json"),
            "tranche_004_contract": binding("evidence/contracts/tranche-004.contract.json"),
            "tranche_005_plan": binding("inventory/tranche-005-runtime-plan.json"),
        },
        "bounded_artifact_provenance": {
            "declared_artifacts": declared,
            "current_digest_bindings": current,
            "invalid_or_missing_bindings": declared - current,
            "scope": "bounded-release-artifacts-only",
            "provenance_entries_count_as_definitive_closure": False,
        },
        "definitive_denominator": {
            "root_surface_inventory_published": gap["root_inventory"]["published"],
            "behavior_candidates": root_candidate["candidate_summary"]["behavior_candidates"],
            "matrix_rows": verification["matrix_rows"],
            "runtime_closed_rows": verification["runtime_closed_rows"],
            "runtime_gap_rows": verification["runtime_gap_rows"],
            "required_variant_execution_cells": verification["required_variant_execution_cells"],
            "closed_variant_execution_cells": verification["closed_variant_execution_cells"],
            "variant_execution_gaps": verification["variant_execution_gaps"],
            "pending_human": denominator["pending_human"],
            "human_reviewed": denominator["human_reviewed"],
            "promoted_inventory_items": denominator["promoted_inventory_items"],
            "authority_atomic_rows": verification["authority_atomic_rows"],
            "completion_eligible_rows": verification["completion_eligible_rows"],
            "next_tranche_id": next_tranche["id"] if next_tranche else None,
            "next_tranche_required_cells": next_tranche["variant_runs"] if next_tranche else 0,
            "next_tranche_runtime_executed": False,
        },
        "gaps": [
            {"id": "gap.provenance.authority-human-review", "status": "open", "required": "human-reviewed final Authority Surface artifacts and atomic decisions"},
            {"id": "gap.provenance.root-surface-inventory", "status": "open", "required": "schema-valid root Surface Inventory derived only from reviewed final artifacts"},
            {"id": "gap.provenance.runtime-cells", "status": "open", "required": "all 1820 dedicated Runtime cells with first-attempt artifact bindings"},
            {"id": "gap.provenance.authority-atomic-binding", "status": "open", "required": "each eligible Behavior row bound to a human Authority decision"},
            {"id": "gap.provenance.completion-eligible-rows", "status": "open", "required": "all 910 rows satisfy Runtime and Authority atomic contracts"},
            {
                "id": "gap.provenance.next-runtime-tranche",
                "status": "open",
                "required": (
                    f"{next_tranche['id']} executes all {next_tranche['variant_runs']} planned dedicated Runtime cells"
                    if next_tranche is not None
                    else "all planned dedicated Runtime cells are executed"
                ),
            },
        ],
        "promotion": {
            "eligible": False,
            "human_review_performed": False,
            "runtime_execution_performed": False,
            "semantic_credit": 0,
            "reason": "Bounded artifact provenance is current, but Authority review, root Surface Inventory, atomic binding, and dedicated Runtime closure remain incomplete.",
        },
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
            raise RuntimeError("Definitive provenance gap stagingがstaleです")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        temporary = OUTPUT.with_suffix(".json.tmp")
        temporary.write_bytes(data)
        os.replace(temporary, OUTPUT)
    value = json.loads(data)
    bounded = value["bounded_artifact_provenance"]
    denominator = value["definitive_denominator"]
    print(
        "Definitive provenance gap検証済み: "
        f"bounded={bounded['current_digest_bindings']}/{bounded['declared_artifacts']} "
        f"runtime={denominator['closed_variant_execution_cells']}/{denominator['required_variant_execution_cells']} "
        "authority-atomic=0 eligible=0 completion-effect=none"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
