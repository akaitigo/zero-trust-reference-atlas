#!/usr/bin/env python3
"""Surface Inventory未昇格状態をAuthority Queueへ束縛する。"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess

import yaml

import generate_gap_staging as generator
import verify_surface_inventory_gap as verifier


ROOT = Path(__file__).resolve().parents[1]
GO_ENV = {
    **os.environ,
    "GOCACHE": str(ROOT / ".cache/go-build"),
    "GOMODCACHE": str(ROOT / ".cache/go-mod"),
}
ATLAS_BIN = ROOT / ".cache/atlas-core-evidence-dependency"
AUTHORITY_METADATA_PATHS = {
    "authority/body-inventory.snapshot.json",
    "authority/review-queue.snapshot.json",
    "authority/reviews/decisions.json",
}
NON_PROMOTABLE_CANDIDATE_PATHS = AUTHORITY_METADATA_PATHS | {
    "inventory/core-v2-root-candidate.json",
    "evidence/contracts/tranche-004.contract.json",
    "inventory/tranche-005-runtime-plan.json",
}


def digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(relative: str) -> dict:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def ensure_atlas_bin() -> Path:
    if ATLAS_BIN.is_file() and os.access(ATLAS_BIN, os.X_OK):
        return ATLAS_BIN
    build = subprocess.run(
        [
            "go",
            "-C",
            str(ROOT / ".deps/reference-atlas-core"),
            "build",
            "-o",
            str(ATLAS_BIN),
            "./cmd/atlas",
        ],
        cwd=ROOT,
        env=GO_ENV,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if build.returncode != 0:
        raise AssertionError(f"Core atlas binary build failed: {build.stdout}")
    return ATLAS_BIN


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


def assert_no_candidate_promotion(inventory: dict) -> None:
    artifact_paths = {
        item.get("path") for item in inventory.get("authority_artifacts", [])
    }
    promoted_candidates = artifact_paths & NON_PROMOTABLE_CANDIDATE_PATHS
    assert not promoted_candidates, (
        "未Review candidate/control metadataをAuthority Surface Artifactへ昇格してはならない: "
        + ", ".join(sorted(promoted_candidates))
    )


def main() -> int:
    coverage = yaml.safe_load((ROOT / "coverage.yaml").read_text(encoding="utf-8"))
    gap = load_json("inventory/surface-inventory-gap.json")
    body = load_json("authority/body-inventory.snapshot.json")
    queue = load_json("authority/review-queue.snapshot.json")
    decisions = load_json("authority/reviews/decisions.json")
    fixture = load_json("fixtures/surface-inventory-gap/negative.fixture.json")

    assert len(fixture["mutations"]) == 10
    assert len(fixture["false_promotions"]) == 6

    verifier.verify_document(copy.deepcopy(gap))

    root_inventory = ROOT / gap["root_inventory"]["path"]
    depth_parity = yaml.safe_load((ROOT / "depth.parity.yaml").read_text(encoding="utf-8"))
    assert depth_parity["completion_status"] == "incomplete"
    assert depth_parity["rows"] == [], "未Review SurfaceをDepth Parity rowへ昇格してはならない"
    reference = depth_parity["reference"]
    assert reference["path"] == "authority/FE_DEPTH_REFERENCE.json"
    assert digest(ROOT / reference["path"]) == reference["digest"]
    assert not root_inventory.exists(), (
        "review済みfinal Authority Surfaceが0件の間はroot Surface Inventoryを発行してはならない"
    )
    assert gap["root_inventory"]["published"] is False

    unpublished_inventory = {
        "authority_lock_digest": coverage["authority_lock_digest"],
        "authority_artifacts": [],
        "items": [],
    }
    assert_no_candidate_promotion(unpublished_inventory)

    expected_bindings = {
        binding["path"]: binding["digest"]
        for binding in gap["authority_bindings"].values()
    }
    assert set(expected_bindings) == AUTHORITY_METADATA_PATHS
    for relative, expected in expected_bindings.items():
        assert digest(ROOT / relative) == expected, f"Authority binding digest mismatch: {relative}"

    for promotion in fixture["false_promotions"]:
        false_promotion = dict(unpublished_inventory)
        false_promotion["authority_artifacts"] = [{"path": promotion["path"]}]
        try:
            assert_no_candidate_promotion(false_promotion)
        except AssertionError as error:
            assert promotion["expected_error"] in str(error)
            pass
        else:
            raise AssertionError(f"偽昇格negative fixtureを拒否できない: {promotion['id']}")

    for mutation in fixture["mutations"]:
        candidate = copy.deepcopy(gap)
        assign(candidate, mutation["field"], mutation["value"])
        try:
            verifier.verify_document(candidate)
        except RuntimeError as error:
            assert mutation["expected_error"] in str(error)
        else:
            raise AssertionError(f"gap negative fixtureを拒否できない: {mutation['id']}")

    queue_summary = queue["summary"]
    denominator = gap["denominator"]
    assert denominator["eligible_documents"] == queue_summary["eligible_documents"]
    assert denominator["raw_anchors"] == body["summary"]["raw_anchors"]
    assert denominator["pending_human"] == queue_summary["pending_human"]
    assert denominator["human_reviewed"] == queue_summary["human_reviewed"]
    assert denominator["included"] == queue_summary["included"]
    assert denominator["excluded"] == queue_summary["excluded"]
    assert denominator["unclassified_pending"] == queue_summary["pending_human"]
    assert denominator["promoted_inventory_items"] == 0
    assert len(decisions["decisions"]) == queue_summary["decisions"] == 0

    policy = gap["completion_policy"]
    assert policy == {
        "machine_proposals_are_inventory_items": False,
        "target_counts_contribute_to_surface_completeness": False,
        "raw_anchor_counts_contribute_to_depth": False,
        "human_decision_required_for_promotion": True,
        "root_inventory_schema_complete": False,
        "root_inventory_completion_effect": "none",
    }
    assert gap["status"] == "incomplete-human-review-and-runtime-gaps"
    assert queue["status"] == decisions["status"] == "incomplete-human-review-required"
    assert gap["core_v2_expected_failures"] == {
        "definitive_audit": {
            "command": "atlas audit <repo-root> --gate definitive",
            "missing_required_root_artifact": "surface.inventory.yaml",
            "pending_human": 2786,
            "completion_effect": "none",
        }
    }

    verification_gap = gap["verification_gap"]
    for item in (
        verification_gap["root_candidate"],
        verification_gap["latest_read_only_runtime_contract"],
        verification_gap["next_runtime_plan"],
        verification_gap["matrix"],
        verification_gap["scenario_index"],
        verification_gap["closure_plan"],
    ):
        assert digest(ROOT / item["path"]) == item["digest"]
    assert verification_gap == {
        "root_candidate": verification_gap["root_candidate"],
        "latest_read_only_runtime_contract": verification_gap["latest_read_only_runtime_contract"],
        "next_runtime_plan": verification_gap["next_runtime_plan"],
        "matrix": verification_gap["matrix"],
        "scenario_index": verification_gap["scenario_index"],
        "closure_plan": verification_gap["closure_plan"],
        "matrix_rows": 910,
        "required_rows": 910,
        "runtime_closed_rows": 36,
        "runtime_gap_rows": 874,
        "required_variant_execution_cells": 1820,
        "closed_variant_execution_cells": 72,
        "variant_execution_gaps": 1748,
        "authority_atomic_rows": 0,
        "completion_eligible_rows": 0,
        "planned_rows": 874,
        "completion_effect": "none",
    }
    runtime_progress = gap["runtime_progress"]
    assert runtime_progress == {
        "latest_read_only_contract_id": "zero-trust-tranche-004-contract-v1",
        "next_tranche_id": "zt-tranche-006",
        "next_tranche_status": "planned",
        "next_tranche_required_cells": 8,
        "runtime_execution_performed": False,
        "compose_started": False,
        "semantic_credit": 0,
        "completion_effect": "none",
    }
    depth_gap = gap["depth_parity_gap"]
    assert digest(ROOT / depth_gap["document"]["path"]) == depth_gap["document"]["digest"]
    assert depth_gap["completion_status"] == "incomplete"
    assert depth_gap["rows"] == 0
    assert depth_gap["completion_effect"] == "none"

    atlas_bin = ensure_atlas_bin()
    audit = subprocess.run(
        [
            str(atlas_bin),
            "audit",
            str(ROOT),
            "--gate",
            "definitive",
        ],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    assert audit.returncode != 0, "未発行root Surface InventoryでDefinitive auditが成功してはならない"
    assert "surface.inventory.yaml" in audit.stdout, audit.stdout
    assert "読み込めません" in audit.stdout, audit.stdout
    expected_audit = gap["core_v2_expected_failures"]["definitive_audit"]
    assert expected_audit["missing_required_root_artifact"] in audit.stdout, audit.stdout
    print(
        "Surface Inventory Gap検証済み: "
        f"root=unpublished pending-human={denominator['pending_human']} "
        "promoted=0 runtime-closed=36/910 eligible=0 completion-effect=none"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
