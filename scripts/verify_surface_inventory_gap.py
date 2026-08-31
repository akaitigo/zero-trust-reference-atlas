#!/usr/bin/env python3
"""Surface Inventory gap staging が偽昇格せず denominator に一致することを検証する。"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import generate_gap_staging as generator


ROOT = generator.ROOT
INPUT = generator.OUTPUT
SCHEMA = ROOT / "schemas/surface-inventory-gap.schema.json"


def verify_binding(item: Any) -> None:
    if not isinstance(item, dict) or set(item) != {"path", "digest"}:
        raise RuntimeError("gap binding contract mismatch")
    relative = item.get("path")
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise RuntimeError("gap binding path mismatch")
    target = ROOT / relative
    if not target.is_file() or target.is_symlink() or generator.sha(target) != item.get("digest"):
        raise RuntimeError("gap binding digest mismatch")


def verify_document(candidate: dict[str, Any]) -> None:
    expected = json.loads(generator.render())
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    expected_keys = set(schema["required"])
    if schema.get("additionalProperties") is not False or set(candidate) != expected_keys:
        raise RuntimeError("surface inventory gap Schema shape mismatch")
    for key in ("schema_version", "id", "atlas_id", "epoch", "status", "gap_reason"):
        if candidate.get(key) != expected[key]:
            raise RuntimeError("surface inventory gap constant mismatch")

    root_inventory = candidate.get("root_inventory", {})
    if root_inventory != expected["root_inventory"] or (ROOT / "surface.inventory.yaml").exists():
        raise RuntimeError("root Surface Inventory must remain unpublished")

    authority_bindings = candidate.get("authority_bindings")
    if authority_bindings != expected["authority_bindings"]:
        raise RuntimeError("Authority binding set mismatch")
    for item in authority_bindings.values():
        verify_binding(item)

    denominator = candidate.get("denominator")
    if denominator != expected["denominator"]:
        raise RuntimeError("Authority denominator mismatch")

    verification_gap = candidate.get("verification_gap")
    if verification_gap != expected["verification_gap"]:
        raise RuntimeError("Verification gap mismatch")
    for item in (
        verification_gap["root_candidate"],
        verification_gap["latest_read_only_runtime_contract"],
        verification_gap["next_runtime_plan"],
        verification_gap["matrix"],
        verification_gap["scenario_index"],
        verification_gap["closure_plan"],
    ):
        verify_binding(item)

    runtime_progress = candidate.get("runtime_progress")
    if runtime_progress != expected["runtime_progress"]:
        raise RuntimeError("Runtime progress mismatch")

    expected_failures = candidate.get("core_v2_expected_failures")
    if expected_failures != expected["core_v2_expected_failures"]:
        raise RuntimeError("Core v2 expected failure mismatch")

    depth_parity_gap = candidate.get("depth_parity_gap")
    if depth_parity_gap != expected["depth_parity_gap"]:
        raise RuntimeError("Depth parity gap mismatch")
    verify_binding(depth_parity_gap["document"])

    completion_policy = candidate.get("completion_policy")
    if completion_policy != expected["completion_policy"]:
        raise RuntimeError("Completion policy mismatch")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default=str(INPUT))
    args = parser.parse_args()
    candidate = json.loads(Path(args.input).read_text(encoding="utf-8"))
    verify_document(candidate)
    gap = candidate["verification_gap"]
    print(
        "Surface Inventory gap契約検証済み: "
        f"pending-human={candidate['denominator']['pending_human']} "
        f"runtime-closed={gap['runtime_closed_rows']}/{gap['required_rows']} "
        f"eligible={gap['completion_eligible_rows']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
