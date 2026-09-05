#!/usr/bin/env python3
"""tranche-005計画がRuntime closureやAuthority昇格を偽装しないことを検証する。"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import generate_tranche_005_plan as generator


ROOT = generator.ROOT
INPUT = generator.OUTPUT


def verify_binding(item: Any) -> None:
    if not isinstance(item, dict) or set(item) != {"path", "digest"}:
        raise RuntimeError("plan binding contract mismatch")
    relative = item.get("path")
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise RuntimeError("plan binding path mismatch")
    target = ROOT / relative
    if not target.is_file() or target.is_symlink() or generator.sha(target) != item.get("digest"):
        raise RuntimeError("plan binding digest mismatch")


def verify_document(candidate: dict[str, Any]) -> None:
    expected = generator.build_document()
    schema = json.loads((ROOT / generator.SCHEMA).read_text(encoding="utf-8"))
    if schema.get("additionalProperties") is not False or set(candidate) != set(schema["required"]):
        raise RuntimeError("plan Schema shape mismatch")
    for key in ("schema_version", "id", "atlas_id", "tranche_id", "status"):
        if candidate.get(key) != expected[key]:
            raise RuntimeError("plan Schema constant mismatch")
    if candidate.get("runtime_execution_performed") is not False:
        raise RuntimeError("runtime execution must remain unperformed")
    if candidate.get("compose_started") is not False:
        raise RuntimeError("compose must remain unstarted")
    if candidate.get("completion_effect") != "none":
        raise RuntimeError("completion effect must remain none")
    if candidate.get("semantic_credit") != 0:
        raise RuntimeError("semantic credit must remain zero")
    if candidate.get("human_review_performed") is not False:
        raise RuntimeError("Human Review must remain unperformed")

    readiness = candidate.get("runtime_readiness", {})
    expected_readiness = expected["runtime_readiness"]
    if readiness.get("ready") != expected_readiness["ready"]:
        raise RuntimeError("runtime readiness mismatch")
    if readiness.get("runner_accepts_tranche") != expected_readiness["runner_accepts_tranche"]:
        raise RuntimeError("runner support mismatch")
    if readiness.get("harness_present") != expected_readiness["harness_present"]:
        raise RuntimeError("harness readiness mismatch")
    if readiness.get("dedicated_surface_handlers") != expected_readiness["dedicated_surface_handlers"]:
        raise RuntimeError("dedicated handler readiness mismatch")
    if readiness.get("blockers") != expected_readiness["blockers"]:
        raise RuntimeError("readiness blocker contract mismatch")
    if readiness.get("execution_route") != expected_readiness["execution_route"]:
        raise RuntimeError("execution route mismatch")
    if readiness.get("planned_runner_selection_contract") != expected_readiness["planned_runner_selection_contract"]:
        raise RuntimeError("planned runner selection contract mismatch")
    if readiness.get("planned_harness_contract") != expected_readiness["planned_harness_contract"]:
        raise RuntimeError("planned harness contract mismatch")
    if readiness.get("execution_prerequisites") != expected_readiness["execution_prerequisites"]:
        raise RuntimeError("execution prerequisite mismatch")
    if readiness != expected_readiness:
        raise RuntimeError("runtime readiness projection mismatch")

    counts = candidate.get("counts", {})
    if counts != expected["counts"]:
        raise RuntimeError("cell denominator mismatch")
    cells = candidate.get("cells")
    if not isinstance(cells, list) or len(cells) != 8:
        raise RuntimeError("cell denominator mismatch")
    expected_cells = {item["id"]: item for item in expected["cells"]}
    if len({item.get("id") for item in cells}) != 8:
        raise RuntimeError("cell denominator mismatch")
    seen_oracles: set[str] = set()
    for cell in cells:
        expected_cell = expected_cells.get(cell.get("id"))
        if expected_cell is None:
            raise RuntimeError("cell identity mismatch")
        if cell.get("status") != "planned" or cell.get("completion_eligible") is not False:
            raise RuntimeError("planned cell must remain open")
        if cell.get("semantic_credit") != 0:
            raise RuntimeError("semantic credit must remain zero")
        if cell.get("authority_atomic_binding") is not None:
            raise RuntimeError("Authority atomic binding must remain absent")
        execution = cell.get("execution_contract", {})
        if execution.get("first_attempt_required") is not True or execution.get("attempts") != 1 or execution.get("retries") != 0:
            raise RuntimeError("first-attempt contract mismatch")
        if execution.get("dedicated_runtime_required") is not True or execution.get("atomic_publish_required") is not True or execution.get("retain_prior_success_on_failure") is not True:
            raise RuntimeError("dedicated runtime publication contract mismatch")
        if cell.get("required_runtime_roles") != ["identity", "policy", "enforcement", "telemetry"]:
            raise RuntimeError("runtime role contract mismatch")
        if cell.get("required_artifacts") != ["token", "decision", "log", "trace", "metric"]:
            raise RuntimeError("required artifact contract mismatch")
        if cell.get("required_bindings") != ["source_digest", "harness_digest", "runtime_identity"]:
            raise RuntimeError("runtime binding contract mismatch")
        oracle = cell.get("oracle", {})
        if oracle.get("id") != expected_cell["oracle"]["id"] or oracle.get("dedicated") is not True:
            raise RuntimeError("oracle identity mismatch")
        if oracle["id"] in seen_oracles or oracle != expected_cell["oracle"]:
            raise RuntimeError("oracle identity mismatch")
        seen_oracles.add(oracle["id"])
    if cells != expected["cells"]:
        raise RuntimeError("cell plan mismatch")
    if candidate.get("bindings") != expected["bindings"]:
        raise RuntimeError("plan binding set mismatch")
    for item in candidate["bindings"].values():
        verify_binding(item)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default=str(INPUT))
    args = parser.parse_args()
    candidate = json.loads(Path(args.input).read_text(encoding="utf-8"))
    verify_document(candidate)
    readiness = candidate["runtime_readiness"]
    print(
        "tranche-005計画契約検証済み: "
        f"cells=8 open=8 runtime=false ready={str(readiness['ready']).lower()} blockers={len(readiness['blockers'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
