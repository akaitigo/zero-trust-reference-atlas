#!/usr/bin/env python3
"""Row単位ProvenanceがDefinitive creditへ誤算入されないことを検証する。"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import generate_definitive_provenance_eligibility as generator


ROOT = generator.ROOT
INPUT = generator.OUTPUT


def verify_binding(item: Any) -> None:
    if not isinstance(item, dict) or set(item) != {"path", "digest"}:
        raise RuntimeError("eligibility binding contract mismatch")
    relative = item.get("path")
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise RuntimeError("eligibility binding path mismatch")
    target = ROOT / relative
    if not target.is_file() or target.is_symlink() or generator.sha(target) != item.get("digest"):
        raise RuntimeError("eligibility binding digest mismatch")


def verify_document(candidate: dict[str, Any]) -> None:
    expected = generator.build_document()
    schema = json.loads((ROOT / generator.SCHEMA).read_text(encoding="utf-8"))
    if schema.get("additionalProperties") is not False or set(candidate) != set(schema["required"]):
        raise RuntimeError("eligibility Schema shape mismatch")
    if candidate.get("status") != expected["status"]:
        raise RuntimeError("eligibility projection status mismatch")
    if candidate.get("completion_effect") != "none":
        raise RuntimeError("completion effect must remain none")
    if candidate.get("summary") != expected["summary"]:
        raise RuntimeError("eligibility summary mismatch")
    rows = candidate.get("rows")
    if not isinstance(rows, list) or len(rows) != 910:
        raise RuntimeError("eligibility row denominator mismatch")
    expected_rows = {item["id"]: item for item in expected["rows"]}
    if len({item.get("id") for item in rows}) != 910 or set(item.get("id") for item in rows) != set(expected_rows):
        raise RuntimeError("eligibility row identity mismatch")
    for row in rows:
        expected_row = expected_rows[row["id"]]
        if row.get("runtime_status") != expected_row["runtime_status"] or row.get("runtime_proof_bound") != expected_row["runtime_proof_bound"] or row.get("runtime_variant_cells_closed") != expected_row["runtime_variant_cells_closed"]:
            raise RuntimeError("runtime provenance mismatch")
        if row.get("proof_path") != expected_row["proof_path"]:
            raise RuntimeError("proof binding mismatch")
        bounded = row.get("bounded_provenance", {})
        if bounded.get("definitive_credit") is not False:
            raise RuntimeError("bounded provenance must not receive definitive credit")
        if bounded.get("row_specific") is not False:
            raise RuntimeError("bounded provenance must remain non-row-specific")
        if bounded != expected_row["bounded_provenance"]:
            raise RuntimeError("bounded provenance projection mismatch")
        authority = row.get("authority", {})
        if authority.get("human_decision_id") is not None or authority.get("atomic") is not False:
            raise RuntimeError("Authority atomic binding must remain absent")
        if authority != expected_row["authority"]:
            raise RuntimeError("Authority source projection mismatch")
        if row.get("completion_eligible") is not False:
            raise RuntimeError("row completion eligibility must remain false")
        if row.get("semantic_credit") != 0:
            raise RuntimeError("row semantic credit must remain zero")
        if row.get("variant_profile_ids") != expected_row["variant_profile_ids"]:
            raise RuntimeError("variant profile binding mismatch")
        if row != expected_row:
            raise RuntimeError("eligibility row projection mismatch")
    if candidate.get("bindings") != expected["bindings"]:
        raise RuntimeError("eligibility binding set mismatch")
    for item in candidate["bindings"].values():
        verify_binding(item)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default=str(INPUT))
    args = parser.parse_args()
    value = json.loads(Path(args.input).read_text(encoding="utf-8"))
    verify_document(value)
    print("Definitive provenance eligibility契約検証済み: rows=910 eligible=0 semantic-credit=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
