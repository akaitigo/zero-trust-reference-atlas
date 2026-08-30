#!/usr/bin/env python3
"""Root MatrixとBehavior×Scenario×Variant専用Proofの結合を検証する。"""

from __future__ import annotations

import json
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
REQUIRED_VARIANTS = {"keycloak-opa-envoy-otel", "keycloak-openfga-envoy-otel"}


def main() -> int:
    matrix = yaml.safe_load((ROOT / "verification.matrix.yaml").read_text(encoding="utf-8"))
    plan = json.loads((ROOT / "evidence/scenarios/closure-plan.json").read_text(encoding="utf-8"))
    if matrix.get("schema_version") != 2 or matrix.get("atlas_id") != "zero-trust-reference-atlas":
        raise RuntimeError("Verification Matrix identityが不正です")
    rows = matrix.get("rows")
    if not isinstance(rows, list) or len(rows) != 910 or len(plan["rows"]) != 910:
        raise RuntimeError("Verification Matrix denominatorが910 rowではありません")
    expected = {(row["behavior_id"], row["scenario"]): row for row in plan["rows"]}
    observed = set()
    closed_rows = 0
    gap_rows = 0
    for row in rows:
        key = (row.get("behavior_id"), row.get("scenario"))
        if key in observed or key not in expected:
            raise RuntimeError(f"Verification Matrix rowが未知または重複です: {key}")
        observed.add(key)
        if row.get("applicability") != "required" or row.get("execution_requirement") != "runtime" or row.get("profile") != "container":
            raise RuntimeError(f"未閉鎖rowがnot-applicable/staticへ退避されています: {key}")
        plan_row = expected[key]
        proof = json.loads((ROOT / plan_row["proof_path"]).read_text(encoding="utf-8"))
        if row.get("proof_obligation_id") != proof.get("id") or row.get("evidence_ids") != [proof.get("id")]:
            raise RuntimeError(f"Matrix rowがBehavior専用Proofへ接続されていません: {key}")
        variants = proof.get("dedicated_variant_runtime")
        if not isinstance(variants, list) or {item.get("variant_profile_id") for item in variants} != REQUIRED_VARIANTS:
            raise RuntimeError(f"Matrix rowのVariant denominatorが不正です: {key}")
        statuses = {item.get("status") for item in variants}
        if statuses == {"closed-by-dedicated-runtime"}:
            closed_rows += 1
            for item in variants:
                record = item.get("dedicated_runtime_record")
                if not isinstance(record, dict) or record.get("attempts") != 1 or record.get("retries") != 0 or record.get("final_status") != "passed":
                    raise RuntimeError(f"closed Variantがfirst-attempt Runtime Proofではありません: {key}")
                if not record.get("oracle", {}).get("passed") or set(record.get("artifacts", {})) != {"token", "decision", "log", "trace"} or not record.get("metric_artifact"):
                    raise RuntimeError(f"closed Variantの専用Artifact/Oracleが不足しています: {key}")
        elif statuses == {"gap"}:
            gap_rows += 1
            if any(item.get("dedicated_runtime_record") is not None or not item.get("gap_reasons") for item in variants):
                raise RuntimeError(f"未閉鎖VariantのGapが不正です: {key}")
        else:
            raise RuntimeError(f"row内でVariantを部分閉鎖しています: {key} status={statuses}")
    if observed != set(expected) or closed_rows != plan["summary"]["completed_rows"] or gap_rows != plan["summary"]["planned_rows"]:
        raise RuntimeError("Verification MatrixとClosure Plan集計が一致しません")
    print(f"Verification Matrix Proof結合を検証しました: rows=910 closed={closed_rows} gaps={gap_rows} variants=1820")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
