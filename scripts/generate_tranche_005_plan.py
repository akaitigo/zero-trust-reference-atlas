#!/usr/bin/env python3
"""tranche-005を未実行の専用Runtime計画として決定論的に生成する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "inventory/tranche-005-runtime-plan.json"
SCHEMA = "schemas/tranche-runtime-plan.schema.json"
FIXTURE = "fixtures/tranche-005/plan-negative.fixture.json"
TRANCHE_ID = "zt-tranche-005"
PROFILES = ["keycloak-opa-envoy-otel", "keycloak-openfga-envoy-otel"]
ORACLES = {
    "data.in-transit": {
        "assertions": [
            "plaintext-or-untrusted-transport-rejected",
            "mtls-peer-identity-validated",
            "authorized-encrypted-path-remains-available",
        ],
        "failure_stimulus": "attempt protected-resource access without a trusted transport identity",
    },
    "device.inventory-binding": {
        "assertions": [
            "request-device-and-inventory-identity-mismatch-rejected",
            "matching-inventory-bound-path-remains-available",
            "decision-correlates-device-identity",
        ],
        "failure_stimulus": "present a valid subject token with a mismatched device inventory identity",
    },
    "device.posture-outage": {
        "assertions": [
            "unavailable-or-stale-posture-does-not-permit",
            "failure-mode-is-explicit-and-policy-bound",
            "posture-recovery-requires-fresh-evaluation",
        ],
        "failure_stimulus": "make the posture signal unavailable for a protected request",
    },
    "device.quarantine-remediation": {
        "assertions": [
            "quarantined-device-denied-protected-resource",
            "remediation-path-remains-available",
            "quarantine-cannot-bypass-policy-enforcement",
        ],
        "failure_stimulus": "request a protected resource from a quarantined device while probing the remediation path",
    },
}


def sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def binding(relative: str) -> dict[str, str]:
    return {"path": relative, "digest": sha(ROOT / relative)}


def load_json(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def build_document() -> dict[str, Any]:
    closure = load_json("evidence/scenarios/closure-plan.json")
    matrix = yaml.safe_load((ROOT / "verification.matrix.yaml").read_text(encoding="utf-8"))
    tranche = next(item for item in closure["tranches"] if item["id"] == TRANCHE_ID)
    matrix_by_id = {item["proof_obligation_id"]: item for item in matrix["rows"]}
    cells = []
    for row_id in tranche["row_ids"]:
        row = matrix_by_id[row_id]
        behavior_id = row["behavior_id"]
        for profile in PROFILES:
            cells.append(
                {
                    "id": f"cell.{behavior_id}.failure.{profile}",
                    "proof_obligation_id": row_id,
                    "behavior_id": behavior_id,
                    "scenario": "failure",
                    "variant_profile_id": profile,
                    "status": "planned",
                    "completion_eligible": False,
                    "semantic_credit": 0,
                    "authority_atomic_binding": None,
                    "execution_contract": {
                        "dedicated_runtime_required": True,
                        "first_attempt_required": True,
                        "attempts": 1,
                        "retries": 0,
                        "atomic_publish_required": True,
                        "retain_prior_success_on_failure": True,
                    },
                    "required_runtime_roles": ["identity", "policy", "enforcement", "telemetry"],
                    "required_artifacts": ["token", "decision", "log", "trace", "metric"],
                    "required_bindings": ["source_digest", "harness_digest", "runtime_identity"],
                    "oracle": {
                        "id": f"oracle.{behavior_id}.failure.{profile}",
                        "dedicated": True,
                        **ORACLES[behavior_id],
                    },
                }
            )
    return {
        "schema_version": 1,
        "id": "zero-trust-tranche-005-runtime-plan-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "tranche_id": TRANCHE_ID,
        "status": "planned-runtime-required",
        "runtime_execution_performed": False,
        "compose_started": False,
        "human_review_performed": False,
        "semantic_credit": 0,
        "completion_effect": "none",
        "bindings": {
            "schema": binding(SCHEMA),
            "negative_fixture": binding(FIXTURE),
            "closure_plan": binding("evidence/scenarios/closure-plan.json"),
            "scenario_index": binding("evidence/scenarios/index.json"),
            "verification_matrix": binding("verification.matrix.yaml"),
            "root_candidate": binding("inventory/core-v2-root-candidate.json"),
            "prior_tranche_contract": binding("evidence/contracts/tranche-004.contract.json"),
            "reference_system": binding("integration/reference-system.yaml"),
            "compose_definition": binding("integration/compose.yaml"),
        },
        "counts": {
            "behavior_rows": 4,
            "variant_profiles": 2,
            "required_cells": 8,
            "runtime_closed_cells": 0,
            "runtime_gap_cells": 8,
            "completion_eligible_cells": 0,
        },
        "cells": cells,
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
            raise RuntimeError("tranche-005 runtime planがstaleです")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        temporary = OUTPUT.with_suffix(".json.tmp")
        temporary.write_bytes(data)
        os.replace(temporary, OUTPUT)
    print("tranche-005計画検証済み: behaviors=4 variants=2 cells=8 runtime=false semantic-credit=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
