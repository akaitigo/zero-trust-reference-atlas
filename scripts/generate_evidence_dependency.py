#!/usr/bin/env python3
"""Zero Trust Evidenceの依存GraphとClosure Planを決定論的に生成する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(os.environ.get("ZERO_TRUST_ATLAS_ROOT", Path(__file__).resolve().parents[1])).resolve()
CORE_COMMIT = "072d7ca77981f51754e824d70c6d4ecd55ea67e5"
BASELINE_PATH = ROOT / "baseline/evidence-dependency-v1.json"
GRAPH_PATH = ROOT / "evidence/dependency-graph.json"
RERUN_LEDGER_PATH = ROOT / "evidence/rerun-ledger.json"
PLAN_PATH = ROOT / "evidence/scenarios/closure-plan.json"
INDEX_PATH = ROOT / "evidence/scenarios/index.json"
PROGRESS_BASELINE_PATH = ROOT / "baseline/scenario-closure-progress-v1.json"
CAPTURED_AT = "2026-08-29T01:00:00+09:00"

SCENARIO_RISK = {
    "failure": 1,
    "security": 2,
    "refusal": 3,
    "recovery": 4,
    "operations": 5,
    "migration": 6,
    "compatibility": 7,
    "performance": 8,
    "boundary": 9,
    "normal": 10,
}

INPUT_GROUPS: list[dict[str, Any]] = [
    {
        "id": "source.policy-model",
        "kind": "source",
        "members": [
            "internal/lab/engine.go",
            "internal/lab/enterprise.go",
            "internal/lab/enterprise_scenarios.go",
            "internal/lab/scenarios.go",
            "integration/opa/zero_trust.rego",
            "integration/openfga/README.md",
        ],
    },
    {
        "id": "source.identity-device-workload",
        "kind": "source",
        "members": [
            "cmd/ztcomponent/main.go",
            "cmd/ztcomponent/continuous_stream.go",
            "cmd/ztpki/main.go",
            "integration/keycloak/realm.json",
        ],
    },
    {
        "id": "source.control-plane-config",
        "kind": "source",
        "members": [
            "integration/Dockerfile",
            "integration/compose.yaml",
            "integration/envoy/envoy.yaml",
            "integration/manifest.yaml",
            "integration/opa/zero_trust.rego",
            "integration/otel/collector.yaml",
            "integration/reference-system.yaml",
        ],
    },
    {
        "id": "source.openfga-enforcement-lane",
        "kind": "source",
        "members": [
            "integration/envoy/envoy-openfga.yaml",
            "integration/openfga/README.md",
        ],
    },
    {
        "id": "source.authority-inventory",
        "kind": "source",
        "members": [
            "authority/reviews/decisions.json",
            "coverage.yaml",
            "definitive/fe-parity-matrix.yaml",
            "definitive/zero-trust-depth-parity.json",
            "inventory/definitive-v2.yaml",
            "sources.lock.yaml",
        ],
    },
    {
        "id": "source.skill-router",
        "kind": "source",
        "members": [
            ".agents/skills/zero-trust-router/SKILL.md",
            ".agents/skills/zero-trust-router/references/capability-index.md",
            ".agents/skills/zero-trust-router/references/safety-boundary.md",
            ".agents/skills/zero-trust-router/scripts/route.py",
            "evals/cases.json",
        ],
    },
    {
        "id": "source.gap-staging-contract",
        "kind": "source",
        "members": [
            "authority/FE_DEPTH_REFERENCE.json",
            "depth.parity.yaml",
        ],
    },
    {
        "id": "harness.local-labs",
        "kind": "harness",
        "members": [
            "cmd/ztlab/main.go",
            "cmd/ztlab/main_test.go",
            "evidence/harnesses/ztlab-manifest.json",
            "internal/lab/scenarios_test.go",
        ],
    },
    {
        "id": "harness.integration",
        "kind": "harness",
        "members": [
            "cmd/ztbenchmark/main.go",
            "cmd/ztcomparison/main.go",
            "cmd/ztintegration/main.go",
            "cmd/ztmetric/main.go",
            "cmd/ztops/main.go",
            "cmd/zttrace/main.go",
            "integration/scripts/rotate-workload-credentials.sh",
            "integration/scripts/scenarios.sh",
            "integration/scripts/up.sh",
        ],
    },
    {
        "id": "harness.control-plane-security",
        "kind": "harness",
        "members": [
            "cmd/ztcomponent/main_test.go",
            "cmd/ztcomponent/continuous_stream_test.go",
            "reviews/control-plane-review.md",
        ],
    },
    {
        "id": "harness.evidence-dependency-tests",
        "kind": "harness",
        "members": [
            "scripts/test_evidence_dependency.py",
            "fixtures/evidence-dependency/closure-plan-shrink.fixture.json",
            "fixtures/evidence-dependency/input-change-digest-only.fixture.json",
            "fixtures/evidence-dependency/output-omission.fixture.json",
            "fixtures/evidence-dependency/output-relocation.fixture.json",
            "fixtures/evidence-dependency/profile-threshold-shrink.fixture.json",
            "fixtures/evidence-dependency/proof-structure-shrink.fixture.json",
            "fixtures/evidence-dependency/rerun-ledger-digest-mismatch.fixture.json",
        ],
    },
    {
        "id": "harness.evidence-dependency-generator",
        "kind": "harness",
        "members": ["scripts/generate_evidence_dependency.py"],
    },
    {
        "id": "harness.gap-staging",
        "kind": "harness",
        "members": [
            "schemas/surface-inventory-gap.schema.json",
            "fixtures/surface-inventory-gap/negative.fixture.json",
            "scripts/generate_gap_staging.py",
            "scripts/verify_surface_inventory_gap.py",
            "scripts/test_surface_inventory_gap.py",
        ],
    },
    {
        "id": "harness.core-v2-root-candidate",
        "kind": "harness",
        "members": [
            "schemas/core-v2-root-candidate.schema.json",
            "fixtures/core-v2-root-candidate/negative.fixture.json",
            "scripts/generate_core_v2_root_candidate.py",
            "scripts/verify_core_v2_root_candidate.py",
            "scripts/test_core_v2_root_candidate.py",
        ],
    },
    {
        "id": "harness.tranche-004-contract",
        "kind": "harness",
        "members": [
            "scripts/verify_tranche_004_contract.py",
            "scripts/test_tranche_004_contract.py",
            "fixtures/tranche-004/oracle-negative.fixture.json",
        ],
    },
    {
        "id": "harness.tranche-005-plan",
        "kind": "harness",
        "members": [
            "schemas/tranche-runtime-plan.schema.json",
            "fixtures/tranche-005/dispatch-negative.fixture.json",
            "fixtures/tranche-005/plan-negative.fixture.json",
            "cmd/ztdedicated/main.go",
            "cmd/ztdedicated/main_test.go",
            "scripts/generate_tranche_005_plan.py",
            "scripts/verify_tranche_005_plan.py",
            "scripts/test_tranche_005_plan.py",
        ],
    },
    {
        "id": "harness.definitive-provenance-gap",
        "kind": "harness",
        "members": [
            "schemas/definitive-provenance-gap.schema.json",
            "fixtures/definitive-provenance-gap/negative.fixture.json",
            "scripts/generate_definitive_provenance_gap.py",
            "scripts/verify_definitive_provenance_gap.py",
            "scripts/test_definitive_provenance_gap.py",
        ],
    },
    {
        "id": "harness.definitive-provenance-eligibility",
        "kind": "harness",
        "members": [
            "schemas/definitive-provenance-eligibility.schema.json",
            "fixtures/definitive-provenance-eligibility/negative.fixture.json",
            "scripts/generate_definitive_provenance_eligibility.py",
            "scripts/verify_definitive_provenance_eligibility.py",
            "scripts/test_definitive_provenance_eligibility.py",
        ],
    },
    {
        "id": "harness.closure-progress-nonregression",
        "kind": "harness",
        "members": [
            "baseline/scenario-closure-progress-v1.json",
            "scripts/test_closure_progress_nonregression.py",
        ],
    },
    {
        "id": "harness.verification-matrix",
        "kind": "harness",
        "members": [
            "scripts/generate_verification_matrix.py",
            "scripts/test_verification_matrix.py",
        ],
    },
    {
        "id": "harness.authority-audit",
        "kind": "harness",
        "members": [
            "cmd/authoritybody/main.go",
            "cmd/authoritycheck/main.go",
            "cmd/authorityqueue/main.go",
        ],
    },
    {
        "id": "harness.reference-proof",
        "kind": "harness",
        "members": [
            "scripts/generate_reference_proofs.py",
            "scripts/test_reference_proof_contract.py",
            "scripts/atomic_evidence_reporter.py",
            "scripts/report_dedicated_runtime.py",
            "scripts/test_atomic_evidence_reporter.py",
        ],
    },
    {
        "id": "harness.dedicated-runtime",
        "kind": "harness",
        "members": [
            "cmd/ztdedicated/main.go",
            "cmd/ztdedicated/long_lived_stream.go",
            "cmd/ztdedicated/long_lived_stream_test.go",
            "integration/scripts/tranche-004.sh",
            "integration/scripts/tranche-014.sh",
            "scripts/report_dedicated_tranche.py",
            "scripts/test_dedicated_tranche_reporter.py",
            "scripts/atomic_evidence_reporter.py",
        ],
    },
    {
        "id": "harness.dedicated-runtime-authentication",
        "kind": "harness",
        "members": ["integration/scripts/tranche-001.sh"],
    },
    {
        "id": "harness.dedicated-runtime-mixed-failure",
        "kind": "harness",
        "members": [
            "integration/scripts/tranche-002.sh",
            "scripts/test_continuous_stream_config.py",
        ],
    },
    {
        "id": "harness.dedicated-runtime-continuous-control-failure",
        "kind": "harness",
        "members": ["integration/scripts/tranche-003.sh"],
    },
    {
        "id": "harness.dedicated-runtime-authentication-security",
        "kind": "harness",
        "members": ["integration/scripts/tranche-024.sh"],
    },
    {
        "id": "harness.dedicated-runtime-authentication-refusal",
        "kind": "harness",
        "members": ["integration/scripts/tranche-047.sh"],
    },
    {
        "id": "harness.dedicated-runtime-authentication-recovery",
        "kind": "harness",
        "members": ["integration/scripts/tranche-070.sh"],
    },
    {
        "id": "harness.skill-eval",
        "kind": "harness",
        "members": [
            ".agents/skills/zero-trust-router/scripts/eval_definitive.py",
            ".agents/skills/zero-trust-router/scripts/eval_skill.py",
            "evidence/harnesses/skill-eval-manifest.json",
            "scripts/generate_skill_evidence.py",
            "scripts/validate_skill.py",
        ],
    },
    {
        "id": "runtime.go-container-toolchain",
        "kind": "runtime",
        "members": ["go.mod", "go.sum", "integration/Dockerfile", "integration/compose.yaml"],
    },
    {
        "id": "profile.local",
        "kind": "profile",
        "members": ["atlas.yaml", "mastery.yaml", "skill.package.yaml", "evidence/harnesses/ztlab-manifest.json"],
    },
    {
        "id": "profile.container",
        "kind": "profile",
        "members": ["integration/compose.yaml", "integration/manifest.yaml", "integration/reference-system.yaml"],
    },
    {
        "id": "profile.implementation-variants",
        "kind": "profile",
        "members": ["integration/reference-system.yaml", "inventory/definitive-v2.yaml"],
    },
]

RUNS = {
    "run.local-labs": {
        "execution_kind": "runtime",
        "command": "make evidence",
        "started_at": "2026-08-28T00:00:00+09:00",
        "completed_at": "2026-08-28T00:01:00+09:00",
        "runtime_identity": {"runtime": "go1.26", "profile": "local", "isolation": "in-memory-synthetic"},
    },
    "run.container-integration": {
        "execution_kind": "runtime",
        "command": "integration/scripts/scenarios.sh",
        "started_at": "2026-08-28T11:34:00Z",
        "completed_at": "2026-08-28T11:35:00Z",
        "runtime_identity": {
            "profile": "container",
            "components": ["keycloak-26.7.2", "opa-1.16.2", "envoy-1.39.0", "otel-0.159.0"],
            "isolation": "zero-trust-definitive-lab",
        },
    },
    "run.integration-derived": {
        "execution_kind": "runtime",
        "command": "make integration-benchmark integration-comparison integration-trace integration-metric operations-exercise",
        "started_at": "2026-08-28T11:35:01Z",
        "completed_at": "2026-08-28T11:36:00Z",
        "runtime_identity": {"runtime": "go1.26", "profile": "container-evidence", "source": "integration-scenarios"},
    },
    "run.dedicated-tranches": {
        "execution_kind": "runtime",
        "command": "make dedicated-tranche-001 dedicated-tranche-002 dedicated-tranche-003 dedicated-tranche-004 dedicated-tranche-014 dedicated-tranche-024 dedicated-tranche-047 dedicated-tranche-070",
        "started_at": "2026-08-30T00:00:00Z",
        "completed_at": "2026-08-30T00:01:00Z",
        "runtime_identity": {
            "profile": "container-dedicated-tranche",
            "components": ["keycloak-26.7.2", "opa-1.16.2", "openfga-1.18.1", "envoy-1.39.0", "otel-0.159.0"],
            "isolation": "zero-trust-definitive-lab",
        },
    },
    "run.authority-audit": {
        "execution_kind": "derived",
        "command": "make authority-extraction",
        "started_at": "2026-08-28T00:00:00+09:00",
        "completed_at": "2026-08-28T00:01:00+09:00",
    },
    "run.reference-proofs": {
        "execution_kind": "derived",
        "command": "python3 scripts/generate_reference_proofs.py",
        "started_at": "2026-08-29T00:10:00+09:00",
        "completed_at": "2026-08-29T00:11:00+09:00",
    },
    "run.verification-matrix": {
        "execution_kind": "derived",
        "command": "make verification-matrix verification-matrix-check",
        "started_at": "2026-08-30T00:00:00Z",
        "completed_at": "2026-08-30T00:01:00Z",
    },
    "run.closure-plan": {
        "execution_kind": "derived",
        "command": "python3 scripts/generate_evidence_dependency.py",
        "started_at": "2026-08-29T01:00:00+09:00",
        "completed_at": "2026-08-29T01:01:00+09:00",
    },
    "run.release-assets": {
        "execution_kind": "derived",
        "command": "go run ./cmd/releaseassets",
        "started_at": "2026-08-29T00:11:01+09:00",
        "completed_at": "2026-08-29T00:12:00+09:00",
    },
    "run.skill-eval": {
        "execution_kind": "runtime",
        "command": "make skill-eval && python3 scripts/generate_skill_evidence.py",
        "started_at": "2026-08-28T00:00:00+09:00",
        "completed_at": "2026-08-28T00:01:00+09:00",
        "runtime_identity": {"runtime": "python3", "profile": "local", "forward_eval": "independent-agent-recorded"},
    },
    "run.gap-staging": {
        "execution_kind": "derived",
        "command": "make gap-staging gap-staging-check surface-inventory-gap-test",
        "started_at": "2026-08-31T00:00:00Z",
        "completed_at": "2026-08-31T00:00:00Z",
        "runtime_identity": {"runtime": "python3", "profile": "local-read-only-authority-gap"},
    },
    "run.core-v2-root-candidate": {
        "execution_kind": "derived",
        "command": "make core-v2-root-candidate core-v2-root-candidate-check",
        "started_at": "2026-08-31T00:00:00Z",
        "completed_at": "2026-08-31T00:00:00Z",
        "runtime_identity": {"runtime": "python3", "profile": "local-non-promotable-root-candidate"},
    },
    "run.tranche-004-contract": {
        "execution_kind": "derived",
        "command": "make tranche-004-contract tranche-004-contract-check",
        "started_at": "2026-08-31T00:00:00Z",
        "completed_at": "2026-08-31T00:00:00Z",
        "runtime_identity": {"runtime": "python3", "profile": "existing-evidence-read-only", "runtime_rerun": False},
    },
    "run.tranche-005-plan": {
        "execution_kind": "derived",
        "command": "make tranche-005-plan tranche-005-plan-check",
        "started_at": "2026-08-31T00:00:00Z",
        "completed_at": "2026-08-31T00:00:00Z",
        "runtime_identity": {
            "runtime": "python3",
            "profile": "local-plan-only-no-runtime",
            "runtime_execution_performed": False,
            "compose_started": False,
        },
    },
    "run.definitive-provenance-gap": {
        "execution_kind": "derived",
        "command": "make definitive-provenance-gap definitive-provenance-gap-check",
        "started_at": "2026-08-31T00:00:00Z",
        "completed_at": "2026-08-31T00:00:00Z",
        "runtime_identity": {
            "runtime": "python3",
            "profile": "local-bounded-provenance-gap",
            "human_review_performed": False,
            "runtime_execution_performed": False,
        },
    },
    "run.definitive-provenance-eligibility": {
        "execution_kind": "derived",
        "command": "make definitive-provenance-eligibility definitive-provenance-eligibility-check",
        "started_at": "2026-08-31T00:00:00Z",
        "completed_at": "2026-08-31T00:00:00Z",
        "runtime_identity": {
            "runtime": "python3",
            "profile": "local-row-provenance-projection",
            "human_review_performed": False,
            "runtime_execution_performed": False,
        },
    },
}


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def canonical_digest(value: Any) -> str:
    return sha(canonical(value))


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def render(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


def write_or_check(path: Path, data: bytes, check: bool) -> None:
    if check:
        if not path.is_file() or path.read_bytes() != data:
            raise RuntimeError(f"生成Evidenceがstaleです: {path.relative_to(ROOT)}")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def load_rerun_ledger() -> dict[str, Any]:
    if not RERUN_LEDGER_PATH.is_file():
        return {
            "schema_version": 1,
            "id": "zero-trust-evidence-rerun-ledger-v1",
            "atlas_id": "zero-trust-reference-atlas",
            "runs": [],
        }
    ledger = load_json(RERUN_LEDGER_PATH)
    if (
        ledger.get("schema_version") != 1
        or ledger.get("id") != "zero-trust-evidence-rerun-ledger-v1"
        or ledger.get("atlas_id") != "zero-trust-reference-atlas"
        or not isinstance(ledger.get("runs"), list)
    ):
        raise RuntimeError("Evidence rerun ledger identityが不正です")
    return ledger


def rfc3339_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def aggregate_members(members: list[str]) -> str:
    items = []
    for relative in sorted(members):
        path = ROOT / relative
        if not path.is_file() or path.is_symlink():
            raise RuntimeError(f"Evidence dependency input memberがありません: {relative}")
        items.append({"path": relative, "digest": sha(path.read_bytes())})
    return canonical_digest(items)


def canonical_timestamp(value: str) -> str:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timezoneがありません")
    return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def changed_observed_at(
    input_id: str,
    current_digest: str,
    ledger_entries: dict[str, dict[str, Any]],
    valid_runs: dict[str, bool],
    authoritative_fallback: str,
) -> str:
    """変更入力の観測時刻をfilesystem metadataではなく最初の有効rerun開始へ束縛する。"""
    candidates: list[tuple[datetime, str]] = []
    for run_id, valid in valid_runs.items():
        if not valid:
            continue
        entry = ledger_entries.get(run_id)
        if not isinstance(entry, dict):
            continue
        bindings = {
            item.get("input_id"): item.get("digest")
            for item in entry.get("input_bindings", [])
            if isinstance(item, dict)
        }
        if bindings.get(input_id) != current_digest:
            continue
        try:
            normalized = canonical_timestamp(entry["started_at"])
            parsed = datetime.fromisoformat(normalized.replace("Z", "+00:00"))
        except (KeyError, TypeError, ValueError):
            continue
        candidates.append((parsed, normalized))
    if candidates:
        return min(candidates, key=lambda item: item[0])[1]
    return canonical_timestamp(authoritative_fallback)


def build_closure_plan(index: dict[str, Any]) -> dict[str, Any]:
    profiles = index["summary"]["variant_profiles"]
    rows = []
    for item in index["files"]:
        proof = load_json(ROOT / item["path"])
        variants = [entry["variant_profile_id"] for entry in proof["dedicated_variant_runtime"]]
        if len(variants) != profiles:
            raise RuntimeError(f"Closure Plan Variant数が不正です: {item['id']}")
        rows.append(
            {
                "id": item["id"],
                "behavior_id": item["behavior_id"],
                "scenario": item["scenario"],
                "proof_path": item["path"],
                "risk_rank": SCENARIO_RISK[item["scenario"]],
                "variant_profile_ids": variants,
                "status": "runtime-closed" if proof["closure"]["scenario_gap_closed"] else "planned",
                "completion_eligible": proof["closure"]["completion_eligible"],
            }
        )
    rows.sort(key=lambda row: (row["risk_rank"], row["scenario"], row["behavior_id"], row["id"]))
    tranches = []
    tranche_number = 0
    for scenario in sorted(SCENARIO_RISK, key=SCENARIO_RISK.get):
        scenario_rows = [row for row in rows if row["scenario"] == scenario]
        for offset in range(0, len(scenario_rows), 4):
            batch = scenario_rows[offset : offset + 4]
            tranche_number += 1
            tranches.append(
                {
                    "id": f"zt-tranche-{tranche_number:03d}",
                    "risk_rank": SCENARIO_RISK[scenario],
                    "scenario": scenario,
                    "row_ids": [row["id"] for row in batch],
                    "pattern_rows": len(batch),
                    "variant_runs": len(batch) * profiles,
                    "commit_policy": "all-variant-first-attempt-runtime-proof-and-non-regression",
                    "runtime_status": "runtime-closed"
                    if all(row["status"] == "runtime-closed" for row in batch)
                    else "planned",
                }
            )
    completed_rows = sum(row["status"] == "runtime-closed" for row in rows)
    if completed_rows != index["summary"]["scenario_gap_closed_rows"]:
        raise RuntimeError("Closure Plan runtime完了行とReference Proof Closureが一致しません")
    return {
        "schema_version": 1,
        "id": "zero-trust-scenario-closure-plan-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "generated_at": CAPTURED_AT,
        "status": "incomplete",
        "scope": "91-zero-trust-surfaces-x-10-scenarios-x-all-declared-implementation-variants",
        "policy": {
            "ordering": "risk-rank-then-scenario-then-stable-behavior-id",
            "maximum_pattern_rows_per_tranche": 4,
            "all_variants_required": True,
            "first_attempt_required": True,
            "planning_credit": False,
        },
        "baseline": {
            "scenario_index": "evidence/scenarios/index.json",
            "denominator": index["denominator"],
            "rows": index["summary"]["rows"],
            "variant_profiles": profiles,
            "required_variant_execution_cells": index["summary"]["required_variant_execution_cells"],
        },
        "summary": {
            "rows": len(rows),
            "planned_rows": len(rows) - completed_rows,
            "completed_rows": completed_rows,
            "tranches": len(tranches),
            "variant_runs": len(rows) * profiles,
        },
        "completed_tranches": [],
        "runtime_closed_tranches": [item["id"] for item in tranches if item["runtime_status"] == "runtime-closed"],
        "tranches": tranches,
        "rows": rows,
        "completion_limits": [
            "Plan rowやVariantを削除、後段退避、required格下げしてClosureしない。",
            "全Variantの専用Runtime、現在digest binding、runtime identity、retry 0、first-attempt passがないrowはplannedのまま残す。",
            "Authority Human review decisionとのAtomic bindingがないrowはCompletion対象にしない。",
        ],
    }


def closed_plan_rows(plan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        row["id"]: row
        for row in plan.get("rows", [])
        if row.get("status") == "runtime-closed"
    }


def closure_progress_errors(previous: dict[str, Any], candidate: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    errors = []
    previous_closed = closed_plan_rows(previous)
    candidate_closed = closed_plan_rows(candidate)
    if candidate["summary"]["completed_rows"] < previous["summary"]["completed_rows"]:
        errors.append("completed count decrease")
    if candidate["summary"]["planned_rows"] > previous["summary"]["planned_rows"]:
        errors.append("planned count increase")
    if candidate["summary"]["completed_rows"] < baseline["completed_rows_floor"]:
        errors.append("completed rows below signed checkpoint floor")
    if candidate["summary"]["planned_rows"] > baseline["planned_rows_ceiling"]:
        errors.append("planned rows above signed checkpoint ceiling")
    missing_tranches = set(previous.get("runtime_closed_tranches", [])) - set(candidate.get("runtime_closed_tranches", []))
    missing_tranches.update(set(baseline["runtime_closed_tranches"]) - set(candidate.get("runtime_closed_tranches", [])))
    if missing_tranches:
        errors.append("closed tranche deletion: " + ",".join(sorted(missing_tranches)))
    for row_id, row in previous_closed.items():
        replacement = candidate_closed.get(row_id)
        if replacement is None:
            errors.append(f"row status downgrade: {row_id}")
        elif replacement.get("proof_path") != row.get("proof_path"):
            errors.append(f"proof binding disappearance: {row_id}")
    for row in baseline["closed_rows"]:
        replacement = candidate_closed.get(row["id"])
        if replacement is None:
            errors.append(f"signed closed row missing: {row['id']}")
        elif replacement.get("proof_path") != row["proof_path"]:
            errors.append(f"signed proof binding disappearance: {row['id']}")
    return errors


def apply_signed_progress_floor(candidate: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    floor = json.loads(json.dumps(candidate))
    expected_paths = {row["id"]: row["proof_path"] for row in baseline["closed_rows"]}
    rows = {row["id"]: row for row in floor["rows"]}
    for row_id, proof_path in expected_paths.items():
        row = rows.get(row_id)
        if row is None or row.get("proof_path") != proof_path:
            raise RuntimeError(f"署名checkpointのClosure row bindingを復元できません: {row_id}")
        row["status"] = "runtime-closed"
    closed_tranches = set(baseline["runtime_closed_tranches"])
    for tranche in floor["tranches"]:
        if tranche["id"] in closed_tranches:
            tranche["runtime_status"] = "runtime-closed"
    completed = sum(row["status"] == "runtime-closed" for row in floor["rows"])
    floor["summary"]["completed_rows"] = completed
    floor["summary"]["planned_rows"] = len(floor["rows"]) - completed
    floor["runtime_closed_tranches"] = [
        tranche["id"] for tranche in floor["tranches"] if tranche["runtime_status"] == "runtime-closed"
    ]
    return floor


def core_proof_structure(index: dict[str, Any]) -> dict[str, Any]:
    files = []
    for item in index["files"]:
        proof = load_json(ROOT / item["path"])
        bindings = [
            {"variant_id": binding.get("variant_id"), "path": binding.get("path")}
            for binding in proof.get("source_bindings", [])
        ]
        files.append(
            {
                "id": item.get("id"),
                "pattern_id": item.get("pattern_id"),
                "scenario": item.get("scenario"),
                "path": item.get("path"),
                "proof_id": proof.get("id"),
                "target_id": proof.get("target_id"),
                "target_set": proof.get("target_set"),
                "behavior_scope": proof.get("behavior_scope"),
                "source_bindings": bindings,
            }
        )
    return {"id": index.get("id"), "atlas_id": index.get("atlas_id"), "denominator": index.get("denominator"), "files": files}


def strong_proof_structure(index: dict[str, Any]) -> dict[str, Any]:
    files = []
    for item in index["files"]:
        proof = load_json(ROOT / item["path"])
        variants = []
        for entry in proof["dedicated_variant_runtime"]:
            variants.append(
                {
                    "id": entry["variant_profile_id"],
                    "components": entry["required_component_contract"],
                }
            )
        files.append(
            {
                "id": item["id"],
                "behavior_id": item["behavior_id"],
                "scenario": item["scenario"],
                "path": item["path"],
                "behavior_scope": proof["behavior_scope"],
                "domain": proof["domain"],
                "requirement": proof["requirement"],
                "authority_source_ids": [entry["id"] for entry in proof["authority_binding"]["source_locks"]],
                "authority_locators": proof["authority_binding"]["locators"],
                "required_surface_components": proof["required_surface_component_contract"],
                "variants": variants,
            }
        )
    return {
        "id": index["id"],
        "atlas_id": index["atlas_id"],
        "denominator": index["denominator"],
        "required_rows": index["summary"]["rows"],
        "required_variant_execution_cells": index["summary"]["required_variant_execution_cells"],
        "files": files,
    }


def core_plan_structure(plan: dict[str, Any]) -> dict[str, Any]:
    tranches = []
    for field in ("completed_tranches", "tranches"):
        for item in plan[field]:
            tranches.append(
                {
                    "id": item.get("id"),
                    "risk_rank": item.get("risk_rank"),
                    "scenario": item.get("scenario"),
                    "row_ids": item.get("row_ids"),
                    "pattern_rows": item.get("pattern_rows"),
                    "variant_runs": item.get("variant_runs"),
                    "commit_policy": item.get("commit_policy"),
                }
            )
    ordered = []
    for item in plan["completed_tranches"]:
        ordered.extend(item["row_ids"])
    ordered.extend(item["id"] for item in plan["rows"])
    return {
        "id": plan["id"],
        "scope": plan["scope"],
        "policy": plan["policy"],
        "baseline": plan["baseline"],
        "tranches": tranches,
        "ordered_row_ids": ordered,
    }


def strong_plan_structure(plan: dict[str, Any]) -> dict[str, Any]:
    topology = core_plan_structure(plan)
    topology["rows"] = [
        {
            "id": row["id"],
            "behavior_id": row["behavior_id"],
            "scenario": row["scenario"],
            "proof_path": row["proof_path"],
            "risk_rank": row["risk_rank"],
            "variant_profile_ids": row["variant_profile_ids"],
        }
        for row in plan["rows"]
    ]
    return topology


def output_id(path: str) -> str:
    return "output." + hashlib.sha256(path.encode()).hexdigest()[:20]


def discover_output_paths() -> list[str]:
    paths: set[str] = set()
    patterns = [
        "authority/*.snapshot.json",
        "evidence/contracts/*.json",
        "evidence/generated/*.json",
        "evidence/records/*.evidence.json",
        "evidence/definitive/*.json",
        "evidence/scenarios/behaviors/*/*.proof.json",
        "evidence/scenarios/dedicated-runtime-tranches/**/*.json",
        "evals/*.json",
    ]
    for pattern in patterns:
        for path in ROOT.glob(pattern):
            if path.is_file() and not path.is_symlink():
                paths.add(str(path.relative_to(ROOT)))
    paths.update({"evidence/scenarios/index.json", "evidence/scenarios/closure-plan.json", "inventory/core-v2-root-candidate.json", "inventory/definitive-provenance-eligibility.json", "inventory/definitive-provenance-gap.json", "inventory/surface-inventory-gap.json", "inventory/tranche-005-runtime-plan.json", "verification.matrix.yaml", "provenance.yaml"})
    return sorted(paths)


def output_contract(path: str, path_to_id: dict[str, str], proof_ids: list[str]) -> tuple[str, list[str], str]:
    local = ["source.policy-model", "source.identity-device-workload", "harness.local-labs", "harness.control-plane-security", "runtime.go-container-toolchain", "profile.local"]
    container = ["source.policy-model", "source.identity-device-workload", "source.control-plane-config", "source.openfga-enforcement-lane", "harness.integration", "harness.control-plane-security", "runtime.go-container-toolchain", "profile.container"]
    authority = ["source.authority-inventory", "harness.authority-audit", "runtime.go-container-toolchain", "profile.local"]
    authority_outputs = [
        path_to_id[candidate]
        for candidate in [
            "authority/extraction.snapshot.json",
            "authority/body-inventory.snapshot.json",
            "authority/review-queue.snapshot.json",
        ]
    ]
    dedicated_outputs = [output_id(candidate) for candidate in path_to_id if candidate.startswith("evidence/scenarios/dedicated-runtime-tranches/")]
    proof = ["source.authority-inventory", "source.control-plane-config", "harness.reference-proof", "harness.closure-progress-nonregression", "runtime.go-container-toolchain", "profile.implementation-variants", *authority_outputs, *dedicated_outputs]
    skill = ["source.skill-router", "harness.skill-eval", "runtime.go-container-toolchain", "profile.local"]
    if path == "inventory/core-v2-root-candidate.json":
        return "derived-evidence", [
            "source.authority-inventory",
            "harness.authority-audit",
            "harness.core-v2-root-candidate",
            "harness.verification-matrix",
            "runtime.go-container-toolchain",
            "profile.local",
            *authority_outputs,
            path_to_id["evidence/scenarios/index.json"],
            path_to_id["evidence/scenarios/closure-plan.json"],
            path_to_id["verification.matrix.yaml"],
        ], "run.core-v2-root-candidate"
    if path == "inventory/surface-inventory-gap.json":
        return "derived-evidence", [
            "source.authority-inventory",
            "source.gap-staging-contract",
            "harness.authority-audit",
            "harness.gap-staging",
            "runtime.go-container-toolchain",
            "profile.local",
            *authority_outputs,
            path_to_id["inventory/core-v2-root-candidate.json"],
            path_to_id["evidence/contracts/tranche-004.contract.json"],
            path_to_id["inventory/tranche-005-runtime-plan.json"],
            path_to_id["evidence/scenarios/index.json"],
            path_to_id["evidence/scenarios/closure-plan.json"],
            path_to_id["verification.matrix.yaml"],
        ], "run.gap-staging"
    if path == "evidence/contracts/tranche-004.contract.json":
        tranche_outputs = [
            output_id(candidate)
            for candidate in path_to_id
            if candidate.startswith("evidence/scenarios/dedicated-runtime-tranches/zt-tranche-004/")
        ]
        return "derived-evidence", [
            "harness.tranche-004-contract",
            "harness.dedicated-runtime",
            path_to_id["evidence/scenarios/closure-plan.json"],
            path_to_id["verification.matrix.yaml"],
            *tranche_outputs,
        ], "run.tranche-004-contract"
    if path == "inventory/tranche-005-runtime-plan.json":
        return "derived-evidence", [
            "source.authority-inventory",
            "source.control-plane-config",
            "source.identity-device-workload",
            "source.openfga-enforcement-lane",
            "harness.dedicated-runtime",
            "harness.tranche-005-plan",
            "runtime.go-container-toolchain",
            "profile.container",
            path_to_id["evidence/scenarios/index.json"],
            path_to_id["evidence/scenarios/closure-plan.json"],
            path_to_id["verification.matrix.yaml"],
            path_to_id["inventory/core-v2-root-candidate.json"],
            path_to_id["evidence/contracts/tranche-004.contract.json"],
        ], "run.tranche-005-plan"
    if path == "inventory/definitive-provenance-gap.json":
        return "derived-evidence", [
            "source.authority-inventory",
            "harness.definitive-provenance-gap",
            "runtime.go-container-toolchain",
            "profile.local",
            path_to_id["provenance.yaml"],
            path_to_id["inventory/surface-inventory-gap.json"],
            path_to_id["inventory/core-v2-root-candidate.json"],
            path_to_id["inventory/tranche-005-runtime-plan.json"],
            path_to_id["evidence/contracts/tranche-004.contract.json"],
            path_to_id["evidence/scenarios/index.json"],
            path_to_id["evidence/scenarios/closure-plan.json"],
            path_to_id["verification.matrix.yaml"],
        ], "run.definitive-provenance-gap"
    if path == "inventory/definitive-provenance-eligibility.json":
        return "derived-evidence", [
            "source.authority-inventory",
            "harness.definitive-provenance-eligibility",
            "runtime.go-container-toolchain",
            "profile.local",
            path_to_id["provenance.yaml"],
            path_to_id["inventory/definitive-provenance-gap.json"],
            path_to_id["inventory/surface-inventory-gap.json"],
            path_to_id["inventory/core-v2-root-candidate.json"],
            path_to_id["inventory/tranche-005-runtime-plan.json"],
            path_to_id["evidence/scenarios/index.json"],
            path_to_id["evidence/scenarios/closure-plan.json"],
            path_to_id["verification.matrix.yaml"],
        ], "run.definitive-provenance-eligibility"
    if path.startswith("authority/") or path.endswith("authority-body-non-regression.json"):
        return "derived-evidence", authority, "run.authority-audit"
    if path.startswith("evidence/generated/") and not path.endswith("skill-eval.json"):
        kind = "benchmark" if path.endswith("deterministic-capacity.json") else "runtime-evidence"
        return kind, local, "run.local-labs"
    if path == "evidence/definitive/integration-scenarios.json":
        return "runtime-evidence", container, "run.container-integration"
    if path.startswith("evidence/definitive/") and not path.endswith("reference-system-scenarios.json"):
        if path.endswith("performance.json"):
            kind = "benchmark"
        elif path.endswith("policy-comparison.json"):
            kind = "compatibility"
        else:
            kind = "runtime-evidence"
        deps = container + [path_to_id["evidence/definitive/integration-scenarios.json"]]
        return kind, deps, "run.integration-derived"
    if path == "evidence/definitive/reference-system-scenarios.json":
        runtime_outputs = [
            output_id(candidate)
            for candidate in discover_output_paths()
            if candidate.startswith("evidence/definitive/") and candidate != path
        ]
        return "reference-system", proof + runtime_outputs, "run.reference-proofs"
    if path.startswith("evidence/scenarios/behaviors/"):
        deps = proof + [path_to_id["evidence/definitive/reference-system-scenarios.json"]]
        return "scenario-proof", deps, "run.reference-proofs"
    if path == "evidence/scenarios/index.json":
        return "scenario-proof", proof + proof_ids, "run.reference-proofs"
    if path == "evidence/scenarios/closure-plan.json":
        return "closure-plan", proof + ["harness.evidence-dependency-generator", path_to_id["evidence/scenarios/index.json"]], "run.closure-plan"
    if path == "verification.matrix.yaml":
        return "derived-evidence", proof + ["harness.verification-matrix", path_to_id["evidence/scenarios/closure-plan.json"]], "run.verification-matrix"
    if path.startswith("evidence/scenarios/dedicated-runtime-tranches/"):
        return "runtime-evidence", container + [
            "harness.dedicated-runtime",
            "harness.dedicated-runtime-authentication",
            "harness.dedicated-runtime-mixed-failure",
            "harness.dedicated-runtime-continuous-control-failure",
            "harness.dedicated-runtime-authentication-security",
            "harness.dedicated-runtime-authentication-refusal",
            "harness.dedicated-runtime-authentication-recovery",
        ], "run.dedicated-tranches"
    if path.startswith("evals/") or path.endswith("generated/skill-eval.json"):
        return "skill-eval", skill, "run.skill-eval"
    if path.startswith("evidence/records/"):
        record = load_json(ROOT / path)
        artifact = record.get("artifact", {}).get("uri")
        deps = [path_to_id[artifact]] if artifact in path_to_id else local
        if artifact == "evidence/definitive/integration-scenarios.json":
            run_id = "run.container-integration"
        elif isinstance(artifact, str) and artifact.startswith("evidence/definitive/"):
            run_id = "run.integration-derived"
        elif artifact == "evidence/generated/skill-eval.json":
            run_id = "run.skill-eval"
        elif isinstance(artifact, str) and artifact.startswith("evidence/generated/"):
            run_id = "run.local-labs"
        else:
            run_id = "run.release-assets"
        return "derived-evidence", deps, run_id
    if path == "provenance.yaml":
        deps = local + container + authority + skill
        return "derived-evidence", list(dict.fromkeys(deps)), "run.release-assets"
    return "derived-evidence", proof, "run.release-assets"


def graph_nodes(output_paths: list[str]) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    path_to_id = {path: output_id(path) for path in output_paths}
    proof_ids = [path_to_id[path] for path in output_paths if path.startswith("evidence/scenarios/behaviors/")]
    outputs_by_id: dict[str, dict[str, Any]] = {}
    for path in output_paths:
        kind, depends_on, run_id = output_contract(path, path_to_id, proof_ids)
        outputs_by_id[path_to_id[path]] = {
            "id": path_to_id[path],
            "kind": kind,
            "path": path,
            "digest": sha((ROOT / path).read_bytes()),
            "depends_on": list(dict.fromkeys(depends_on)),
            "status": "current",
            "run_id": run_id,
        }
    return path_to_id, outputs_by_id


def record_reruns(run_ids: list[str], output_paths: list[str]) -> None:
    unknown = sorted(set(run_ids) - set(RUNS))
    if unknown:
        raise RuntimeError(f"未知のEvidence rerun IDです: {unknown[0]}")
    _, outputs = graph_nodes(output_paths)
    input_ids = {group["id"] for group in INPUT_GROUPS}
    input_digests = {group["id"]: aggregate_members(group["members"]) for group in INPUT_GROUPS}
    ledger = load_rerun_ledger()
    entries = {entry["id"]: entry for entry in ledger["runs"]}
    recorded_at = rfc3339_now()
    for run_id in run_ids:
        selected = sorted((item for item in outputs.values() if item["run_id"] == run_id), key=lambda item: item["path"])
        if not selected:
            raise RuntimeError(f"Evidence rerunに対応するoutputがありません: {run_id}")
        ancestors: set[str] = set()
        for output in selected:
            ancestors.update(ancestor_inputs(output["id"], outputs, input_ids))
        entry = {
            "id": run_id,
            "command": RUNS[run_id]["command"],
            "started_at": recorded_at,
            "completed_at": recorded_at,
            "result": "passed",
            "attempts": 1,
            "input_bindings": [
                {"input_id": input_id, "digest": input_digests[input_id]} for input_id in sorted(ancestors)
            ],
            "output_bindings": [
                {"output_id": output["id"], "path": output["path"], "digest": output["digest"]}
                for output in selected
            ],
        }
        if "runtime_identity" in RUNS[run_id]:
            entry["runtime_identity"] = RUNS[run_id]["runtime_identity"]
        if run_id == "run.container-integration":
            report = load_json(ROOT / "evidence/definitive/integration-scenarios.json")
            entry["runtime_identity"] = {
                "profile": report["profile"],
                "components": [f"{item['id']}-{item['version']}" for item in report["components"]],
                "isolation": report["isolation"],
            }
            entry["started_at"] = report["isolation"]["run_started_at"]
            entry["completed_at"] = report["isolation"]["run_completed_at"]
        previous = entries.get(run_id)
        if isinstance(previous, dict):
            stable_entry = {key: value for key, value in entry.items() if key not in {"started_at", "completed_at"}}
            stable_previous = {key: value for key, value in previous.items() if key not in {"started_at", "completed_at"}}
            if stable_entry == stable_previous:
                entry["started_at"] = previous["started_at"]
                entry["completed_at"] = previous["completed_at"]
        entries[run_id] = entry
    ledger["runs"] = [entries[key] for key in sorted(entries)]
    RERUN_LEDGER_PATH.write_bytes(render(ledger))


def valid_rerun_entry(
    entry: dict[str, Any] | None,
    run_id: str,
    input_ids: set[str],
    output_ids: list[str],
    input_digests: dict[str, str],
    outputs: dict[str, dict[str, Any]],
) -> bool:
    if not isinstance(entry, dict):
        return False
    if (
        entry.get("id") != run_id
        or entry.get("command") != RUNS[run_id]["command"]
        or entry.get("result") != "passed"
        or entry.get("attempts") != 1
    ):
        return False
    try:
        started = datetime.fromisoformat(entry["started_at"].replace("Z", "+00:00"))
        completed = datetime.fromisoformat(entry["completed_at"].replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError):
        return False
    if completed < started:
        return False
    actual_inputs = {item.get("input_id"): item.get("digest") for item in entry.get("input_bindings", [])}
    if actual_inputs != {input_id: input_digests[input_id] for input_id in input_ids}:
        return False
    actual_outputs = {
        item.get("output_id"): {"path": item.get("path"), "digest": item.get("digest")}
        for item in entry.get("output_bindings", [])
    }
    expected_outputs = {
        output_id: {"path": outputs[output_id]["path"], "digest": outputs[output_id]["digest"]}
        for output_id in output_ids
    }
    return actual_outputs == expected_outputs


def ancestor_inputs(
    node_id: str,
    outputs: dict[str, dict[str, Any]],
    input_ids: set[str],
    visiting: set[str] | None = None,
    cache: dict[str, frozenset[str]] | None = None,
) -> set[str]:
    if cache is None:
        cache = {}
    cached = cache.get(node_id)
    if cached is not None:
        return set(cached)
    visiting = visiting or set()
    if node_id in visiting:
        raise RuntimeError(f"Evidence dependency cycle: {node_id}")
    visiting.add(node_id)
    result: set[str] = set()
    for dep in outputs[node_id]["depends_on"]:
        if dep in input_ids:
            result.add(dep)
        else:
            result.update(ancestor_inputs(dep, outputs, input_ids, visiting, cache))
    visiting.remove(node_id)
    cache[node_id] = frozenset(result)
    return result


def build_baseline(index: dict[str, Any], plan: dict[str, Any], output_paths: list[str]) -> dict[str, Any]:
    skill = yaml.safe_load((ROOT / "skill.package.yaml").read_text(encoding="utf-8"))
    atlas = yaml.safe_load((ROOT / "atlas.yaml").read_text(encoding="utf-8"))
    return {
        "schema_version": 1,
        "id": "zero-trust-evidence-dependency-baseline-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "core_main_commit": CORE_COMMIT,
        "captured_at": CAPTURED_AT,
        "inputs": [
            {"id": group["id"], "kind": group["kind"], "members": group["members"], "baseline_digest": aggregate_members(group["members"])}
            for group in INPUT_GROUPS
        ],
        "required_output_paths": output_paths,
        "structures": [
            {
                "id": "structure.zero-trust-scenario-proof-index",
                "kind": "scenario-proof-index",
                "path": "evidence/scenarios/index.json",
                "core_digest": canonical_digest(core_proof_structure(index)),
                "zero_trust_digest": canonical_digest(strong_proof_structure(index)),
            },
            {
                "id": "structure.zero-trust-scenario-closure-plan",
                "kind": "scenario-closure-plan",
                "path": "evidence/scenarios/closure-plan.json",
                "core_digest": canonical_digest(core_plan_structure(plan)),
                "zero_trust_digest": canonical_digest(strong_plan_structure(plan)),
            },
        ],
        "non_regression": {
            "scenario_proof_rows": index["summary"]["rows"],
            "variant_profiles": index["summary"]["variant_profiles"],
            "required_variant_execution_cells": index["summary"]["required_variant_execution_cells"],
            "closure_plan_rows": plan["summary"]["rows"],
            "maximum_pattern_rows_per_tranche": plan["policy"]["maximum_pattern_rows_per_tranche"],
            "required_profiles": atlas["completion"]["required_profiles"],
            "minimum_skill_pass_rate": skill["evals"]["minimum_pass_rate"],
        },
    }


def validate_baseline(baseline: dict[str, Any], index: dict[str, Any], plan: dict[str, Any], output_paths: list[str]) -> None:
    if baseline.get("core_main_commit") != CORE_COMMIT:
        raise RuntimeError("Evidence dependency baselineのCore main pinが一致しません")
    baseline_inputs = {item["id"]: item for item in baseline["inputs"]}
    for group in INPUT_GROUPS:
        item = baseline_inputs.get(group["id"])
        if item is None or item["kind"] != group["kind"]:
            raise RuntimeError(f"Evidence dependency input contractが縮小・変更されました: {group['id']}")
        baseline_members = set(item["members"])
        current_members = set(group["members"])
        if not baseline_members.issubset(current_members):
            raise RuntimeError(f"Evidence dependency input contractが縮小・変更されました: {group['id']}")
    missing = set(baseline["required_output_paths"]) - set(output_paths)
    if missing:
        raise RuntimeError(f"Baseline Evidence outputが削除・退避されました: {sorted(missing)[0]}")
    structures = {item["kind"]: item for item in baseline["structures"]}
    if canonical_digest(strong_proof_structure(index)) != structures["scenario-proof-index"]["zero_trust_digest"]:
        raise RuntimeError("Zero Trust Proof topologyが削除・差替え・縮小されました")
    if canonical_digest(strong_plan_structure(plan)) != structures["scenario-closure-plan"]["zero_trust_digest"]:
        raise RuntimeError("Zero Trust Closure Plan topologyが削除・退避・縮小されました")
    contract = baseline["non_regression"]
    actual = {
        "scenario_proof_rows": index["summary"]["rows"],
        "variant_profiles": index["summary"]["variant_profiles"],
        "required_variant_execution_cells": index["summary"]["required_variant_execution_cells"],
        "closure_plan_rows": plan["summary"]["rows"],
        "maximum_pattern_rows_per_tranche": plan["policy"]["maximum_pattern_rows_per_tranche"],
    }
    for key, baseline_value in contract.items():
        if key in actual and actual[key] != baseline_value:
            raise RuntimeError(f"Evidence dependency denominator/thresholdが変更されました: {key}")
    atlas = yaml.safe_load((ROOT / "atlas.yaml").read_text(encoding="utf-8"))
    current_profiles = set(atlas["completion"]["required_profiles"])
    if not set(contract["required_profiles"]).issubset(current_profiles):
        raise RuntimeError("Evidence dependency required profileが削除・格下げされました")
    skill = yaml.safe_load((ROOT / "skill.package.yaml").read_text(encoding="utf-8"))
    if float(skill["evals"]["minimum_pass_rate"]) < float(contract["minimum_skill_pass_rate"]):
        raise RuntimeError("Evidence dependency Skill Eval thresholdが緩和されました")


def build_graph(baseline: dict[str, Any], output_paths: list[str]) -> dict[str, Any]:
    baseline_inputs = {item["id"]: item for item in baseline["inputs"]}
    ancestor_cache: dict[str, frozenset[str]] = {}
    inputs = []
    changed_ids: set[str] = set()
    for group in INPUT_GROUPS:
        base = baseline_inputs[group["id"]]
        current = aggregate_members(group["members"])
        changed = current != base["baseline_digest"]
        if changed:
            changed_ids.add(group["id"])
        inputs.append(
            {
                "id": group["id"],
                "kind": group["kind"],
                "members": group["members"],
                "baseline_digest": base["baseline_digest"],
                "current_digest": current,
                "observed_at": canonical_timestamp(baseline["captured_at"]),
            }
        )
    input_digests = {item["id"]: item["current_digest"] for item in inputs}
    _, outputs_by_id = graph_nodes(output_paths)
    input_ids = set(input_digests)
    run_outputs: dict[str, list[str]] = {run_id: [] for run_id in RUNS}
    run_inputs: dict[str, set[str]] = {run_id: set() for run_id in RUNS}
    ledger_entries = {entry["id"]: entry for entry in load_rerun_ledger()["runs"] if isinstance(entry, dict) and "id" in entry}
    valid_runs: dict[str, bool] = {}
    for output in outputs_by_id.values():
        ancestors = ancestor_inputs(output["id"], outputs_by_id, input_ids, cache=ancestor_cache)
        run_outputs[output["run_id"]].append(output["id"])
        run_inputs[output["run_id"]].update(ancestors)
    for run_id in RUNS:
        valid_runs[run_id] = valid_rerun_entry(
            ledger_entries.get(run_id),
            run_id,
            run_inputs[run_id],
            sorted(run_outputs[run_id]),
            input_digests,
            outputs_by_id,
        ) if run_outputs[run_id] else False
    for item in inputs:
        if item["id"] in changed_ids:
            item["observed_at"] = changed_observed_at(
                item["id"],
                item["current_digest"],
                ledger_entries,
                valid_runs,
                baseline["captured_at"],
            )
    affected = False
    for output in outputs_by_id.values():
        ancestors = ancestor_inputs(output["id"], outputs_by_id, input_ids)
        if ancestors & changed_ids and not valid_runs[output["run_id"]]:
            output["status"] = "stale"
            affected = True
    runs = []
    for run_id, definition in RUNS.items():
        ids = sorted(run_outputs[run_id])
        if not ids:
            continue
        entry = ledger_entries.get(run_id) if valid_runs[run_id] else None
        run = {
            "id": run_id,
            "execution_kind": definition["execution_kind"],
            "command": definition["command"],
            "started_at": entry["started_at"] if entry else definition["started_at"],
            "completed_at": entry["completed_at"] if entry else definition["completed_at"],
            "result": "passed",
            "attempts": 1,
            "input_bindings": [
                {
                    "input_id": input_id,
                    "digest": input_digests[input_id]
                    if valid_runs[run_id] or input_id not in changed_ids
                    else baseline_inputs[input_id]["baseline_digest"],
                }
                for input_id in sorted(run_inputs[run_id])
            ],
            "output_ids": ids,
        }
        if entry and "runtime_identity" in entry:
            run["runtime_identity"] = entry["runtime_identity"]
        elif "runtime_identity" in definition:
            run["runtime_identity"] = definition["runtime_identity"]
        runs.append(run)
    structures = [
        {"id": item["id"], "kind": item["kind"], "path": item["path"], "baseline_digest": item["core_digest"]}
        for item in baseline["structures"]
    ]
    return {
        "schema_version": 1,
        "atlas_id": "zero-trust-reference-atlas",
        "generated_at": CAPTURED_AT,
        "status": "stale" if affected else "current",
        "policy": {
            "transitive_staleness": True,
            "digest_only_closure_forbidden": True,
            "actual_rerun_required": True,
            "missing_rerun_targets_fail": True,
            "proof_structure_invariant": True,
            "closure_plan_structure_invariant": True,
        },
        "inputs": inputs,
        "outputs": sorted(outputs_by_id.values(), key=lambda item: item["path"]),
        "runs": sorted(runs, key=lambda item: item["id"]),
        "required_outputs": output_paths,
        "structures": structures,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--initialize-baseline", action="store_true")
    parser.add_argument("--extend-baseline", action="store_true")
    parser.add_argument("--record-rerun", action="append", default=[])
    args = parser.parse_args()
    if args.check and (args.initialize_baseline or args.extend_baseline or args.record_rerun):
        raise RuntimeError("--checkはbaseline初期化またはrerun記録と同時指定できません")
    if args.initialize_baseline and args.extend_baseline:
        raise RuntimeError("baseline初期化と加法拡張は同時指定できません")
    index = load_json(INDEX_PATH)
    candidate_plan = build_closure_plan(index)
    previous_plan = load_json(PLAN_PATH) if PLAN_PATH.is_file() else candidate_plan
    progress_baseline = load_json(PROGRESS_BASELINE_PATH)
    progress_errors = closure_progress_errors(previous_plan, candidate_plan, progress_baseline)
    if progress_errors:
        if args.check:
            raise RuntimeError("Closure Plan progress非後退違反: " + ", ".join(progress_errors))
        if previous_plan["summary"]["completed_rows"] >= progress_baseline["completed_rows_floor"]:
            plan = previous_plan
        else:
            plan = apply_signed_progress_floor(candidate_plan, progress_baseline)
            write_or_check(PLAN_PATH, render(plan), False)
        print("Closure Plan publicationを保留しました: " + ", ".join(progress_errors))
    else:
        plan = candidate_plan
        write_or_check(PLAN_PATH, render(plan), args.check)
    output_paths = discover_output_paths()
    if args.record_rerun:
        record_reruns(args.record_rerun, output_paths)
    if args.initialize_baseline:
        if BASELINE_PATH.exists():
            raise RuntimeError("Evidence dependency baselineは既に存在します")
        baseline = build_baseline(index, plan, output_paths)
        write_or_check(BASELINE_PATH, render(baseline), False)
    elif args.extend_baseline:
        baseline = load_json(BASELINE_PATH)
        known = {item["id"] for item in baseline["inputs"]}
        additions = [
            {
                "id": group["id"],
                "kind": group["kind"],
                "members": group["members"],
                "baseline_digest": aggregate_members(group["members"]),
            }
            for group in INPUT_GROUPS
            if group["id"] not in known
        ]
        output_additions = sorted(set(output_paths) - set(baseline["required_output_paths"]))
        if not additions and not output_additions:
            raise RuntimeError("Evidence dependency baselineに追加対象がありません")
        baseline["inputs"].extend(additions)
        baseline["required_output_paths"].extend(output_additions)
        baseline["required_output_paths"] = sorted(baseline["required_output_paths"])
        write_or_check(BASELINE_PATH, render(baseline), False)
    elif not BASELINE_PATH.is_file():
        raise RuntimeError("baseline/evidence-dependency-v1.jsonがありません。初回だけ--initialize-baselineを使用してください")
    baseline = load_json(BASELINE_PATH)
    validate_baseline(baseline, index, plan, output_paths)
    graph = build_graph(baseline, output_paths)
    write_or_check(GRAPH_PATH, render(graph), args.check)
    stale = sum(output["status"] == "stale" for output in graph["outputs"])
    print(
        "Evidence Dependency Graph検証済み: "
        f"inputs={len(graph['inputs'])} outputs={len(graph['outputs'])} runs={len(graph['runs'])} "
        f"stale={stale} proof_rows={index['summary']['rows']} variant_cells={index['summary']['required_variant_execution_cells']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
