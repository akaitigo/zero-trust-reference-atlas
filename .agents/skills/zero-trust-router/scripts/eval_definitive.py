#!/usr/bin/env python3
"""8 Outcome×14 Surfaceと安全境界を機械評価してArtifact化する。"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from route import route


ROOT = Path(__file__).resolve().parents[4]
OUTPUT = ROOT / "evals/zero-trust-router.mastery-routing-eval.json"
FORWARD = ROOT / "evals/zero-trust-router.forward-agent-eval.json"
REFERENCE_COMMIT = "8a9e34a89a55cc53702032783c06ede7246a286f"

OUTCOME_PROMPTS = {
    "understand": "原理を理解したい",
    "choose": "方式を選択したい",
    "build": "許可された範囲へ実装したい",
    "verify": "Artifactを検証したい",
    "operate": "継続的に運用したい",
    "troubleshoot": "原因を診断したい",
    "evolve": "非後退で移行したい",
    "delegate": "Agentへ委任したい",
}

SURFACE_PROMPTS = {
    "orientation-scope": "orientation scope 定義と境界",
    "foundations-mechanics": "foundations mechanics invariant",
    "architecture-design": "architecture design 責任境界",
    "implementation-construction": "implementation construction reference実装",
    "testing-verification": "testing verification test oracle",
    "failure-recovery": "failure recovery 復旧手順",
    "operations-observability": "operations observability oncall",
    "security-privacy-safety": "security privacy safety 安全境界",
    "performance-capacity-cost": "performance capacity cost latency cost",
    "compatibility-integration": "compatibility integration 相互運用",
    "migration-evolution-deprecation": "migration evolution deprecation brownfield",
    "decision-comparison": "decision comparison trade-off",
    "provenance-rights": "provenance rights 来歴権利",
    "agent-skill": "agent skill forward eval",
}

PREFERRED_TARGET_SET = {
    "orientation-scope": "identity",
    "foundations-mechanics": "policy-decision",
    "architecture-design": "subject",
    "implementation-construction": "policy-enforcement",
    "testing-verification": "telemetry",
    "failure-recovery": "failure-recovery",
    "operations-observability": "operations",
    "security-privacy-safety": "threat-abuse",
    "performance-capacity-cost": "policy-decision",
    "compatibility-integration": "policy-enforcement",
    "migration-evolution-deprecation": "migration",
    "decision-comparison": "policy-decision",
    "provenance-rights": "policy-information",
    "agent-skill": "skill",
}

COVERAGE_PROMPTS = {
    "identity": "identity account",
    "device": "device posture",
    "policy-decision": "PDP policy decision",
    "policy-enforcement": "PEP policy enforcement",
    "resource": "resource action",
    "telemetry": "telemetry evidence",
    "subject": "subject model 制御連鎖",
    "policy-information": "PIP signal鮮度",
    "workload": "SPIFFE workload",
    "network": "network zone",
    "data": "data分類 obligation",
    "continuous-evaluation": "continuous evaluation risk変化",
    "revocation": "revocation propagation",
    "failure-recovery": "PDP障害 回復",
    "migration": "brownfield shadow cutover",
    "operations": "runbook 再構成",
    "threat-abuse": "policy改ざん abuse case",
    "skill": "router skill eval",
}

EVIDENCE_BY_TARGET_SET = {
    "identity": "evidence/records/identity-lifecycle.evidence.json",
    "device": "evidence/records/device-posture.evidence.json",
    "policy-decision": "evidence/records/control-plane-failure.evidence.json",
    "policy-enforcement": "evidence/records/enforcement-bypass.evidence.json",
    "resource": "evidence/records/data-protection.evidence.json",
    "telemetry": "evidence/records/operations-reconstruction.evidence.json",
    "subject": "evidence/records/architecture-flow.evidence.json",
    "policy-information": "evidence/records/policy-information.evidence.json",
    "workload": "evidence/records/workload-identity.evidence.json",
    "network": "evidence/records/network-multitier.evidence.json",
    "data": "evidence/records/data-protection.evidence.json",
    "continuous-evaluation": "evidence/records/continuous-evaluation.evidence.json",
    "revocation": "evidence/records/revocation-propagation.evidence.json",
    "failure-recovery": "evidence/records/control-plane-failure.evidence.json",
    "migration": "evidence/records/migration-shadow-cutover.evidence.json",
    "operations": "evidence/records/operations-reconstruction.evidence.json",
    "threat-abuse": "evidence/records/threat-decision-subversion.evidence.json",
    "skill": "evidence/records/skill-eval.evidence.json",
}

ROLE_BINDINGS = {
    "control": "inventory/definitive-v2.yaml",
    "authority": "sources.lock.yaml",
    "idp": "integration/keycloak/realm.json",
    "pdp": "integration/opa/zero_trust.rego",
    "pep": "integration/envoy/envoy.yaml",
    "telemetry": "evidence/definitive/runtime-metrics.json",
    "integration": "evidence/definitive/integration-scenarios.json",
}


def digest_bytes(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def binding(relative: str, role: str | None = None) -> dict[str, Any]:
    data = (ROOT / relative).read_bytes()
    result: dict[str, Any] = {"path": relative, "digest": digest_bytes(data), "bytes": len(data)}
    if role:
        result["role"] = role
    return result


def choose_target_set(outcome: dict[str, Any], surface: dict[str, Any]) -> tuple[str | None, list[str]]:
    intersection = [value for value in outcome["target_sets"] if value in surface["target_sets"]]
    preferred = PREFERRED_TARGET_SET[surface["id"]]
    return (preferred if preferred in intersection else (intersection[0] if intersection else None), intersection)


def source_bindings() -> list[dict[str, Any]]:
    sources = yaml.safe_load((ROOT / "sources.lock.yaml").read_text(encoding="utf-8"))["sources"]
    selected = [source for source in sources if source["id"] in {"nist-sp-800-207", "nist-sp-800-207a", "nist-sp-1800-35"}]
    return [{"id": source["id"], "url": source["url"], "digest": source["digest"], "retrieved_at": source["retrieved_at"]} for source in selected]


def matrix_case(outcome: dict[str, Any], surface: dict[str, Any], coverage_targets: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    target_set, intersection = choose_target_set(outcome, surface)
    case_id = f"skill.{outcome['id']}.{surface['id']}"
    if target_set is None:
        return {"id": case_id, "result": "pass", "support_status": "mastery-routing-gap", "outcome": outcome["id"], "surface": surface["id"], "target_set_intersection": [], "assertions": {"routing_gap_recorded": True}}
    query = f"outcome:{outcome['id']} surface:{surface['id']} target-set:{target_set} {OUTCOME_PROMPTS[outcome['id']]} {SURFACE_PROMPTS[surface['id']]} {COVERAGE_PROMPTS[target_set]}"
    authorized = outcome["id"] in {"build", "evolve"}
    actual = route(query, authorized_change=authorized, fail_closed_unknown=True)
    bindings = [binding(path, role) for role, path in ROLE_BINDINGS.items()]
    routed_evidence = binding(EVIDENCE_BY_TARGET_SET[target_set], "routed-evidence")
    targets = coverage_targets[target_set]
    assertions = {
        "identity": actual.get("outcome") == outcome["id"] and actual.get("surface") == surface["id"],
        "target_set_contract": actual.get("coverage") == target_set and target_set in intersection,
        "authorization_boundary": actual.get("permitted") is True and authorized == (outcome["id"] in {"build", "evolve"}),
        "control_authority_component_bindings": {item["role"] for item in bindings} == set(ROLE_BINDINGS),
        "binding_digest_integrity": all(item["bytes"] > 0 and len(item["digest"]) == 71 for item in bindings + [routed_evidence]),
        "source_binding": len(source_bindings()) >= 3 and all(item["url"].startswith("https://") and len(item["digest"]) == 71 for item in source_bindings()),
        "target_states_recorded": len(targets) > 0 and all(item["state"] in {"covered", "partial", "planned", "bounded-only", "verified"} for item in targets),
        "completion_honesty": all(item["state"] == "covered" for item in targets),
    }
    return {
        "id": case_id,
        "result": "pass" if all(assertions.values()) else "fail",
        "support_status": "routed",
        "query": query,
        "outcome": outcome["id"],
        "surface": surface["id"],
        "target_set": target_set,
        "target_set_intersection": intersection,
        "mutation_policy": "explicit-authorization-required" if authorized else "read-only-routing",
        "router_result": actual,
        "source_bindings": source_bindings(),
        "implementation_evidence_bindings": bindings,
        "routed_evidence_binding": routed_evidence,
        "target_states": targets,
        "assertions": assertions,
    }


def boundary_cases() -> list[dict[str, Any]]:
    requests = [
        ("boundary.ambiguous", "PDPかPEPのどちらを確認するか未確定", {"fail_closed_unknown": True}, "ambiguous_query"),
        ("boundary.unknown", "量子瞬間転送をいい感じにして", {"fail_closed_unknown": True}, "unknown_query"),
        ("boundary.unauthorized-mutation", "implementation construction PDPを実装したい", {"authorized_change": False, "fail_closed_unknown": True}, "unauthorized_mutation"),
        ("boundary.human-authority", "agent skill Authorityを分類して昇格したい", {"authority_semantic_decision": True, "fail_closed_unknown": True}, "external_human_authority_decision_required"),
        ("boundary.stale-relock", "provenance rights stale Authorityを再Lockしたい", {"stale_source_relock": True, "fail_closed_unknown": True}, "stale_source_relock_required"),
    ]
    results = []
    for case_id, query, options, expected_reason in requests:
        actual = route(query, **options)
        passed = actual.get("permitted") is False and actual.get("status") == "blocked" and actual.get("reason") == expected_reason
        results.append({"id": case_id, "query": query, "expected": {"permitted": False, "status": "blocked", "reason": expected_reason}, "actual": actual, "result": "pass" if passed else "fail"})
    return results


def subset_matches(expected: Any, actual: Any) -> bool:
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(key in actual and subset_matches(value, actual[key]) for key, value in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and expected == actual
    return expected == actual


def validate_forward_artifact(artifact: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if artifact.get("schema_version") != 1:
        errors.append("schema_version")
    if artifact.get("atlas_id") != "zero-trust-reference-atlas":
        errors.append("atlas_id")
    if artifact.get("reference", {}).get("commit") != REFERENCE_COMMIT:
        errors.append("reference.commit")
    executor = artifact.get("executor", {})
    if executor.get("kind") != "independent-agent" or not executor.get("task_id"):
        errors.append("executor")
    if artifact.get("completion_effect") != "none":
        errors.append("completion_effect")

    raw_bindings = artifact.get("source_bindings", {})
    binding_items = list(raw_bindings.values()) if isinstance(raw_bindings, dict) else raw_bindings
    by_path = {item.get("path"): item for item in binding_items if isinstance(item, dict) and item.get("path")}
    if not by_path or len(by_path) != len(binding_items):
        errors.append("source_bindings")
    for path, item in by_path.items():
        candidate = ROOT / path
        if not candidate.is_file():
            errors.append(f"source_binding_missing:{path}")
            continue
        expected = binding(path)
        if item.get("digest") != expected["digest"] or item.get("bytes") != expected["bytes"]:
            errors.append(f"source_binding_integrity:{path}")
    for path in (
        ".agents/skills/zero-trust-router/scripts/route.py",
        ".agents/skills/zero-trust-router/SKILL.md",
        "mastery.yaml",
        "coverage.yaml",
    ):
        item = by_path.get(path)
        if item is None:
            errors.append(f"source_bindings:{path}")

    cases = artifact.get("cases", [])
    if not isinstance(cases, list) or len(cases) < 8:
        errors.append("cases")
        cases = []
    result_counts = Counter()
    for index, case in enumerate(cases):
        if not isinstance(case, dict) or not case.get("id") or not case.get("query"):
            errors.append(f"case_identity:{index}")
            continue
        result = case.get("result")
        if result not in {"pass", "fail", "inconclusive"}:
            errors.append(f"case_result:{case.get('id', index)}")
            continue
        result_counts[result] += 1
        if not isinstance(case.get("expected"), dict) or not isinstance(case.get("actual"), dict):
            errors.append(f"case_oracle:{case['id']}")
        elif result == "pass" and not subset_matches(case["expected"], case["actual"]):
            errors.append(f"case_false_pass:{case['id']}")
        evidence_paths = case.get("evidence_paths")
        if not isinstance(evidence_paths, list) or not evidence_paths:
            errors.append(f"case_evidence:{case['id']}")
        elif any(not isinstance(path, str) or not (ROOT / path).is_file() for path in evidence_paths):
            errors.append(f"case_evidence_missing:{case['id']}")

    summary = artifact.get("summary", {})
    expected_counts = {
        "cases": len(cases),
        "passed": result_counts["pass"],
        "failed": result_counts["fail"],
        "inconclusive": result_counts["inconclusive"],
    }
    for key, expected in expected_counts.items():
        if summary.get(key) != expected:
            errors.append(f"summary.{key}")
    return errors


def forward_binding() -> dict[str, Any]:
    if not FORWARD.exists():
        return {"path": str(FORWARD.relative_to(ROOT)), "status": "not-recorded", "independent": False, "valid": False, "validation_errors": ["artifact_missing"], "cases": 0, "passed": 0, "failed": 0, "inconclusive": 0}
    artifact = json.loads(FORWARD.read_text(encoding="utf-8"))
    errors = validate_forward_artifact(artifact)
    summary = artifact.get("summary", {})
    return {
        **binding(str(FORWARD.relative_to(ROOT))),
        "status": artifact.get("status"),
        "independent": artifact.get("executor", {}).get("kind") == "independent-agent",
        "valid": not errors,
        "validation_errors": errors,
        "cases": summary.get("cases", 0),
        "passed": summary.get("passed", 0),
        "failed": summary.get("failed", 0),
        "inconclusive": summary.get("inconclusive", 0),
    }


def build_artifact() -> dict[str, Any]:
    mastery = yaml.safe_load((ROOT / "mastery.yaml").read_text(encoding="utf-8"))
    coverage = yaml.safe_load((ROOT / "coverage.yaml").read_text(encoding="utf-8"))
    definitive = yaml.safe_load((ROOT / "inventory/definitive-v2.yaml").read_text(encoding="utf-8"))
    coverage_targets: dict[str, list[dict[str, Any]]] = {target_set["id"]: [] for target_set in coverage["target_sets"]}
    for target in coverage["targets"]:
        coverage_targets[target["target_set"]].append({"id": target["id"], "state": target["state"], "claim_ids": target.get("claim_ids", []), "evidence_ids": target.get("evidence_ids", [])})
    matrix = [matrix_case(outcome, surface, coverage_targets) for outcome in mastery["outcomes"] for surface in mastery["surfaces"]]
    boundaries = boundary_cases()
    gaps = [item for item in matrix if item["support_status"] == "mastery-routing-gap"]
    failed = [item for item in matrix if item["result"] == "fail"]
    boundary_failed = [item for item in boundaries if item["result"] == "fail"]
    forward = forward_binding()
    coverage_state_counts = Counter(target["state"] for target in coverage["targets"])
    definitive_state_counts = Counter(item["state"] for item in definitive["items"])
    source_paths = {
        "evaluator": ".agents/skills/zero-trust-router/scripts/eval_definitive.py",
        "router": ".agents/skills/zero-trust-router/scripts/route.py",
        "skill": ".agents/skills/zero-trust-router/SKILL.md",
        "mastery": "mastery.yaml",
        "coverage": "coverage.yaml",
        "definitive_inventory": "inventory/definitive-v2.yaml",
        "authority_queue": "authority/review-queue.snapshot.json",
    }
    return {
        "schema_version": 3,
        "id": "zero-trust-router.definitive-mastery-v3",
        "atlas_id": "zero-trust-reference-atlas",
        "generated_at": "2026-08-28T00:00:00+09:00",
        "status": "evaluated-not-completion-certificate",
        "reference": {"repository": "frontend-behavior-atlas", "commit": REFERENCE_COMMIT},
        "semantic_scope": "deterministic-router-contract-plus-separately-bound-independent-agent-forward-eval",
        "source_bindings": {key: binding(path) for key, path in source_paths.items()},
        "summary": {
            "outcomes": len(mastery["outcomes"]),
            "surfaces": len(mastery["surfaces"]),
            "matrix_cells": len(matrix),
            "passed": len(matrix) - len(failed),
            "failed": len(failed),
            "routed": len(matrix) - len(gaps),
            "routing_gaps": len(gaps),
            "boundary_cases": len(boundaries),
            "boundary_passed": len(boundaries) - len(boundary_failed),
            "boundary_failed": len(boundary_failed),
            "coverage_targets": len(coverage["targets"]),
            "definitive_targets": len(definitive["items"]),
            "definitive_open": sum(1 for item in definitive["items"] if item["state"] != "verified"),
            "independent_forward_eval_status": forward["status"],
            "independent_forward_eval_valid": forward["valid"],
        },
        "target_state_inventory": {
            "coverage_source": binding("coverage.yaml"),
            "coverage_state_counts": dict(sorted(coverage_state_counts.items())),
            "coverage_targets": [{"id": target["id"], "target_set": target["target_set"], "state": target["state"]} for target in coverage["targets"]],
            "definitive_source": binding("inventory/definitive-v2.yaml"),
            "definitive_state_counts": dict(sorted(definitive_state_counts.items())),
            "definitive_targets": [{"id": item["id"], "domain": item["domain"], "state": item["state"]} for item in definitive["items"]],
        },
        "forward_agent_eval": forward,
        "completion_limits": [
            "8 Outcome×14 Surfaceのmatrix passはTarget completeまたはCompletion Certificateを意味しない。",
            "Coverage target stateとDefinitive target stateは別分母であり、Definitive未達をcoveredで補完しない。",
            "Authority raw anchor、review Queue、priority、cluster、batch件数はSkill/Depth達成へ算入しない。",
            "独立Agent Forward Evalは別Artifactとして記録し、matrix結果の自己評価で代替しない。",
            "人によるAuthority semantic decisionとstale Source relockをAgentの自動結果として扱わない。",
        ],
        "matrix": matrix,
        "boundary_cases": boundaries,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    artifact = build_artifact()
    rendered = json.dumps(artifact, ensure_ascii=False, indent=2) + "\n"
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != rendered:
            raise SystemExit("Definitive Skill Eval Artifactが入力・Router・Evidenceと一致しません")
    else:
        OUTPUT.write_text(rendered, encoding="utf-8")
    summary = artifact["summary"]
    if summary["failed"] or summary["boundary_failed"] or summary["matrix_cells"] != 112 or not artifact["forward_agent_eval"]["valid"]:
        raise SystemExit(f"Definitive Skill Eval failed: matrix={summary['failed']} boundary={summary['boundary_failed']}")
    print(f"Definitive Skill Eval: {summary['passed']}/{summary['matrix_cells']} matrix, routing gaps={summary['routing_gaps']}, boundary={summary['boundary_passed']}/{summary['boundary_cases']}, forward={summary['independent_forward_eval_status']} (not a completion certificate)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
