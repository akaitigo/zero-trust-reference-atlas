#!/usr/bin/env python3
"""10 Scenario統合証跡とBehavior×Scenario専用Proofを分離して生成・検証する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = "integration/reference-system.yaml"
SCENARIO_OUTPUT = "evidence/definitive/reference-system-scenarios.json"
INDEX_OUTPUT = "evidence/scenarios/index.json"
PROOF_ROOT = "evidence/scenarios/behaviors"
FIXED_TIME = "2026-08-28T00:00:00+09:00"

DOMAIN_COMPONENTS = {
    "identity-proofing": ["keycloak"],
    "authentication": ["keycloak", "authz", "envoy"],
    "session": ["keycloak", "authz", "envoy"],
    "device-posture": ["posture", "authz", "opa", "envoy"],
    "workload-identity": ["workload-ca", "envoy", "resource"],
    "policy-information": ["posture", "authz", "opa"],
    "policy-decision": ["opa", "authz"],
    "policy-enforcement": ["envoy", "authz", "resource"],
    "resource": ["envoy", "resource"],
    "data": ["envoy", "resource", "otel"],
    "network-microsegmentation": ["envoy", "resource", "runner"],
    "continuous-evaluation": ["keycloak", "posture", "authz", "opa", "envoy"],
    "revocation": ["keycloak", "authz", "envoy"],
    "telemetry": ["authz", "resource", "otel"],
    "privacy": ["keycloak", "authz", "otel"],
    "threat-abuse": ["keycloak", "posture", "authz", "opa", "envoy", "otel"],
    "control-plane-protection": ["keycloak", "opa", "otel"],
    "failure-recovery": ["keycloak", "posture", "authz", "opa", "envoy", "otel"],
    "migration": ["keycloak", "workload-ca", "opa", "envoy"],
    "operations": ["keycloak", "posture", "authz", "opa", "envoy", "resource", "otel"],
    "interoperability": ["keycloak", "workload-ca", "opa", "openfga", "envoy", "otel"],
    "performance-availability": ["keycloak", "posture", "authz", "opa", "envoy", "resource", "otel"],
    "skill": [],
}

# 現行ArtifactがBehavior IDとScenarioを明示的に結べる最小集合。ここにないrowはGapのままにする。
BEHAVIOR_RUNTIME_BINDINGS: dict[tuple[str, str], list[dict[str, Any]]] = {
    ("device.posture-outage", "boundary"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["stale-posture"]}],
    ("device.posture-outage", "failure"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["posture-outage"]}],
    ("pdp.context-policy", "normal"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["normal"]}],
    ("pdp.multi-implementation-equivalence", "compatibility"): [{"path": "evidence/definitive/policy-comparison.json", "selectors": []}],
    ("pep.proxy-mediation", "normal"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["normal"]}],
    ("pep.proxy-mediation", "refusal"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["token-theft-replay", "network-bypass"]}],
    ("pep.fail-safe", "failure"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["posture-outage", "policy-outage", "idp-outage"]}],
    ("pep.fail-safe", "recovery"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["recovery", "idp-recovery"]}],
    ("pep.bypass-resistance", "security"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["network-bypass"]}],
    ("network.default-isolation", "refusal"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["network-bypass"]}],
    ("network.encrypted-path", "normal"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["normal"]}],
    ("network.encrypted-path", "migration"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["credential-rotation"]}],
    ("continuous.risk-change", "boundary"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["stale-posture"]}],
    ("revocation.propagation-bound", "security"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["revocation-propagation"]}],
    ("telemetry.decision-trace", "normal"): [{"path": "evidence/definitive/distributed-traces.json", "selectors": []}],
    ("telemetry.decision-trace", "operations"): [{"path": "evidence/definitive/operations-exercise.json", "selectors": []}],
    ("telemetry.otel-export", "normal"): [{"path": "evidence/definitive/runtime-metrics.json", "selectors": []}],
    ("telemetry.otel-export", "recovery"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["telemetry-recovery"]}],
    ("failure.policy-outage", "failure"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["policy-outage"]}],
    ("failure.policy-outage", "recovery"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["recovery"]}],
    ("failure.idp-outage", "failure"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["idp-outage"]}],
    ("failure.idp-outage", "recovery"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["idp-recovery"]}],
    ("failure.telemetry-outage", "failure"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["telemetry-outage-deny"]}],
    ("failure.telemetry-outage", "recovery"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["telemetry-recovery"]}],
    ("operations.oncall-reconstruction", "operations"): [{"path": "evidence/definitive/operations-exercise.json", "selectors": []}],
    ("interoperability.policy-engine", "compatibility"): [{"path": "evidence/definitive/policy-comparison.json", "selectors": []}],
    ("performance.decision-latency", "performance"): [{"path": "evidence/definitive/performance.json", "selectors": []}],
    ("availability.component-outage", "failure"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["posture-outage", "policy-outage", "idp-outage", "telemetry-outage-deny"]}],
    ("availability.component-outage", "recovery"): [{"path": "evidence/definitive/integration-scenarios.json", "selectors": ["recovery", "idp-recovery", "telemetry-recovery"]}],
}


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def binding(relative: str) -> dict[str, Any]:
    data = (ROOT / relative).read_bytes()
    return {"path": relative, "digest": digest(data), "bytes": len(data)}


def load_json(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def load_yaml(relative: str) -> dict[str, Any]:
    return yaml.safe_load((ROOT / relative).read_text(encoding="utf-8"))


def render(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


def write_or_check(relative: str, data: bytes, check: bool) -> None:
    path = ROOT / relative
    if check:
        if not path.is_file() or path.read_bytes() != data:
            raise RuntimeError(f"Reference Proofが入力Artifactと一致しません: {relative}")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def assert_source_pass(path: str, selectors: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    artifact = load_json(path)
    selected: list[dict[str, Any]] = []
    if path.endswith("integration-scenarios.json"):
        by_id = {row["id"]: row for row in artifact["scenarios"]}
        for selector in selectors:
            if selector not in by_id or by_id[selector].get("passed") is not True:
                raise RuntimeError(f"統合Scenario sourceが未成功です: {selector}")
            selected.append(by_id[selector])
        if artifact["summary"]["passed"] != artifact["summary"]["total"]:
            raise RuntimeError("統合Scenario Evidenceに失敗があります")
    elif path.endswith("operations-exercise.json"):
        if artifact["summary"]["passed"] is not True:
            raise RuntimeError("Operations Exerciseが未成功です")
    elif path.endswith("performance.json"):
        if artifact["summary"]["passed"] is not True:
            raise RuntimeError("Performance Evidenceが未成功です")
    elif path.endswith("policy-comparison.json"):
        if artifact["summary"]["passed"] != artifact["summary"]["total"]:
            raise RuntimeError("Policy Comparisonが未成功です")
    return artifact, selected


def component_binding(component: dict[str, Any]) -> dict[str, Any]:
    result = {key: component[key] for key in ("id", "role", "version", "path")}
    result["source"] = binding(component["path"])
    return result


def gap(reason: str) -> dict[str, Any]:
    return {"status": "gap", "reason": reason}


def bound(path: str, scope: str) -> dict[str, Any]:
    return {"status": "artifact-bound-limited", "artifact": binding(path), "scope": scope, "completion_effect": "none"}


def signal_artifacts(scenario: str) -> dict[str, Any]:
    slots = {
        "token": gap("Token payloadまたはhashをScenario固有Artifactとして永続化していない"),
        "decision": gap("Scenario固有Decision IDとPolicy versionのsliceがない"),
        "log": gap("Scenario固有Log sliceがない"),
        "trace": gap("Scenario固有Traceがない"),
        "metric": gap("Scenario固有Metricがない"),
    }
    if scenario == "normal":
        slots["trace"] = bound("evidence/definitive/distributed-traces.json", "permit path sample。normal row専用Traceではない")
    elif scenario == "operations":
        slots["decision"] = bound("evidence/definitive/operations-exercise.json", "aggregate Decision ID reconstruction")
        slots["log"] = bound("evidence/definitive/operations-exercise.json", "aggregate OTLP log reconstruction")
    elif scenario == "performance":
        slots["metric"] = bound("evidence/definitive/runtime-metrics.json", "aggregate monotonic counters。performance workload専用Metricではない")
    elif scenario == "compatibility":
        slots["decision"] = bound("evidence/definitive/policy-comparison.json", "normalized decision corpus。end-to-end PEP resultではない")
    return slots


def runtime_identity(source: dict[str, Any], scenario: str) -> dict[str, Any]:
    return {
        "profile": source.get("profile", "container-derived-artifact"),
        "generated_at": source.get("generated_at"),
        "scenario": scenario,
        "isolation": source.get("isolation", {"scope": "repository-local-artifact"}),
        "runtime_identity_complete": bool(source.get("profile") and source.get("generated_at")),
    }


def generate_scenario_report(manifest: dict[str, Any]) -> dict[str, Any]:
    components = {item["id"]: component_binding(item) for item in manifest["components"]}
    rows = []
    for scenario in manifest["scenarios"]:
        source_path = scenario["source"]["path"]
        selectors = scenario["source"].get("selectors", [])
        source, selected = assert_source_pass(source_path, selectors)
        row = {
            "id": scenario["id"],
            "status": "bounded-integration-proof-with-gaps",
            "source_binding": binding(source_path),
            "selected_results": selected,
            "assertions": scenario["assertions"],
            "component_runtime_identity": [components[item] for item in scenario["component_ids"]],
            "runtime_identity": runtime_identity(source, scenario["id"]),
            "signal_artifacts": signal_artifacts(scenario["id"]),
            "gaps": scenario["gaps"],
            "completion_eligible": False,
        }
        rows.append(row)
    return {
        "schema_version": 1,
        "id": "zero-trust-reference-system-scenarios-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "generated_at": FIXED_TIME,
        "status": "bounded-integration-proof-not-behavior-completion",
        "reference": manifest["reference"],
        "manifest_binding": binding(MANIFEST_PATH),
        "summary": {
            "scenarios": len(rows),
            "bounded_integration_rows": len(rows),
            "rows_with_explicit_gaps": sum(bool(row["gaps"]) for row in rows),
            "completion_eligible_rows": 0,
        },
        "scenarios": rows,
        "completion_limits": manifest["completion_limits"],
    }


def evidence_record_bindings(items: list[str], record_index: dict[str, tuple[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    result = []
    for evidence_id in items:
        if evidence_id not in record_index:
            raise RuntimeError(f"Inventory Evidence recordがありません: {evidence_id}")
        path, record = record_index[evidence_id]
        result.append({"id": evidence_id, "record": binding(path), "artifact": record.get("artifact")})
    return result


def selected_runtime_binding(spec: dict[str, Any]) -> dict[str, Any]:
    artifact, selected = assert_source_pass(spec["path"], spec.get("selectors", []))
    return {
        "artifact": binding(spec["path"]),
        "selectors": spec.get("selectors", []),
        "selected_results": selected,
        "runtime_identity": runtime_identity(artifact, "behavior-specific-selection"),
    }


def generate_behavior_matrix(manifest: dict[str, Any], scenario_report: dict[str, Any], check: bool) -> dict[str, Any]:
    inventory = load_yaml("inventory/definitive-v2.yaml")
    sources = {item["id"]: item for item in load_yaml("sources.lock.yaml")["sources"]}
    decisions = load_json("authority/reviews/decisions.json")
    if decisions.get("decisions"):
        raise RuntimeError("Authority decisionが存在します。自動昇格せず専用human mapping実装が必要です")
    components = {item["id"]: component_binding(item) for item in manifest["components"]}
    scenario_rows = {row["id"]: row for row in scenario_report["scenarios"]}
    record_index: dict[str, tuple[str, dict[str, Any]]] = {}
    for path in sorted((ROOT / "evidence/records").glob("*.evidence.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        record_index[record["id"]] = (str(path.relative_to(ROOT)), record)

    files = []
    proofs = []
    expected_paths = set()
    for item in inventory["items"]:
        authority_sources = []
        for authority_id in item["authority_ids"]:
            source = sources.get(authority_id)
            if source is None:
                raise RuntimeError(f"Authority Source Lockがありません: {authority_id}")
            authority_sources.append({"id": authority_id, "url": source["url"], "digest": source["digest"], "version": source["version"]})
        item_components = [components[item_id] for item_id in DOMAIN_COMPONENTS[item["domain"]]]
        existing_evidence = evidence_record_bindings(item.get("evidence_ids", []), record_index)
        for scenario_id in manifest["scenario_order"]:
            runtime_specs = BEHAVIOR_RUNTIME_BINDINGS.get((item["id"], scenario_id), [])
            runtime_bindings = [selected_runtime_binding(spec) for spec in runtime_specs]
            scenario_reference = scenario_rows[scenario_id]
            has_behavior_evidence = bool(runtime_bindings)
            proof = {
                "schema_version": 1,
                "id": f"proof.behavior.{item['id']}.{scenario_id}",
                "atlas_id": "zero-trust-reference-atlas",
                "generated_at": FIXED_TIME,
                "behavior_scope": "definitive-inventory-item-not-human-reviewed-authority-atomic",
                "behavior_id": item["id"],
                "domain": item["domain"],
                "scenario": scenario_id,
                "status": "bounded-behavior-runtime-proof" if has_behavior_evidence else "behavior-specific-gap",
                "requirement": item["requirement"],
                "inventory_state": item["state"],
                "implementation_requirement": item["implementation_requirement"],
                "verification_requirements": item["verification_requirements"],
                "authority_binding": {
                    "source_locks": authority_sources,
                    "locators": item["locators"],
                    "human_review_decision_ids": [],
                    "reviewed_atomic_bindings": [],
                    "authority_atomic_behavior": False,
                },
                "component_runtime_identity": item_components,
                "runtime_identity": scenario_reference["runtime_identity"],
                "existing_evidence_records": existing_evidence,
                "behavior_specific_runtime_bindings": runtime_bindings,
                "integrated_reference": {
                    "manifest": MANIFEST_PATH,
                    "result": SCENARIO_OUTPUT,
                    "scenario": scenario_id,
                    "source_binding": scenario_reference["source_binding"],
                    "reuse_policy": "context-only-not-behavior-closure",
                },
                "signal_artifacts": scenario_reference["signal_artifacts"],
                "closure": {
                    "dedicated_row": True,
                    "dedicated_artifact": True,
                    "component_runtime_identity": bool(item_components),
                    "behavior_specific_evidence": has_behavior_evidence,
                    "verification_requirements_closed": False,
                    "integrated_scenario_reused_as_closure": False,
                    "authority_atomic_behavior": False,
                    "completion_eligible": False,
                },
                "gaps": [
                    *([] if item_components else ["このBehaviorを実装するcomponent runtime identityがない。"]),
                    *([] if has_behavior_evidence else ["このBehavior×Scenarioを一意に選択するRuntime Artifactがない。"]),
                    "既存Evidenceは全verification requirementの閉鎖を証明しない。",
                    "Authority locatorとHuman review decisionの一意MappingがなくCompletion対象外。",
                ],
            }
            relative = f"{PROOF_ROOT}/{item['id']}/{scenario_id}.proof.json"
            data = render(proof)
            write_or_check(relative, data, check)
            expected_paths.add(relative)
            proofs.append(proof)
            files.append({"id": proof["id"], "behavior_id": item["id"], "scenario": scenario_id, "path": relative, "digest": digest(data), "status": proof["status"]})

    actual_paths = {str(path.relative_to(ROOT)) for path in (ROOT / PROOF_ROOT).glob("*/*.proof.json")}
    if check and actual_paths != expected_paths:
        raise RuntimeError(f"Behavior Proof file setが一致しません: expected={len(expected_paths)} actual={len(actual_paths)}")
    states = Counter(item["state"] for item in inventory["items"])
    by_scenario = {}
    for scenario_id in manifest["scenario_order"]:
        rows = [proof for proof in proofs if proof["scenario"] == scenario_id]
        by_scenario[scenario_id] = {
            "rows": len(rows),
            "behavior_specific_evidence": sum(proof["closure"]["behavior_specific_evidence"] for proof in rows),
            "explicit_gaps": sum(not proof["closure"]["behavior_specific_evidence"] for proof in rows),
            "authority_atomic": 0,
            "completion_eligible": 0,
        }
    source_paths = [
        "scripts/generate_reference_proofs.py",
        MANIFEST_PATH,
        "inventory/definitive-v2.yaml",
        "sources.lock.yaml",
        "authority/reviews/decisions.json",
        SCENARIO_OUTPUT,
    ]
    return {
        "schema_version": 1,
        "id": "zero-trust-behavior-scenario-proof-matrix-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "generated_at": FIXED_TIME,
        "status": "incomplete-authority-atomic-and-behavior-runtime-closure",
        "denominator": "91-definitive-inventory-behaviors-x-10-scenarios",
        "reference": manifest["reference"],
        "source_bindings": {path: binding(path) for path in source_paths},
        "summary": {
            "behaviors": len(inventory["items"]),
            "scenarios": len(manifest["scenario_order"]),
            "rows": len(proofs),
            "dedicated_artifacts": len(files),
            "behavior_specific_evidence_rows": sum(proof["closure"]["behavior_specific_evidence"] for proof in proofs),
            "behavior_specific_gaps": sum(not proof["closure"]["behavior_specific_evidence"] for proof in proofs),
            "authority_atomic_rows": 0,
            "completion_eligible_rows": 0,
            "inventory_state_counts": dict(sorted(states.items())),
        },
        "by_scenario": by_scenario,
        "files": files,
        "completion_limits": [
            "10 Scenario統合成功を910 Behavior×Scenario rowの専用Runtime Proofとして流用しない。",
            "component/version/runtime identityとArtifact selectionがないrowは明示Gapとする。",
            "既存Inventory authority_ids/locatorsはHuman review済みAtomic bindingではない。",
            "Authority Human review decisionとの一意Mappingがない間はCompletion eligible rowを0にする。",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    manifest = load_yaml(MANIFEST_PATH)
    if manifest["scenario_order"] != [item["id"] for item in manifest["scenarios"]] or len(manifest["scenario_order"]) != 10:
        raise RuntimeError("Reference Systemは固定10 Scenario順序でなければなりません")
    scenario_report = generate_scenario_report(manifest)
    write_or_check(SCENARIO_OUTPUT, render(scenario_report), args.check)
    index = generate_behavior_matrix(manifest, scenario_report, args.check)
    write_or_check(INDEX_OUTPUT, render(index), args.check)
    summary = index["summary"]
    if summary["rows"] != 910 or summary["authority_atomic_rows"] != 0 or summary["completion_eligible_rows"] != 0:
        raise RuntimeError("Behavior Proof denominatorまたはCompletion safetyが不正です")
    print(
        "Reference Proof検証済み: "
        f"scenarios=10 behaviors={summary['behaviors']} rows={summary['rows']} "
        f"behavior_runtime={summary['behavior_specific_evidence_rows']} gaps={summary['behavior_specific_gaps']} "
        "authority_atomic=0 completion_eligible=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
