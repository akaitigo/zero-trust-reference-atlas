#!/usr/bin/env python3
"""統合証跡とSurface×Scenario×全Variant専用Runtime Proofを分離して生成・検証する。"""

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
PROGRESS_BASELINE = "baseline/scenario-closure-progress-v1.json"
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

# 922b699時点でBehavior IDへ関連付けていた集約Artifact。専用実行ではないためClosureへ使わず移行記録だけに残す。
LEGACY_RELATED_RUNTIME_BINDINGS: dict[tuple[str, str], list[dict[str, Any]]] = {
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


def is_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 71
        and value.startswith("sha256:")
        and all(character in "0123456789abcdef" for character in value[7:])
    )


def binding(relative: str) -> dict[str, Any]:
    data = (ROOT / relative).read_bytes()
    return {"path": relative, "digest": digest(data), "bytes": len(data)}


def load_json(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def load_yaml(relative: str) -> dict[str, Any]:
    return yaml.safe_load((ROOT / relative).read_text(encoding="utf-8"))


def render(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


def combined_binding_digest(bindings: list[dict[str, Any]]) -> str:
    value = hashlib.sha256()
    for item in bindings:
        path = item.get("path")
        if not isinstance(path, str) or not path:
            return "invalid"
        target = ROOT / path
        if not target.is_file():
            return "missing"
        value.update(path.encode())
        value.update(b"\0")
        value.update(target.read_bytes())
        value.update(b"\0")
    return "sha256:" + value.hexdigest()


def binding_list_valid(bindings: Any) -> bool:
    if not isinstance(bindings, list) or not bindings:
        return False
    for item in bindings:
        if not isinstance(item, dict) or set(item) != {"path", "digest"}:
            return False
        path = item.get("path")
        if (
            not isinstance(path, str)
            or not path
            or path.startswith("/")
            or ".." in Path(path).parts
            or not (ROOT / path).is_file()
            or (ROOT / path).is_symlink()
        ):
            return False
        if not is_sha256(item.get("digest")):
            return False
    return True


def verify_captured_binding_cohesion(report: dict[str, Any], label: str) -> None:
    """同一run内の全cellが同じcapture済みSource/Harness集合を指すことを検証する。

    公開後にworkspaceが変わっても過去runのbinding自体は書き換えない。一方、row単位の
    digest差替えを形式検査だけで受理しないよう、原子的bundle内の全rowでcapture値が
    一致することを要求する。現在workspaceとの鮮度はEvidence Dependency Graphが扱う。
    """

    tests = report.get("tests")
    if not isinstance(tests, list) or not tests:
        raise RuntimeError(f"{label}にRuntime test rowがありません")
    for kind in ("source", "harness"):
        signatures: set[str] = set()
        for record in tests:
            bindings = record.get(f"{kind}_bindings") if isinstance(record, dict) else None
            aggregate = record.get(f"{kind}_digest") if isinstance(record, dict) else None
            if not binding_list_valid(bindings) or not is_sha256(aggregate):
                raise RuntimeError(f"{label}の{kind} capture bindingが不正です")
            signatures.add(json.dumps({"bindings": bindings, "aggregate": aggregate}, sort_keys=True))
        if len(signatures) != 1:
            raise RuntimeError(f"{label}の{kind} capture bindingがcell間で不一致です")


def artifact_valid(artifact: Any, expected_prefix: str) -> bool:
    if not isinstance(artifact, dict) or set(artifact) != {"path", "digest", "bytes"}:
        return False
    path = artifact.get("path")
    if not isinstance(path, str) or not path.startswith(expected_prefix):
        return False
    target = ROOT / path
    if not target.is_file():
        return False
    data = target.read_bytes()
    return artifact.get("digest") == digest(data) and artifact.get("bytes") == len(data) and len(data) > 0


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


def verify_published_runtime_bundle(manifest: dict[str, Any]) -> dict[str, Any] | None:
    contract = manifest["scenario_gap_closure"]
    bundle_root_path = contract["dedicated_runtime_root"]
    bundle_root = ROOT / bundle_root_path
    if not bundle_root.exists():
        return None
    if not bundle_root.is_dir() or bundle_root.is_symlink():
        raise RuntimeError("専用Runtime bundle rootがdirectoryではありません")
    manifest_path = contract["bundle_manifest"]
    expected_manifest = f"{bundle_root_path}/bundle-manifest.json"
    if manifest_path != expected_manifest:
        raise RuntimeError("専用Runtime bundle manifest pathがbundle rootと一致しません")
    bundle = load_json(manifest_path)
    if (
        bundle.get("schema_version") != 1
        or bundle.get("id") != "zero-trust-dedicated-runtime-bundle-v1"
        or bundle.get("retention_contract") != contract["retention_contract"]
    ):
        raise RuntimeError("専用Runtime bundle identityまたはretention contractが不正です")
    indexed: dict[str, dict[str, Any]] = {}
    for item in bundle.get("files", []):
        if not isinstance(item, dict) or set(item) != {"path", "digest", "bytes"}:
            raise RuntimeError("専用Runtime bundle manifest entryが不正です")
        relative = item.get("path")
        if (
            not isinstance(relative, str)
            or not relative
            or relative.startswith("/")
            or ".." in Path(relative).parts
            or relative in indexed
        ):
            raise RuntimeError(f"専用Runtime bundle manifest pathが不正です: {relative}")
        indexed[relative] = item
    actual: dict[str, Path] = {}
    for path in bundle_root.rglob("*"):
        if path.is_symlink():
            raise RuntimeError(f"専用Runtime bundleにsymlinkは使用できません: {path}")
        if path.is_file() and path.name != "bundle-manifest.json":
            actual[str(path.relative_to(bundle_root))] = path
    if set(indexed) != set(actual):
        raise RuntimeError("専用Runtime bundle manifestと公開file setが一致しません")
    for relative, path in actual.items():
        data = path.read_bytes()
        if indexed[relative] != {"path": relative, "digest": digest(data), "bytes": len(data)}:
            raise RuntimeError(f"専用Runtime bundle manifestがstaleです: {relative}")
    report_path = contract["dedicated_runtime_report"]
    expected_report = f"{bundle_root_path}/results.json"
    if report_path != expected_report or "results.json" not in actual:
        raise RuntimeError("専用Runtime results.jsonが原子的bundleに含まれていません")
    return binding(manifest_path)


def verify_published_tranche_bundles(manifest: dict[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    contract = manifest["scenario_gap_closure"]
    root_path = contract["dedicated_tranche_root"]
    root = ROOT / root_path
    if not root.exists():
        return []
    if not root.is_dir() or root.is_symlink():
        raise RuntimeError("専用Runtime tranche rootがdirectoryではありません")
    verified = []
    for bundle_root in sorted(path for path in root.iterdir() if path.is_dir()):
        if bundle_root.is_symlink():
            raise RuntimeError(f"専用Runtime tranche bundleにsymlinkは使用できません: {bundle_root}")
        tranche_id = bundle_root.name
        manifest_path = bundle_root / "bundle-manifest.json"
        report_path = bundle_root / "results.json"
        if not manifest_path.is_file() or not report_path.is_file():
            raise RuntimeError(f"専用Runtime tranche bundleが不完全です: {tranche_id}")
        bundle = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (
            bundle.get("schema_version") != 1
            or bundle.get("id") != "zero-trust-dedicated-runtime-tranche-bundle-v1"
            or bundle.get("tranche_id") != tranche_id
            or bundle.get("retention_contract") != contract["tranche_retention_contract"]
        ):
            raise RuntimeError(f"専用Runtime tranche bundle identityが不正です: {tranche_id}")
        indexed = {item["path"]: item for item in bundle.get("files", []) if isinstance(item, dict)}
        actual = {
            str(path.relative_to(bundle_root)): path
            for path in bundle_root.rglob("*")
            if path.is_file() and path.name != "bundle-manifest.json"
        }
        if set(indexed) != set(actual):
            raise RuntimeError(f"専用Runtime tranche manifestとfile setが一致しません: {tranche_id}")
        for relative, path in actual.items():
            data = path.read_bytes()
            if indexed[relative] != {"path": relative, "digest": digest(data), "bytes": len(data)}:
                raise RuntimeError(f"専用Runtime tranche manifestがstaleです: {tranche_id}/{relative}")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        if (
            report.get("schema_version") != 1
            or report.get("id") != "zero-trust-dedicated-surface-scenario-runtime-tranche-v1"
            or report.get("tranche_id") != tranche_id
            or report.get("status") != "passed"
            or report.get("retention_contract") != contract["tranche_retention_contract"]
        ):
            raise RuntimeError(f"専用Runtime tranche reportが不正です: {tranche_id}")
        verified.append((binding(str(manifest_path.relative_to(ROOT))), report))
    return verified


def dedicated_runtime_records(
    manifest: dict[str, Any], expected_keys: set[tuple[str, str, str]]
) -> tuple[dict[str, Any] | None, dict[tuple[str, str, str], dict[str, Any]], Counter[str], dict[str, Any] | None, list[dict[str, Any]]]:
    bundle_binding = verify_published_runtime_bundle(manifest)
    report_path = manifest["scenario_gap_closure"]["dedicated_runtime_report"]
    path = ROOT / report_path
    if not path.is_file():
        if bundle_binding is not None:
            raise RuntimeError("公開済み専用Runtime bundleにresults.jsonがありません")
        report = None
    else:
        report = load_json(report_path)
        if report.get("schema_version") != 1 or report.get("id") != "zero-trust-dedicated-surface-scenario-runtime-v1":
            raise RuntimeError("専用Runtime reportのidentityが不正です")
        if report.get("status") != "passed" or report.get("retention_contract") != manifest["scenario_gap_closure"]["retention_contract"]:
            raise RuntimeError("専用Runtime reportがfull-run passまたはretention contractを満たしません")
    records: dict[tuple[str, str, str], dict[str, Any]] = {}
    artifact_paths: list[str] = []
    tranche_bundles = verify_published_tranche_bundles(manifest)
    reports = ([report] if report is not None else []) + [item[1] for item in tranche_bundles]
    for current_report in reports:
        verify_captured_binding_cohesion(
            current_report,
            str(current_report.get("tranche_id") or current_report.get("id") or "dedicated-runtime-report"),
        )
        for record in current_report.get("tests", []):
            key = (record.get("surface_id"), record.get("scenario"), record.get("variant_profile_id"))
            if key not in expected_keys:
                raise RuntimeError(f"専用Runtime reportに未知のSurface/Scenario/Variantがあります: {key}")
            if key in records:
                raise RuntimeError(f"専用Runtime reportに重複rowがあります: {key}")
            records[key] = record
            artifacts = record.get("artifacts", {})
            if isinstance(artifacts, dict):
                artifact_paths.extend(item.get("path", "") for item in artifacts.values() if isinstance(item, dict))
            identity = record.get("runtime_identity", {})
            if isinstance(identity, dict) and isinstance(identity.get("components"), list):
                artifact_paths.extend(
                    component.get("identity_artifact", {}).get("path", "")
                    for component in identity["components"]
                    if isinstance(component, dict) and isinstance(component.get("identity_artifact"), dict)
                )
    return report, records, Counter(artifact_paths), bundle_binding, [item[0] for item in tranche_bundles]


def evaluate_dedicated_record(
    record: dict[str, Any] | None,
    item: dict[str, Any],
    scenario_id: str,
    profile: dict[str, Any],
    manifest: dict[str, Any],
    artifact_path_counts: Counter[str],
) -> dict[str, Any]:
    contract = manifest["scenario_gap_closure"]
    artifact_root = (record.get("artifact_root") or contract["artifact_root"]) if isinstance(record, dict) else contract["artifact_root"]
    allowed_artifact_roots = {contract["artifact_root"]}
    tranche_root = contract.get("dedicated_tranche_root", "evidence/scenarios/dedicated-runtime-tranches")
    if isinstance(artifact_root, str) and artifact_root.startswith(tranche_root + "/") and artifact_root.endswith("/runtime-artifacts"):
        allowed_artifact_roots.add(artifact_root)
    expected_prefix = f"{artifact_root}/{item['id']}/{scenario_id}/{profile['id']}/"
    component_catalog = {component["id"]: component for component in manifest["components"]}
    expected_components = {
        role: {
            "id": component_id,
            "role": component_catalog[component_id]["role"],
            "version": str(component_catalog[component_id]["version"]),
        }
        for role, component_id in profile["components"].items()
    }
    requirements = {
        "exact_surface_scenario_variant_binding": False,
        "all_required_runtime_roles": False,
        "retry_zero_first_attempt_pass": False,
        "dedicated_token_decision_log_trace": False,
        "artifact_paths_unique": False,
        "dedicated_oracle": False,
        "source_digest_verified": False,
        "harness_digest_verified": False,
        "runtime_identity_verified": False,
    }
    failures: list[str] = []
    if record is None:
        failures.append("このSurface×Scenario×Variantを駆動した専用Runtime recordがない。")
    else:
        requirements["exact_surface_scenario_variant_binding"] = (
            record.get("surface_id") == item["id"]
            and record.get("scenario") == scenario_id
            and record.get("variant_profile_id") == profile["id"]
            and artifact_root in allowed_artifact_roots
        )
        execution = contract["execution_contract"]
        requirements["retry_zero_first_attempt_pass"] = all(
            record.get(key) == expected for key, expected in execution.items()
        )

        source_bindings = record.get("source_bindings")
        requirements["source_digest_verified"] = (
            binding_list_valid(source_bindings)
            and is_sha256(record.get("source_digest"))
        )
        harness_bindings = record.get("harness_bindings")
        requirements["harness_digest_verified"] = (
            binding_list_valid(harness_bindings)
            and is_sha256(record.get("harness_digest"))
        )

        identity = record.get("runtime_identity")
        actual_components: dict[str, dict[str, Any]] = {}
        if isinstance(identity, dict) and isinstance(identity.get("components"), list):
            actual_components = {
                component.get("contract_role", component.get("role")): component
                for component in identity["components"]
                if isinstance(component, dict)
                and isinstance(component.get("contract_role", component.get("role")), str)
            }
        requirements["all_required_runtime_roles"] = set(actual_components) == set(contract["required_runtime_roles"])
        component_identity_valid = requirements["all_required_runtime_roles"]
        if component_identity_valid:
            for role, expected in expected_components.items():
                actual = actual_components[role]
                component_identity_valid = component_identity_valid and all(actual.get(key) == value for key, value in expected.items())
                component_identity_valid = component_identity_valid and isinstance(actual.get("runtime_id"), str) and bool(actual["runtime_id"])
                identity_artifact = actual.get("identity_artifact")
                component_identity_valid = component_identity_valid and artifact_valid(identity_artifact, expected_prefix)
                component_identity_valid = component_identity_valid and is_sha256(actual.get("runtime_digest"))
                component_identity_valid = component_identity_valid and actual.get("runtime_digest") == identity_artifact.get("digest")
                component_identity_valid = component_identity_valid and artifact_path_counts[identity_artifact.get("path", "")] == 1
        requirements["runtime_identity_verified"] = bool(
            component_identity_valid
            and isinstance(identity, dict)
            and isinstance(identity.get("run_id"), str) and identity["run_id"]
            and isinstance(identity.get("profile"), str) and identity["profile"]
            and isinstance(identity.get("generated_at"), str) and identity["generated_at"]
            and isinstance(identity.get("isolation"), dict) and identity["isolation"]
        )

        oracle = record.get("oracle")
        requirements["dedicated_oracle"] = bool(
            isinstance(oracle, dict)
            and isinstance(oracle.get("id"), str) and oracle["id"]
            and oracle.get("passed") is True
            and isinstance(oracle.get("assertions"), list) and oracle["assertions"]
            and "expected" in oracle and "observed" in oracle
        )

        artifacts = record.get("artifacts")
        required_artifacts = contract["required_artifacts"]
        requirements["dedicated_token_decision_log_trace"] = bool(
            isinstance(artifacts, dict)
            and set(artifacts) == set(required_artifacts)
            and all(artifact_valid(artifacts[name], expected_prefix) for name in required_artifacts)
        )
        requirements["artifact_paths_unique"] = bool(
            requirements["dedicated_token_decision_log_trace"]
            and all(artifact_path_counts[artifacts[name]["path"]] == 1 for name in required_artifacts)
        )

        failure_labels = {
            "exact_surface_scenario_variant_binding": "Surface/Scenario/Variant bindingが一致しない。",
            "all_required_runtime_roles": "Identity/Policy/Enforcement/Telemetryの全Runtime roleがない。",
            "retry_zero_first_attempt_pass": "retry 0のfirst-attempt passではない。",
            "dedicated_token_decision_log_trace": "専用token/decision/log/trace Artifactが揃わない、またはdigestが不正。",
            "artifact_paths_unique": "Artifact pathが別Surface/Scenario/Variantと共有されている。",
            "dedicated_oracle": "専用Oracleのexpected/observed/assertions/passが揃わない。",
            "source_digest_verified": "専用Source binding/digestがない、またはstale。",
            "harness_digest_verified": "専用Harness binding/digestがない、またはstale。",
            "runtime_identity_verified": "実component version/runtime identityが揃わない。",
        }
        failures.extend(label for key, label in failure_labels.items() if not requirements[key])
    closed = all(requirements.values())
    return {
        "variant_profile_id": profile["id"],
        "required_component_contract": expected_components,
        "status": "closed-by-dedicated-runtime" if closed else "gap",
        "dedicated_runtime_record": record,
        "closure_requirements": requirements,
        "gap_reasons": failures,
    }


def generate_behavior_matrix(manifest: dict[str, Any], scenario_report: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    inventory = load_yaml("inventory/definitive-v2.yaml")
    sources = {item["id"]: item for item in load_yaml("sources.lock.yaml")["sources"]}
    decisions = load_json("authority/reviews/decisions.json")
    if decisions.get("decisions"):
        raise RuntimeError("Authority decisionが存在します。自動昇格せず専用human mapping実装が必要です")
    components = {
        item["id"]: {key: item[key] for key in ("id", "role", "version", "path")}
        for item in manifest["components"]
    }
    profiles = manifest["scenario_gap_closure"]["variant_profiles"]
    expected_runtime_keys = {
        (item["id"], scenario_id, profile["id"])
        for item in inventory["items"]
        for scenario_id in manifest["scenario_order"]
        for profile in profiles
    }
    dedicated_report, dedicated_records, artifact_path_counts, dedicated_bundle, dedicated_tranches = dedicated_runtime_records(
        manifest, expected_runtime_keys
    )

    files = []
    proofs = []
    rendered_proofs: dict[str, bytes] = {}
    for item in inventory["items"]:
        authority_sources = []
        for authority_id in item["authority_ids"]:
            source = sources.get(authority_id)
            if source is None:
                raise RuntimeError(f"Authority Source Lockがありません: {authority_id}")
            authority_sources.append({"id": authority_id, "url": source["url"], "digest": source["digest"], "version": source["version"]})
        required_surface_components = [components[item_id] for item_id in DOMAIN_COMPONENTS[item["domain"]]]
        for scenario_id in manifest["scenario_order"]:
            variant_runtime = [
                evaluate_dedicated_record(
                    dedicated_records.get((item["id"], scenario_id, profile["id"])),
                    item,
                    scenario_id,
                    profile,
                    manifest,
                    artifact_path_counts,
                )
                for profile in profiles
            ]
            all_declared_variants_closed = all(entry["status"] == "closed-by-dedicated-runtime" for entry in variant_runtime)
            variant_inventory_complete = manifest["scenario_gap_closure"]["variant_inventory_status"] == "complete"
            cross_product_variant_inventory_complete = (
                manifest["scenario_gap_closure"]["cross_product_variant_inventory_status"] == "complete"
            )
            scenario_gap_closed = all_declared_variants_closed and variant_inventory_complete
            proof = {
                "schema_version": 1,
                "id": f"proof.behavior.{item['id']}.{scenario_id}",
                "atlas_id": "zero-trust-reference-atlas",
                "generated_at": FIXED_TIME,
                "behavior_scope": "definitive-inventory-item-not-human-reviewed-authority-atomic",
                "behavior_id": item["id"],
                "domain": item["domain"],
                "scenario": scenario_id,
                "status": "bounded-dedicated-runtime-proof" if scenario_gap_closed else "behavior-specific-gap",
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
                "required_surface_component_contract": required_surface_components,
                "dedicated_variant_runtime": variant_runtime,
                "integrated_reference": {
                    "manifest": MANIFEST_PATH,
                    "result": SCENARIO_OUTPUT,
                    "scenario": scenario_id,
                    "reuse_policy": "context-only-not-surface-scenario-closure",
                    "artifact_metadata_reused": False,
                },
                "closure": {
                    "dedicated_row": True,
                    "dedicated_artifact": True,
                    "atomic_evidence_bundle_verified": dedicated_bundle is not None or bool(dedicated_tranches),
                    "variant_inventory_complete": variant_inventory_complete,
                    "cross_product_variant_inventory_complete": cross_product_variant_inventory_complete,
                    "all_declared_variants_closed": all_declared_variants_closed,
                    "all_variants_retry_zero": all(
                        entry["closure_requirements"]["retry_zero_first_attempt_pass"] for entry in variant_runtime
                    ),
                    "all_variants_token_decision_log_trace": all(
                        entry["closure_requirements"]["dedicated_token_decision_log_trace"] for entry in variant_runtime
                    ),
                    "all_variants_oracle": all(entry["closure_requirements"]["dedicated_oracle"] for entry in variant_runtime),
                    "all_variants_source_harness_digest": all(
                        entry["closure_requirements"]["source_digest_verified"]
                        and entry["closure_requirements"]["harness_digest_verified"]
                        for entry in variant_runtime
                    ),
                    "all_variants_runtime_identity": all(
                        entry["closure_requirements"]["runtime_identity_verified"] for entry in variant_runtime
                    ),
                    "scenario_gap_closed": scenario_gap_closed,
                    "verification_requirements_closed": False,
                    "integrated_scenario_reused_as_closure": False,
                    "other_artifact_metadata_reused_as_closure": False,
                    "authority_atomic_behavior": False,
                    "completion_eligible": False,
                },
                "gaps": [
                    *([] if required_surface_components else ["このSurfaceの実装component contractがない。"]),
                    *([] if all_declared_variants_closed else ["全Variant profileの専用Runtime Closure条件が揃っていない。"]),
                    *([] if dedicated_bundle is not None or dedicated_tranches else ["原子的に公開・検証された専用Runtime bundleがない。"]),
                    *([] if variant_inventory_complete else ["Variant Inventoryがpartialで全Variant denominatorが閉じていない。"]),
                    *([] if cross_product_variant_inventory_complete else ["第二IdP、第二PEP、第二Telemetryを含む製品横断Variant Inventoryはpartial。"]),
                    "既存Evidenceは全verification requirementの閉鎖を証明しない。",
                    "Authority locatorとHuman review decisionの一意MappingがなくCompletion対象外。",
                ],
            }
            relative = f"{PROOF_ROOT}/{item['id']}/{scenario_id}.proof.json"
            data = render(proof)
            rendered_proofs[relative] = data
            proofs.append(proof)
            files.append({"id": proof["id"], "behavior_id": item["id"], "scenario": scenario_id, "path": relative, "digest": digest(data), "status": proof["status"]})
    states = Counter(item["state"] for item in inventory["items"])
    by_scenario = {}
    for scenario_id in manifest["scenario_order"]:
        rows = [proof for proof in proofs if proof["scenario"] == scenario_id]
        by_scenario[scenario_id] = {
            "rows": len(rows),
            "scenario_gap_closed": sum(proof["closure"]["scenario_gap_closed"] for proof in rows),
            "explicit_gaps": sum(not proof["closure"]["scenario_gap_closed"] for proof in rows),
            "required_variant_cells": len(rows) * len(profiles),
            "closed_variant_cells": sum(
                entry["status"] == "closed-by-dedicated-runtime"
                for proof in rows
                for entry in proof["dedicated_variant_runtime"]
            ),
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
    dedicated_report_path = manifest["scenario_gap_closure"]["dedicated_runtime_report"]
    dedicated_bundle_path = manifest["scenario_gap_closure"]["bundle_manifest"]
    legacy_mappings = [
        {
            "old_proof_id": f"proof.behavior.{behavior_id}.{scenario_id}",
            "new_proof_id": f"proof.behavior.{behavior_id}.{scenario_id}",
            "old_status": "bounded-behavior-runtime-proof",
            "new_status": "behavior-specific-gap",
            "legacy_related_sources": specs,
            "preservation": "source-artifact-retained-but-not-reused-for-closure",
            "reason": "集約Artifact selectionはSurface×Scenario×全Variantの専用Runtime実行ではない。",
        }
        for (behavior_id, scenario_id), specs in sorted(LEGACY_RELATED_RUNTIME_BINDINGS.items())
    ]
    variant_closed_cells = sum(
        entry["status"] == "closed-by-dedicated-runtime"
        for proof in proofs
        for entry in proof["dedicated_variant_runtime"]
    )
    index = {
        "schema_version": 1,
        "id": "zero-trust-behavior-scenario-proof-matrix-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "generated_at": FIXED_TIME,
        "status": "incomplete-authority-atomic-and-behavior-runtime-closure",
        "denominator": "91-definitive-inventory-behaviors-x-10-scenarios",
        "reference": manifest["reference"],
        "source_bindings": {path: binding(path) for path in source_paths},
        "dedicated_runtime_report": binding(dedicated_report_path) if dedicated_report is not None else gap(
            "Surface×Scenario×Variant専用Runtime reportがまだ存在しない"
        ),
        "dedicated_runtime_bundle": dedicated_bundle if dedicated_bundle is not None else gap(
            "原子的に公開・検証された専用Runtime bundleがまだ存在しない"
        ),
        "dedicated_runtime_tranche_bundles": dedicated_tranches,
        "contract_migration": {
            "from_commit": "922b699aac73d3d34c9cd2383592c947bd3c6066",
            "mapping_policy": "proof-id-and-path-preserved",
            "legacy_related_rows": len(legacy_mappings),
            "underlying_artifacts_deleted": False,
            "required_scope_reduced": False,
            "mappings": legacy_mappings,
        },
        "summary": {
            "behaviors": len(inventory["items"]),
            "scenarios": len(manifest["scenario_order"]),
            "variant_profiles": len(profiles),
            "rows": len(proofs),
            "dedicated_artifacts": len(files),
            "required_variant_execution_cells": len(proofs) * len(profiles),
            "closed_variant_execution_cells": variant_closed_cells,
            "variant_execution_gaps": len(proofs) * len(profiles) - variant_closed_cells,
            "scenario_gap_closed_rows": sum(proof["closure"]["scenario_gap_closed"] for proof in proofs),
            "scenario_gap_rows": sum(not proof["closure"]["scenario_gap_closed"] for proof in proofs),
            "authority_atomic_rows": 0,
            "completion_eligible_rows": 0,
            "inventory_state_counts": dict(sorted(states.items())),
        },
        "by_scenario": by_scenario,
        "files": files,
        "completion_limits": [
            "10 Scenario統合成功と別Artifact metadataを910 Surface×Scenario rowの専用Runtime Proofとして流用しない。",
            "全Variantをretry 0で駆動し、専用token/decision/log/trace、Oracle、Source/Harness digest、Runtime identityが揃う場合だけScenario gapを閉じる。",
            "全Artifactはstagingで検証し、full-run pass後だけdirectory renameで公開する。失敗runは直前成功bundleを保持し、swap失敗はrollbackする。",
            f"{dedicated_bundle_path}のfile set、digest、sizeが公開bundleと完全一致しない場合はClosure入力にしない。",
            "Artifact path/digestはSurface×Scenario×Variant cell間で一意でなければならない。",
            "宣言済みRuntime Variant denominatorがpartialの間はScenario gapをClosureしない。",
            "第二IdP、第二PEP、第二Telemetryを含む製品横断Variant Inventoryはsubject completionのGapとして別管理する。",
            "既存Inventory authority_ids/locatorsはHuman review済みAtomic bindingではない。",
            "Authority Human review decisionとの一意Mappingがない間はCompletion eligible rowを0にする。",
        ],
    }
    return index, rendered_proofs


def closed_rows(index: dict[str, Any]) -> dict[str, str]:
    return {
        item["id"]: item["path"]
        for item in index.get("files", [])
        if item.get("status") == "bounded-dedicated-runtime-proof"
    }


def progress_floor_errors(index: dict[str, Any]) -> list[str]:
    baseline = load_json(PROGRESS_BASELINE)
    candidate = closed_rows(index)
    errors = []
    if index["summary"]["scenario_gap_closed_rows"] < baseline["completed_rows_floor"]:
        errors.append("completed count decrease")
    if index["summary"]["scenario_gap_rows"] > baseline["planned_rows_ceiling"]:
        errors.append("planned count increase")
    for row in baseline["closed_rows"]:
        if candidate.get(row["id"]) != row["proof_path"]:
            errors.append(f"closed proof binding missing: {row['id']}")
    return errors


def publish_behavior_matrix(
    scenario_report: dict[str, Any], index: dict[str, Any], rendered_proofs: dict[str, bytes], check: bool
) -> None:
    errors = progress_floor_errors(index)
    if errors:
        if check:
            raise RuntimeError("Reference Proof progress非後退違反: " + ", ".join(errors))
        print("Reference Proof publicationを保留しました: " + ", ".join(errors))
        return
    write_or_check(SCENARIO_OUTPUT, render(scenario_report), check)
    for relative, data in rendered_proofs.items():
        write_or_check(relative, data, check)
    expected_paths = set(rendered_proofs)
    actual_paths = {str(path.relative_to(ROOT)) for path in (ROOT / PROOF_ROOT).glob("*/*.proof.json")}
    if actual_paths != expected_paths:
        raise RuntimeError(f"Behavior Proof file setが一致しません: expected={len(expected_paths)} actual={len(actual_paths)}")
    write_or_check(INDEX_OUTPUT, render(index), check)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    manifest = load_yaml(MANIFEST_PATH)
    if manifest["scenario_order"] != [item["id"] for item in manifest["scenarios"]] or len(manifest["scenario_order"]) != 10:
        raise RuntimeError("Reference Systemは固定10 Scenario順序でなければなりません")
    scenario_report = generate_scenario_report(manifest)
    index, rendered_proofs = generate_behavior_matrix(manifest, scenario_report)
    publish_behavior_matrix(scenario_report, index, rendered_proofs, args.check)
    summary = index["summary"]
    if (
        summary["rows"] != 910
        or summary["required_variant_execution_cells"] != 1820
        or summary["scenario_gap_closed_rows"] + summary["scenario_gap_rows"] != 910
        or summary["closed_variant_execution_cells"] + summary["variant_execution_gaps"] != 1820
        or summary["authority_atomic_rows"] != 0
        or summary["completion_eligible_rows"] != 0
    ):
        raise RuntimeError("Behavior Proof denominatorまたはCompletion safetyが不正です")
    print(
        "Reference Proof検証済み: "
        f"scenarios=10 behaviors={summary['behaviors']} rows={summary['rows']} "
        f"variant_cells={summary['required_variant_execution_cells']} "
        f"variant_closed={summary['closed_variant_execution_cells']} "
        f"scenario_gaps={summary['scenario_gap_rows']} "
        "authority_atomic=0 completion_eligible=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
