#!/usr/bin/env python3
"""既存tranche-004 Runtime Evidenceの固有Oracle契約を軽量検証する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
TRANCHE_ID = "zt-tranche-004"
RESULTS = ROOT / f"evidence/scenarios/dedicated-runtime-tranches/{TRANCHE_ID}/results.json"
BUNDLE = ROOT / f"evidence/scenarios/dedicated-runtime-tranches/{TRANCHE_ID}/bundle-manifest.json"
FIXTURE = ROOT / "fixtures/tranche-004/oracle-negative.fixture.json"
OUTPUT = ROOT / "evidence/contracts/tranche-004.contract.json"
PROFILES = {"keycloak-opa-envoy-otel", "keycloak-openfga-envoy-otel"}
SURFACES = {
    "control.telemetry-plane-protection",
    "data.at-rest-key-lifecycle",
    "data.classification-enforcement",
    "data.egress-obligation",
}
REQUIRED_ASSERTIONS = {
    "control.telemetry-plane-protection": {
        "otel-server-authenticator-enforced",
        "unauthorized-ingest-rejected",
        "host-ingest-not-exposed",
        "query-admin-endpoint-not-enabled",
        "rejected-ingest-does-not-bypass-policy",
        "authorized-telemetry-still-correlates",
    },
    "data.at-rest-key-lifecycle": {
        "resource-aes-gcm-at-rest",
        "service-identity-key-operation",
        "key-version-advanced",
        "ciphertext-reencrypted",
        "previous-key-disabled",
        "restore-point-applied",
        "key-material-not-emitted",
    },
    "data.classification-enforcement": {
        "classification-header-forwarded-to-pdp",
        "restricted-resource-downgrade-rejected",
        "default-deny-enforced",
        "deny-telemetry-correlated",
    },
    "data.egress-obligation": {
        "purpose-and-obligation-forwarded-to-pdp",
        "unapproved-export-blocked",
        "explicit-egress-obligation-required",
        "approved-export-policy-path-remains-available",
        "deny-telemetry-correlated",
    },
}


def sha_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def binding(relative: str) -> dict[str, Any]:
    data = (ROOT / relative).read_bytes()
    return {"path": relative, "digest": sha_bytes(data), "bytes": len(data)}


def combined_digest(items: list[dict[str, Any]], root: Path = ROOT) -> str:
    value = hashlib.sha256()
    for item in items:
        path = item.get("path")
        if not isinstance(path, str):
            return "invalid"
        target = root / path
        if not target.is_file():
            return "missing"
        value.update(path.encode())
        value.update(b"\0")
        value.update(target.read_bytes())
        value.update(b"\0")
    return "sha256:" + value.hexdigest()


def is_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 71
        and value.startswith("sha256:")
        and all(character in "0123456789abcdef" for character in value[7:])
    )


def verify_binding(item: Any, root: Path, label: str, *, verify_digest: bool = True) -> str:
    if not isinstance(item, dict) or set(item) not in ({"path", "digest"}, {"path", "digest", "bytes"}):
        raise RuntimeError(f"{label} contract is invalid")
    relative = item.get("path")
    if not isinstance(relative, str) or not relative:
        raise RuntimeError(f"{label} path is invalid")
    target = root / relative
    if not target.is_file() or target.is_symlink():
        raise RuntimeError(f"{label} file is missing")
    data = target.read_bytes()
    if not is_sha256(item.get("digest")):
        raise RuntimeError(f"{label} digest mismatch")
    if verify_digest and item.get("digest") != sha_bytes(data):
        raise RuntimeError(f"{label} digest mismatch")
    if "bytes" in item and item.get("bytes") != len(data):
        raise RuntimeError(f"{label} size mismatch")
    return relative


def verify_semantics(test: dict[str, Any]) -> None:
    surface = test["surface_id"]
    oracle = test.get("oracle")
    if not isinstance(oracle, dict) or oracle.get("passed") is not True:
        raise RuntimeError(f"{surface} oracle pass contract is missing")
    expected_id = f"oracle.{surface}.failure.{test['variant_profile_id']}"
    if oracle.get("id") != expected_id:
        raise RuntimeError(f"{surface} oracle identity mismatch")
    assertions = set(oracle.get("assertions", []))
    if not REQUIRED_ASSERTIONS[surface].issubset(assertions):
        raise RuntimeError(f"{surface} oracle assertion contract mismatch")
    expected = oracle.get("expected", {})
    observed = oracle.get("observed", {})
    if surface == "control.telemetry-plane-protection":
        valid = (
            expected.get("unauthorized_ingest_rejected") is True
            and expected.get("host_ingest_blocked") is True
            and expected.get("query_endpoint_blocked") is True
            and expected.get("post_failure_decision_status") == 200
            and observed.get("unauthorized_ingest_rejected") is True
            and observed.get("host_ingest_blocked") is True
            and observed.get("query_endpoint_blocked") is True
            and observed.get("post_failure_decision_status") == 200
            and isinstance(observed.get("post_failure_decision_id"), str)
        )
        label = "telemetry plane protection oracle"
    elif surface == "data.at-rest-key-lifecycle":
        valid = (
            expected.get("initial_status") == 200
            and expected.get("rotation_status") == 200
            and expected.get("restore_status") == 200
            and expected.get("key_material_exposed") is False
            and observed.get("initial_status") == 200
            and observed.get("rotation_status") == 200
            and observed.get("restore_status") == 200
            and observed.get("rotated_key_version", 0) > observed.get("initial_key_version", 0)
            and observed.get("restored_key_version") == observed.get("initial_key_version")
            and observed.get("initial_ciphertext_digest") != observed.get("rotated_ciphertext_digest")
            and observed.get("previous_key_disabled") is True
            and observed.get("key_material_exposed") is False
        )
        label = "at-rest key lifecycle oracle"
    elif surface == "data.classification-enforcement":
        expected_reason = (
            "classification_mismatch"
            if test["variant_profile_id"] == "keycloak-opa-envoy-otel"
            else "classification_default_deny"
        )
        valid = (
            expected.get("status") == 403
            and expected.get("reason") == expected_reason
            and expected.get("forged_classification") == "public"
            and expected.get("resource_classification") == "restricted"
            and observed.get("protected_status") == 403
            and observed.get("reason") == expected_reason
            and observed.get("forged_classification") == "public"
            and isinstance(observed.get("decision_id"), str)
        )
        label = "classification enforcement oracle"
    else:
        valid = (
            expected.get("unapproved_export_status") == 403
            and expected.get("unapproved_export_reason") == "egress_obligation_unsatisfied"
            and expected.get("approved_export_status") == 200
            and observed.get("unapproved_export_status") == 403
            and observed.get("unapproved_export_reason") == "egress_obligation_unsatisfied"
            and observed.get("approved_export_status") == 200
            and isinstance(observed.get("unapproved_decision_id"), str)
            and isinstance(observed.get("approved_decision_id"), str)
        )
        label = "egress obligation oracle"
    if not valid:
        raise RuntimeError(f"{label} mismatch")


def verify_report(report: dict[str, Any], root: Path = ROOT) -> dict[str, Any]:
    if report.get("tranche_id") != TRANCHE_ID or report.get("status") != "passed":
        raise RuntimeError("tranche-004 report identity mismatch")
    tests = report.get("tests")
    expected_keys = {(surface, "failure", profile) for surface in SURFACES for profile in PROFILES}
    if not isinstance(tests, list) or report.get("counts") != {"total": 8, "passed": 8, "failed": 0, "flaky": 0, "skipped": 0}:
        raise RuntimeError("tranche-004 denominator mismatch")
    observed_keys: set[tuple[str, str, str]] = set()
    artifact_paths: set[str] = set()
    oracle_ids = []
    captured_bindings: dict[str, set[str]] = {"source": set(), "harness": set()}
    for test in tests:
        key = (test.get("surface_id"), test.get("scenario"), test.get("variant_profile_id"))
        if key not in expected_keys or key in observed_keys:
            raise RuntimeError("tranche-004 cell identity mismatch")
        observed_keys.add(key)
        if any(test.get(name) != value for name, value in {"outcome": "expected", "attempts": 1, "retries": 0, "final_status": "passed", "error": None}.items()):
            raise RuntimeError("tranche-004 first-attempt contract mismatch")
        isolation = test.get("runtime_identity", {}).get("isolation", {})
        if isolation != {"compose_project": "zero-trust-definitive-lab", "external_targets": False, "synthetic_data_only": True}:
            raise RuntimeError("tranche-004 isolation contract mismatch")
        verify_semantics(test)
        oracle_ids.append(test["oracle"]["id"])
        source_bindings = test.get("source_bindings")
        harness_bindings = test.get("harness_bindings")
        if not isinstance(source_bindings, list) or not source_bindings:
            raise RuntimeError("source binding contract is missing")
        if not isinstance(harness_bindings, list) or not harness_bindings:
            raise RuntimeError("harness binding contract is missing")
        for item in source_bindings:
            verify_binding(item, root, "source binding", verify_digest=False)
        for item in harness_bindings:
            verify_binding(item, root, "harness binding", verify_digest=False)
        if not is_sha256(test.get("source_digest")):
            raise RuntimeError("source binding aggregate mismatch")
        if not is_sha256(test.get("harness_digest")):
            raise RuntimeError("harness binding aggregate mismatch")
        for kind, bindings in (("source", source_bindings), ("harness", harness_bindings)):
            captured_bindings[kind].add(
                json.dumps(
                    {"bindings": bindings, "aggregate": test.get(f"{kind}_digest")},
                    sort_keys=True,
                )
            )
        artifacts = test.get("artifacts", {})
        if set(artifacts) != {"token", "decision", "log", "trace"}:
            raise RuntimeError("tranche-004 signal artifact contract mismatch")
        component_items = test.get("runtime_identity", {}).get("components", [])
        if {item.get("contract_role") for item in component_items} != {"identity", "policy", "enforcement", "telemetry"}:
            raise RuntimeError("tranche-004 runtime identity contract mismatch")
        bound = list(artifacts.values()) + [test.get("metric_artifact")] + [item.get("identity_artifact") for item in component_items]
        for item in bound:
            relative = verify_binding(item, root, "runtime artifact")
            if relative in artifact_paths:
                raise RuntimeError("tranche-004 cross-cell artifact reuse")
            artifact_paths.add(relative)
    if observed_keys != expected_keys:
        raise RuntimeError("tranche-004 all-variant denominator mismatch")
    for kind, signatures in captured_bindings.items():
        if len(signatures) != 1:
            raise RuntimeError(f"{kind} capture binding consistency mismatch")
    return {"oracle_ids": sorted(oracle_ids), "artifact_paths": sorted(artifact_paths)}


def render_contract() -> bytes:
    report = json.loads(RESULTS.read_text(encoding="utf-8"))
    verified = verify_report(report)
    value = {
        "schema_version": 1,
        "id": "zero-trust-tranche-004-contract-v1",
        "atlas_id": "zero-trust-reference-atlas",
        "tranche_id": TRANCHE_ID,
        "status": "verified-existing-runtime-evidence",
        "verification_mode": "read-only-no-runtime-rerun",
        "runtime_rerun_performed": False,
        "counts": {"surfaces": 4, "variant_profiles": 2, "cells": 8, "oracles": len(verified["oracle_ids"])},
        "bindings": {
            "results": binding(str(RESULTS.relative_to(ROOT))),
            "bundle_manifest": binding(str(BUNDLE.relative_to(ROOT))),
            "closure_plan": binding("evidence/scenarios/closure-plan.json"),
            "verification_matrix": binding("verification.matrix.yaml"),
            "negative_fixture": binding(str(FIXTURE.relative_to(ROOT))),
        },
        "oracle_ids": verified["oracle_ids"],
        "verified_artifact_count": len(verified["artifact_paths"]),
        "completion_effect": "none",
    }
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = render_contract()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != data:
            raise RuntimeError("tranche-004 contract Evidenceがstaleです")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        temporary = OUTPUT.with_suffix(".json.tmp")
        temporary.write_bytes(data)
        os.replace(temporary, OUTPUT)
    print("tranche-004契約検証済み: surfaces=4 variants=2 cells=8 runtime-rerun=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
