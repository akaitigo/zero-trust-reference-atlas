#!/usr/bin/env python3
"""専用Zero Trust Runtime trancheを検証し、原子的な部分bundleとして公開する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

from atomic_evidence_reporter import AtomicEvidencePublisher


ROOT = Path(__file__).resolve().parents[1]
TRANCHE_ROOT = ROOT / "evidence/scenarios/dedicated-runtime-tranches"
RETENTION_CONTRACT = {
    "publish_on": "complete-tranche-passed",
    "failed_run": "retain-prior-success",
    "swap": "staged-directory-rename-with-rollback",
}


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def expected_keys(tranche_id: str) -> set[tuple[str, str, str]]:
    plan = json.loads((ROOT / "evidence/scenarios/closure-plan.json").read_text(encoding="utf-8"))
    tranche = next((item for item in plan["tranches"] if item["id"] == tranche_id), None)
    if tranche is None:
        raise RuntimeError(f"Closure Planにtrancheがありません: {tranche_id}")
    rows = {item["id"]: item for item in plan["rows"]}
    result = set()
    for row_id in tranche["row_ids"]:
        row = rows.get(row_id)
        if row is None:
            raise RuntimeError(f"Closure Plan tranche rowがありません: {row_id}")
        for profile_id in row["variant_profile_ids"]:
            result.add((row["behavior_id"], row["scenario"], profile_id))
    return result


def artifact_path(staging: Path, artifact: Any, prefix: str) -> Path:
    if not isinstance(artifact, dict) or set(artifact) != {"path", "digest", "bytes"}:
        raise RuntimeError("Tranche Runtime Artifact bindingが不正です")
    canonical = artifact.get("path")
    if not isinstance(canonical, str) or not canonical.startswith(prefix):
        raise RuntimeError(f"Tranche Runtime Artifactがbundle外を参照しています: {canonical}")
    relative = canonical[len(prefix):]
    target = staging / relative
    if not target.is_file() or target.is_symlink():
        raise RuntimeError(f"Tranche Runtime Artifactがstagingにありません: {canonical}")
    data = target.read_bytes()
    if artifact.get("digest") != digest(data) or artifact.get("bytes") != len(data) or not data:
        raise RuntimeError(f"Tranche Runtime Artifact digest/sizeが不正です: {canonical}")
    return target


def verify_tranche(staging: Path, tranche_id: str, keys: set[tuple[str, str, str]]) -> None:
    report_path = staging / "results.json"
    if not report_path.is_file() or report_path.is_symlink():
        raise RuntimeError("Tranche Runtime results.jsonがありません")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if (
        report.get("schema_version") != 1
        or report.get("id") != "zero-trust-dedicated-surface-scenario-runtime-tranche-v1"
        or report.get("tranche_id") != tranche_id
        or report.get("status") != "passed"
        or report.get("retention_contract") != RETENTION_CONTRACT
    ):
        raise RuntimeError("Tranche Runtime report identityまたはretention contractが不正です")
    tests = report.get("tests")
    counts = report.get("counts")
    expected_counts = {"total": len(keys), "passed": len(keys), "failed": 0, "flaky": 0, "skipped": 0}
    if not isinstance(tests, list) or counts != expected_counts or len(tests) != len(keys):
        raise RuntimeError("Tranche Runtime runが全cell first-attempt passではありません")
    prefix = f"evidence/scenarios/dedicated-runtime-tranches/{tranche_id}/"
    artifact_root = prefix + "runtime-artifacts"
    observed: set[tuple[str, str, str]] = set()
    paths: set[str] = set()
    for test in tests:
        key = (test.get("surface_id"), test.get("scenario"), test.get("variant_profile_id"))
        if key in observed:
            raise RuntimeError(f"Tranche Runtime rowが重複しています: {key}")
        observed.add(key)
        if test.get("artifact_root") != artifact_root:
            raise RuntimeError(f"Tranche Runtime artifact rootが不正です: {key}")
        execution = {"outcome": "expected", "attempts": 1, "retries": 0, "final_status": "passed", "error": None}
        if any(test.get(name) != value for name, value in execution.items()):
            raise RuntimeError(f"Tranche Runtime rowがretry 0の成功ではありません: {key}")
        artifacts = test.get("artifacts")
        if not isinstance(artifacts, dict) or set(artifacts) != {"token", "decision", "log", "trace"}:
            raise RuntimeError(f"Tranche Runtime rowの4 Artifactが揃いません: {key}")
        metric_artifact = test.get("metric_artifact")
        if not isinstance(metric_artifact, dict):
            raise RuntimeError(f"Tranche Runtime rowの専用Metric Artifactがありません: {key}")
        components = test.get("runtime_identity", {}).get("components", [])
        contract_roles = {
            item.get("contract_role", item.get("role"))
            for item in components
            if isinstance(item, dict)
        }
        if not isinstance(components, list) or contract_roles != {"identity", "policy", "enforcement", "telemetry"}:
            raise RuntimeError(f"Tranche Runtime rowのcomponent identityが揃いません: {key}")
        for artifact in list(artifacts.values()) + [metric_artifact] + [item.get("identity_artifact") for item in components]:
            artifact_path(staging, artifact, prefix)
            canonical = artifact["path"]
            if canonical in paths:
                raise RuntimeError(f"Tranche Runtime Artifactが複数cellで共有されています: {canonical}")
            paths.add(canonical)
    if observed != keys:
        raise RuntimeError(f"Tranche Runtime denominatorが一致しません: missing={len(keys-observed)} extra={len(observed-keys)}")
    write_bundle_manifest(staging, tranche_id)
    verify_bundle_manifest(staging, tranche_id)


def write_bundle_manifest(staging: Path, tranche_id: str) -> None:
    files = []
    for path in sorted(staging.rglob("*")):
        if path.is_symlink():
            raise RuntimeError(f"Tranche Evidence bundleにsymlinkは使用できません: {path}")
        if path.is_file() and path.name != "bundle-manifest.json":
            data = path.read_bytes()
            files.append({"path": str(path.relative_to(staging)), "digest": digest(data), "bytes": len(data)})
    value = {
        "schema_version": 1,
        "id": "zero-trust-dedicated-runtime-tranche-bundle-v1",
        "tranche_id": tranche_id,
        "retention_contract": RETENTION_CONTRACT,
        "files": files,
    }
    (staging / "bundle-manifest.json").write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def verify_bundle_manifest(staging: Path, tranche_id: str) -> None:
    manifest = json.loads((staging / "bundle-manifest.json").read_text(encoding="utf-8"))
    if manifest.get("tranche_id") != tranche_id:
        raise RuntimeError("Tranche bundle manifest IDが一致しません")
    indexed = {item["path"]: item for item in manifest.get("files", [])}
    actual = {str(path.relative_to(staging)): path for path in staging.rglob("*") if path.is_file() and path.name != "bundle-manifest.json"}
    if set(indexed) != set(actual):
        raise RuntimeError("Tranche bundle manifestとfile setが一致しません")
    for relative, path in actual.items():
        data = path.read_bytes()
        if indexed[relative] != {"path": relative, "digest": digest(data), "bytes": len(data)}:
            raise RuntimeError(f"Tranche bundle manifestがstaleです: {relative}")


def copy_run_input(source: Path, staging: Path) -> None:
    if not source.is_dir():
        raise RuntimeError(f"Tranche run input directoryがありません: {source}")
    for path in source.rglob("*"):
        if path.is_symlink():
            raise RuntimeError(f"Tranche run inputにsymlinkは使用できません: {path}")
    for child in source.iterdir():
        destination = staging / child.name
        if child.is_dir():
            shutil.copytree(child, destination)
        else:
            shutil.copy2(child, destination)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tranche-id", required=True)
    parser.add_argument("--run-input", required=True, type=Path)
    args = parser.parse_args()
    final_root = TRANCHE_ROOT / args.tranche_id
    publisher = AtomicEvidencePublisher(final_root)
    keys = expected_keys(args.tranche_id)
    publisher.publish(
        lambda staging: copy_run_input(args.run_input.resolve(), staging),
        lambda staging: verify_tranche(staging, args.tranche_id, keys),
    )
    print(f"専用Runtime tranche Evidenceを原子的に公開しました: {final_root.relative_to(ROOT)} cells={len(keys)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
