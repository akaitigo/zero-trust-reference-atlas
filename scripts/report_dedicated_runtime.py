#!/usr/bin/env python3
"""専用Zero Trust Runtime runを検証し、Evidence bundleとして原子的に公開する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import yaml

from atomic_evidence_reporter import AtomicEvidencePublisher


ROOT = Path(__file__).resolve().parents[1]
FINAL_ROOT = ROOT / "evidence/scenarios/dedicated-runtime"
CANONICAL_PREFIX = "evidence/scenarios/dedicated-runtime/"
RETENTION_CONTRACT = {
    "publish_on": "full-run-passed",
    "failed_run": "retain-prior-success",
    "swap": "staged-directory-rename-with-rollback",
}


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def artifact_path(staging: Path, artifact: Any) -> Path:
    if not isinstance(artifact, dict) or set(artifact) != {"path", "digest", "bytes"}:
        raise RuntimeError("専用Runtime Artifact bindingが不正です")
    canonical = artifact.get("path")
    if not isinstance(canonical, str) or not canonical.startswith(CANONICAL_PREFIX):
        raise RuntimeError(f"専用Runtime Artifactがbundle外を参照しています: {canonical}")
    relative = canonical[len(CANONICAL_PREFIX):]
    target = staging / relative
    if not target.is_file() or target.is_symlink():
        raise RuntimeError(f"専用Runtime Artifactがstagingにありません: {canonical}")
    data = target.read_bytes()
    if artifact.get("digest") != digest(data) or artifact.get("bytes") != len(data) or not data:
        raise RuntimeError(f"専用Runtime Artifact digest/sizeが不正です: {canonical}")
    return target


def declared_runtime_keys() -> set[tuple[str, str, str]]:
    manifest = yaml.safe_load((ROOT / "integration/reference-system.yaml").read_text(encoding="utf-8"))
    inventory = yaml.safe_load((ROOT / "inventory/definitive-v2.yaml").read_text(encoding="utf-8"))
    return {
        (item["id"], scenario, profile["id"])
        for item in inventory["items"]
        for scenario in manifest["scenario_order"]
        for profile in manifest["scenario_gap_closure"]["variant_profiles"]
    }


def verify_full_run(staging: Path, expected_keys: set[tuple[str, str, str]]) -> None:
    report_path = staging / "results.json"
    if not report_path.is_file() or report_path.is_symlink():
        raise RuntimeError("専用Runtime results.jsonがありません")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report.get("schema_version") != 1 or report.get("id") != "zero-trust-dedicated-surface-scenario-runtime-v1":
        raise RuntimeError("専用Runtime report identityが不正です")
    if report.get("status") != "passed" or report.get("retention_contract") != RETENTION_CONTRACT:
        raise RuntimeError("full-run passまたはEvidence retention contractを満たしません")
    tests = report.get("tests")
    counts = report.get("counts")
    if not isinstance(tests, list) or not tests or not isinstance(counts, dict):
        raise RuntimeError("専用Runtime reportのtests/countsが不正です")
    expected_counts = {
        "total": len(tests),
        "passed": len(tests),
        "failed": 0,
        "flaky": 0,
        "skipped": 0,
    }
    if counts != expected_counts:
        raise RuntimeError("専用Runtime runが全件first-attempt passではありません")
    keys: set[tuple[str, str, str]] = set()
    bound_artifacts: set[str] = set()
    for test in tests:
        key = (test.get("surface_id"), test.get("scenario"), test.get("variant_profile_id"))
        if not all(isinstance(value, str) and value for value in key) or key in keys:
            raise RuntimeError(f"専用Runtime row identityが欠落または重複しています: {key}")
        keys.add(key)
        execution = {"outcome": "expected", "attempts": 1, "retries": 0, "final_status": "passed", "error": None}
        if any(test.get(name) != value for name, value in execution.items()):
            raise RuntimeError(f"専用Runtime rowがretry 0の成功ではありません: {key}")
        artifacts = test.get("artifacts")
        if not isinstance(artifacts, dict) or set(artifacts) != {"token", "decision", "log", "trace"}:
            raise RuntimeError(f"専用Runtime rowの4 Artifactが揃いません: {key}")
        identities = test.get("runtime_identity", {}).get("components", [])
        if not isinstance(identities, list) or {item.get("role") for item in identities if isinstance(item, dict)} != {"identity", "policy", "enforcement", "telemetry"}:
            raise RuntimeError(f"専用Runtime rowのcomponent identityが揃いません: {key}")
        bindings = list(artifacts.values()) + [item.get("identity_artifact") for item in identities]
        for artifact in bindings:
            target = artifact_path(staging, artifact)
            canonical = artifact["path"]
            if canonical in bound_artifacts:
                raise RuntimeError(f"専用Runtime Artifactが複数row/componentで共有されています: {canonical}")
            bound_artifacts.add(canonical)
            if target == report_path:
                raise RuntimeError("results.jsonをRuntime Artifactとして流用できません")
    if keys != expected_keys:
        missing = len(expected_keys - keys)
        extra = len(keys - expected_keys)
        raise RuntimeError(f"専用Runtime full-run denominatorが一致しません: missing={missing} extra={extra}")
    write_bundle_manifest(staging)
    verify_bundle_manifest(staging)


def write_bundle_manifest(staging: Path) -> None:
    files = []
    for path in sorted(staging.rglob("*")):
        if path.is_symlink():
            raise RuntimeError(f"Evidence bundleにsymlinkは使用できません: {path}")
        if path.is_file() and path.name != "bundle-manifest.json":
            data = path.read_bytes()
            files.append({"path": str(path.relative_to(staging)), "digest": digest(data), "bytes": len(data)})
    value = {
        "schema_version": 1,
        "id": "zero-trust-dedicated-runtime-bundle-v1",
        "retention_contract": RETENTION_CONTRACT,
        "files": files,
    }
    (staging / "bundle-manifest.json").write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def verify_bundle_manifest(staging: Path) -> None:
    manifest = json.loads((staging / "bundle-manifest.json").read_text(encoding="utf-8"))
    indexed = {item["path"]: item for item in manifest.get("files", [])}
    actual = {
        str(path.relative_to(staging)): path
        for path in staging.rglob("*")
        if path.is_file() and path.name != "bundle-manifest.json"
    }
    if set(indexed) != set(actual):
        raise RuntimeError("Evidence bundle manifestとstaging file setが一致しません")
    for relative, path in actual.items():
        data = path.read_bytes()
        if indexed[relative] != {"path": relative, "digest": digest(data), "bytes": len(data)}:
            raise RuntimeError(f"Evidence bundle manifestがstaleです: {relative}")


def copy_run_input(source: Path, staging: Path) -> None:
    if not source.is_dir():
        raise RuntimeError(f"Run input directoryがありません: {source}")
    nested_symlinks = [path for path in source.rglob("*") if path.is_symlink()]
    if nested_symlinks:
        raise RuntimeError(f"Run inputにsymlinkは使用できません: {nested_symlinks[0]}")
    for child in source.iterdir():
        destination = staging / child.name
        if child.is_symlink():
            raise RuntimeError(f"Run inputにsymlinkは使用できません: {child}")
        if child.is_dir():
            shutil.copytree(child, destination)
        else:
            shutil.copy2(child, destination)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-input", required=True, type=Path)
    args = parser.parse_args()
    publisher = AtomicEvidencePublisher(FINAL_ROOT)
    expected_keys = declared_runtime_keys()
    publisher.publish(
        lambda staging: copy_run_input(args.run_input.resolve(), staging),
        lambda staging: verify_full_run(staging, expected_keys),
    )
    print(f"専用Runtime Evidenceを原子的に公開しました: {FINAL_ROOT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
