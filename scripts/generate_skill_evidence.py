#!/usr/bin/env python3
"""Router Skill evalを再現可能なArtifactとEvidence Recordへ固定する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

FIXED_TIME = "2026-08-28T00:00:00+09:00"


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def file_digest(path: Path) -> str:
    return digest(path.read_bytes())


def encoded(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


def write_or_check(path: Path, value: bytes, check: bool) -> None:
    if check:
        if path.read_bytes() != value:
            raise RuntimeError(f"Evidence {path}は現在のSkill/Harnessと一致しません")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(value)
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    router_dir = root / ".agents/skills/zero-trust-router/scripts"
    sys.path.insert(0, str(router_dir))
    from route import route  # pylint: disable=import-outside-toplevel

    suite = json.loads((root / "evals/cases.json").read_text(encoding="utf-8"))
    results = []
    passed = 0
    for case in suite["cases"]:
        actual = route(case["input"], **case.get("options", {}))
        selected = {key: actual.get(key) for key in case["expected"]}
        ok = selected == case["expected"]
        passed += int(ok)
        results.append({"id": case["id"], "passed": ok, "expected": case["expected"], "actual": selected})
    rate = passed / len(results)
    artifact = {
        "schema_version": 1,
        "suite": "zero-trust-router",
        "isolation": "local deterministic route function; no network or external actions",
        "passed": passed,
        "total": len(results),
        "pass_rate": rate,
        "minimum_pass_rate": suite["minimum_pass_rate"],
        "cases": results,
        "verdict": "pass" if rate >= suite["minimum_pass_rate"] else "fail",
    }
    artifact_data = encoded(artifact)
    artifact_path = root / "evidence/generated/skill-eval.json"
    write_or_check(artifact_path, artifact_data, args.check)

    harness_paths = [
        ".agents/skills/zero-trust-router/SKILL.md",
        ".agents/skills/zero-trust-router/agents/openai.yaml",
        ".agents/skills/zero-trust-router/scripts/route.py",
        ".agents/skills/zero-trust-router/scripts/eval_skill.py",
        "evals/cases.json",
        "scripts/generate_skill_evidence.py",
    ]
    harness = {
        "schema_version": 1,
        "files": [
            {"path": relative, "digest": file_digest(root / relative)}
            for relative in harness_paths
        ],
    }
    harness_data = encoded(harness)
    harness_path = root / "evidence/harnesses/skill-eval-manifest.json"
    write_or_check(harness_path, harness_data, args.check)
    record = {
        "schema_version": 1,
        "id": "evidence.skill-eval",
        "atlas_id": "zero-trust-reference-atlas",
        "claim_ids": ["claim.skill.routing", "claim.skill.safety-boundary", "claim.telemetry.evidence-integrity"],
        "kind": "skill-eval",
        "producer": "zero-trust-router-eval v0.1.0",
        "command": "python3 scripts/generate_skill_evidence.py",
        "created_at": FIXED_TIME,
        "environment": {
            "profile": "local",
            "manifest_digest": file_digest(root / "environments/local.json"),
        },
        "source_digest": file_digest(root / "sources.lock.yaml"),
        "harness_digest": digest(harness_data),
        "harness_path": "evidence/harnesses/skill-eval-manifest.json",
        "artifact": {
            "uri": "evidence/generated/skill-eval.json",
            "digest": digest(artifact_data),
            "media_type": "application/json",
            "size_bytes": len(artifact_data),
        },
        "verdict": artifact["verdict"],
        "retention": "git",
    }
    write_or_check(root / "evidence/records/skill-eval.evidence.json", encoded(record), args.check)
    print(f"検証済み: skill-eval ({passed}/{len(results)})")
    return 0 if record["verdict"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
