#!/usr/bin/env python3
"""原子的Evidence Reporterの失敗保持・rollback・世代分離を検証する。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from atomic_evidence_reporter import AtomicEvidencePublisher
from report_dedicated_runtime import CANONICAL_PREFIX, RETENTION_CONTRACT, digest, verify_full_run


class AtomicEvidenceReporterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.parent = Path(self.temporary.name) / "evidence/scenarios"
        self.final = self.parent / "dedicated-runtime"
        self.final.mkdir(parents=True)
        (self.final / "results.json").write_text('{"generation":"previous-success"}\n', encoding="utf-8")
        (self.final / "runtime-artifacts").mkdir()
        (self.final / "runtime-artifacts/previous-only.txt").write_text("previous", encoding="utf-8")
        self.publisher = AtomicEvidencePublisher(self.final)
        self.expected_keys = {("surface.example", "failure", "idp-pdp-pep-otel")}
        self.verify = lambda staging: verify_full_run(staging, self.expected_keys)
        self.previous = self.snapshot()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def snapshot(self) -> dict[str, bytes]:
        return {
            str(path.relative_to(self.final)): path.read_bytes()
            for path in self.final.rglob("*")
            if path.is_file()
        }

    def build_passed(self, staging: Path) -> None:
        artifact_root = staging / "runtime-artifacts/surface.example/failure/idp-pdp-pep-otel"
        artifact_root.mkdir(parents=True)
        artifacts = {}
        for name in ["token", "decision", "log", "trace"]:
            path = artifact_root / f"{name}.json"
            data = f"new {name}".encode()
            path.write_bytes(data)
            relative = str(path.relative_to(staging))
            artifacts[name] = {"path": CANONICAL_PREFIX + relative, "digest": digest(data), "bytes": len(data)}
        components = []
        for role in ["identity", "policy", "enforcement", "telemetry"]:
            path = artifact_root / f"runtime-identity-{role}.json"
            data = f"new {role} identity".encode()
            path.write_bytes(data)
            relative = str(path.relative_to(staging))
            components.append(
                {
                    "role": role,
                    "id": role + "-component",
                    "version": "1",
                    "runtime_id": role + "-runtime",
                    "runtime_digest": digest(data),
                    "identity_artifact": {"path": CANONICAL_PREFIX + relative, "digest": digest(data), "bytes": len(data)},
                }
            )
        report = {
            "schema_version": 1,
            "id": "zero-trust-dedicated-surface-scenario-runtime-v1",
            "status": "passed",
            "retention_contract": RETENTION_CONTRACT,
            "counts": {"total": 1, "passed": 1, "failed": 0, "flaky": 0, "skipped": 0},
            "tests": [
                {
                    "surface_id": "surface.example",
                    "scenario": "failure",
                    "variant_profile_id": "idp-pdp-pep-otel",
                    "outcome": "expected",
                    "attempts": 1,
                    "retries": 0,
                    "final_status": "passed",
                    "error": None,
                    "runtime_identity": {"components": components},
                    "artifacts": artifacts,
                }
            ],
        }
        (staging / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    def assert_previous_retained(self) -> None:
        self.assertEqual(self.previous, self.snapshot())
        self.assertFalse(any(path.name.startswith(".dedicated-runtime-") for path in self.parent.iterdir()))

    def test_success_swaps_whole_generation_without_mixing(self) -> None:
        self.publisher.publish(self.build_passed, self.verify)
        current = self.snapshot()
        self.assertIn("bundle-manifest.json", current)
        self.assertNotIn("runtime-artifacts/previous-only.txt", current)
        self.assertIn("runtime-artifacts/surface.example/failure/idp-pdp-pep-otel/token.json", current)
        self.assertFalse(any(path.name.startswith(".dedicated-runtime-") for path in self.parent.iterdir()))

    def test_failed_run_cannot_erase_previous_success(self) -> None:
        def failed(staging: Path) -> None:
            self.build_passed(staging)
            report = json.loads((staging / "results.json").read_text(encoding="utf-8"))
            report["status"] = "failed"
            report["counts"].update({"passed": 0, "failed": 1})
            (staging / "results.json").write_text(json.dumps(report) + "\n", encoding="utf-8")

        with self.assertRaises(RuntimeError):
            self.publisher.publish(failed, self.verify)
        self.assert_previous_retained()

    def test_partial_successful_run_cannot_replace_previous_success(self) -> None:
        expected = self.expected_keys | {("surface.second", "failure", "idp-pdp-pep-otel")}
        with self.assertRaises(RuntimeError):
            self.publisher.publish(self.build_passed, lambda staging: verify_full_run(staging, expected))
        self.assert_previous_retained()

    def test_partial_artifact_set_cannot_publish_or_mix(self) -> None:
        def partial(staging: Path) -> None:
            self.build_passed(staging)
            trace = next(staging.rglob("trace.json"))
            trace.unlink()

        with self.assertRaises(RuntimeError):
            self.publisher.publish(partial, self.verify)
        self.assert_previous_retained()

    def test_swap_failure_after_backup_rolls_back(self) -> None:
        def failpoint(phase: str) -> None:
            if phase == "after_backup":
                raise OSError("injected swap failure")

        with self.assertRaises(OSError):
            self.publisher.publish(self.build_passed, self.verify, failpoint)
        self.assert_previous_retained()

    def test_failure_after_new_publish_rolls_back(self) -> None:
        def failpoint(phase: str) -> None:
            if phase == "after_publish":
                raise OSError("injected post-publish failure")

        with self.assertRaises(OSError):
            self.publisher.publish(self.build_passed, self.verify, failpoint)
        self.assert_previous_retained()


if __name__ == "__main__":
    unittest.main()
