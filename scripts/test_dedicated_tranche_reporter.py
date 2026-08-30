#!/usr/bin/env python3

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import report_dedicated_tranche as reporter
from atomic_evidence_reporter import AtomicEvidencePublisher


class DedicatedTrancheReporterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.staging = self.root / "staging"
        self.staging.mkdir()
        self.tranche_id = "zt-tranche-014"
        self.keys = {
            (surface, "failure", profile)
            for surface in ("pep.bypass-resistance", "pep.fail-safe", "pep.identity-context-forwarding", "pep.proxy-mediation")
            for profile in ("keycloak-opa-envoy-otel", "keycloak-openfga-envoy-otel")
        }
        self._write_valid_run()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _binding(self, relative: str, value: dict) -> dict:
        path = self.staging / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        data = (json.dumps(value, sort_keys=True) + "\n").encode()
        path.write_bytes(data)
        return {
            "path": f"evidence/scenarios/dedicated-runtime-tranches/{self.tranche_id}/{relative}",
            "digest": reporter.digest(data),
            "bytes": len(data),
        }

    def _write_valid_run(self) -> None:
        tests = []
        prefix = f"evidence/scenarios/dedicated-runtime-tranches/{self.tranche_id}/"
        for surface, scenario, profile in sorted(self.keys):
            relative = f"runtime-artifacts/{surface}/{scenario}/{profile}"
            artifacts = {
                name: self._binding(f"{relative}/{name}.json", {"name": name, "surface": surface, "profile": profile})
                for name in ("token", "decision", "log", "trace")
            }
            metric = self._binding(f"{relative}/metric.json", {"name": "metric", "surface": surface, "profile": profile})
            components = []
            for role in ("identity", "policy", "enforcement", "telemetry"):
                identity = self._binding(f"{relative}/runtime-identity-{role}.json", {"role": role, "surface": surface, "profile": profile})
                components.append({"role": role, "identity_artifact": identity})
            tests.append({
                "surface_id": surface,
                "scenario": scenario,
                "variant_profile_id": profile,
                "artifact_root": prefix + "runtime-artifacts",
                "outcome": "expected",
                "attempts": 1,
                "retries": 0,
                "final_status": "passed",
                "error": None,
                "artifacts": artifacts,
                "metric_artifact": metric,
                "runtime_identity": {"components": components},
            })
        report = {
            "schema_version": 1,
            "id": "zero-trust-dedicated-surface-scenario-runtime-tranche-v1",
            "tranche_id": self.tranche_id,
            "status": "passed",
            "retention_contract": reporter.RETENTION_CONTRACT,
            "counts": {"total": 8, "passed": 8, "failed": 0, "flaky": 0, "skipped": 0},
            "tests": tests,
        }
        (self.staging / "results.json").write_text(json.dumps(report), encoding="utf-8")

    def test_complete_tranche_is_verified(self) -> None:
        reporter.verify_tranche(self.staging, self.tranche_id, self.keys)
        self.assertTrue((self.staging / "bundle-manifest.json").is_file())

    def test_missing_cell_is_rejected(self) -> None:
        report = json.loads((self.staging / "results.json").read_text(encoding="utf-8"))
        report["tests"].pop()
        (self.staging / "results.json").write_text(json.dumps(report), encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "全cell"):
            reporter.verify_tranche(self.staging, self.tranche_id, self.keys)

    def test_missing_metric_is_rejected(self) -> None:
        report = json.loads((self.staging / "results.json").read_text(encoding="utf-8"))
        report["tests"][0].pop("metric_artifact")
        (self.staging / "results.json").write_text(json.dumps(report), encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "Metric"):
            reporter.verify_tranche(self.staging, self.tranche_id, self.keys)

    def test_failed_publication_retains_prior_bundle(self) -> None:
        final = self.root / "published"
        final.mkdir()
        (final / "sentinel.json").write_text("prior-success", encoding="utf-8")
        publisher = AtomicEvidencePublisher(final)
        with self.assertRaises(RuntimeError):
            publisher.publish(lambda staging: (staging / "partial.json").write_text("partial"), lambda _staging: (_ for _ in ()).throw(RuntimeError("fail")))
        self.assertEqual("prior-success", (final / "sentinel.json").read_text(encoding="utf-8"))
        self.assertFalse((final / "partial.json").exists())


if __name__ == "__main__":
    unittest.main()
