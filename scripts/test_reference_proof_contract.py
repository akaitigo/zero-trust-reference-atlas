#!/usr/bin/env python3
"""Scenario gap Closure predicateの正例とfail-closed変異を検証する。"""

from __future__ import annotations

import copy
import importlib.util
import tempfile
import unittest
from collections import Counter
from pathlib import Path


SCRIPT = Path(__file__).with_name("generate_reference_proofs.py")
SPEC = importlib.util.spec_from_file_location("generate_reference_proofs", SCRIPT)
assert SPEC and SPEC.loader
proofs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proofs)


class ScenarioClosureContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.previous_root = proofs.ROOT
        proofs.ROOT = Path(self.temporary.name)
        self.item = {"id": "surface.example"}
        self.scenario = "failure"
        self.profile = {
            "id": "idp-pdp-pep-otel",
            "components": {"identity": "idp", "policy": "pdp", "enforcement": "pep", "telemetry": "otel"},
        }
        self.manifest = {
            "components": [
                {"id": "idp", "role": "identity", "version": "1", "path": "components/idp"},
                {"id": "pdp", "role": "policy", "version": "2", "path": "components/pdp"},
                {"id": "pep", "role": "enforcement", "version": "3", "path": "components/pep"},
                {"id": "otel", "role": "telemetry", "version": "4", "path": "components/otel"},
            ],
            "scenario_gap_closure": {
                "artifact_root": "runtime-artifacts",
                "required_runtime_roles": ["identity", "policy", "enforcement", "telemetry"],
                "required_artifacts": ["token", "decision", "log", "trace"],
                "execution_contract": {"outcome": "expected", "attempts": 1, "retries": 0, "final_status": "passed", "error": None},
            },
        }
        self._write("src/surface.go", b"surface source")
        self._write("harness/scenario.go", b"scenario harness")
        artifact_root = f"runtime-artifacts/{self.item['id']}/{self.scenario}/{self.profile['id']}"
        artifacts = {}
        for name in self.manifest["scenario_gap_closure"]["required_artifacts"]:
            path = f"{artifact_root}/{name}.json"
            data = (name + " artifact").encode()
            self._write(path, data)
            artifacts[name] = {"path": path, "digest": proofs.digest(data), "bytes": len(data)}
        source_bindings = [{"path": "src/surface.go", "digest": proofs.digest(b"surface source")}]
        harness_bindings = [{"path": "harness/scenario.go", "digest": proofs.digest(b"scenario harness")}]
        runtime_components = []
        for role, component_id, version in [("identity", "idp", "1"), ("policy", "pdp", "2"), ("enforcement", "pep", "3"), ("telemetry", "otel", "4")]:
            path = f"{artifact_root}/runtime-identity-{role}.json"
            data = (role + " runtime identity").encode()
            self._write(path, data)
            identity_artifact = {"path": path, "digest": proofs.digest(data), "bytes": len(data)}
            runtime_components.append(
                {
                    "role": role,
                    "id": component_id,
                    "version": version,
                    "runtime_id": component_id + "-runtime",
                    "runtime_digest": identity_artifact["digest"],
                    "identity_artifact": identity_artifact,
                }
            )
        self.record = {
            "surface_id": self.item["id"],
            "scenario": self.scenario,
            "variant_profile_id": self.profile["id"],
            "outcome": "expected",
            "attempts": 1,
            "retries": 0,
            "final_status": "passed",
            "error": None,
            "source_bindings": source_bindings,
            "source_digest": proofs.combined_binding_digest(source_bindings),
            "harness_bindings": harness_bindings,
            "harness_digest": proofs.combined_binding_digest(harness_bindings),
            "runtime_identity": {
                "run_id": "run-1",
                "profile": "isolated-container",
                "generated_at": "2026-08-28T00:00:00Z",
                "isolation": {"external_targets": False},
                "components": runtime_components,
            },
            "oracle": {"id": "oracle-1", "expected": {"status": 403}, "observed": {"status": 403}, "assertions": ["fail-closed"], "passed": True},
            "artifacts": artifacts,
        }

    def tearDown(self) -> None:
        proofs.ROOT = self.previous_root
        self.temporary.cleanup()

    def _write(self, relative: str, data: bytes) -> None:
        path = proofs.ROOT / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def evaluate(self, record: dict, counts: Counter[str] | None = None) -> dict:
        paths = [artifact["path"] for artifact in record["artifacts"].values()]
        paths.extend(component["identity_artifact"]["path"] for component in record["runtime_identity"]["components"])
        return proofs.evaluate_dedicated_record(
            record,
            self.item,
            self.scenario,
            self.profile,
            self.manifest,
            counts or Counter(paths),
        )

    def test_exact_dedicated_record_closes_variant_cell(self) -> None:
        result = self.evaluate(self.record)
        self.assertEqual("closed-by-dedicated-runtime", result["status"])
        self.assertTrue(all(result["closure_requirements"].values()))

    def test_retry_fails_closed(self) -> None:
        self.record["retries"] = 1
        result = self.evaluate(self.record)
        self.assertEqual("gap", result["status"])
        self.assertFalse(result["closure_requirements"]["retry_zero_first_attempt_pass"])

    def test_shared_artifact_metadata_fails_closed(self) -> None:
        counts = Counter({artifact["path"]: 2 for artifact in self.record["artifacts"].values()})
        result = self.evaluate(self.record, counts)
        self.assertEqual("gap", result["status"])
        self.assertFalse(result["closure_requirements"]["artifact_paths_unique"])

    def test_missing_runtime_role_fails_closed(self) -> None:
        self.record["runtime_identity"]["components"].pop()
        result = self.evaluate(self.record)
        self.assertEqual("gap", result["status"])
        self.assertFalse(result["closure_requirements"]["all_required_runtime_roles"])

    def test_published_binding_digests_remain_valid_when_workspace_source_changes(self) -> None:
        (proofs.ROOT / "src/surface.go").write_bytes(b"surface source changed after published run")
        (proofs.ROOT / "harness/scenario.go").write_bytes(b"scenario harness changed after published run")
        result = self.evaluate(self.record)
        self.assertEqual("closed-by-dedicated-runtime", result["status"])
        self.assertTrue(result["closure_requirements"]["source_digest_verified"])
        self.assertTrue(result["closure_requirements"]["harness_digest_verified"])

    def test_per_cell_captured_binding_tamper_is_rejected(self) -> None:
        peer = copy.deepcopy(self.record)
        peer["source_bindings"][0]["digest"] = proofs.digest(b"different captured source")
        with self.assertRaisesRegex(RuntimeError, "source capture binding.*cell"):
            proofs.verify_captured_binding_cohesion({"tests": [self.record, peer]}, "test report")

    def test_per_cell_captured_aggregate_tamper_is_rejected(self) -> None:
        peer = copy.deepcopy(self.record)
        peer["harness_digest"] = proofs.digest(b"different captured aggregate")
        with self.assertRaisesRegex(RuntimeError, "harness capture binding.*cell"):
            proofs.verify_captured_binding_cohesion({"tests": [self.record, peer]}, "test report")


if __name__ == "__main__":
    unittest.main()
