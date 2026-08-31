#!/usr/bin/env python3
"""Evidence Dependency Graphの変更・漏れ・退避・構造縮小をnegative fixtureで拒否する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = ROOT / "fixtures/evidence-dependency"


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_digest(value: Any) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return sha(data)


def aggregate_members(root: Path, members: list[str]) -> str:
    return canonical_digest(
        [{"path": path, "digest": sha((root / path).read_bytes())} for path in sorted(members)]
    )


def load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def output_for_path(graph: dict[str, Any], path: str) -> dict[str, Any]:
    return next(item for item in graph["outputs"] if item["path"] == path)


def remove_output(graph: dict[str, Any], output: dict[str, Any]) -> None:
    graph["outputs"] = [item for item in graph["outputs"] if item["id"] != output["id"]]
    graph["required_outputs"] = [path for path in graph["required_outputs"] if path != output["path"]]
    for item in graph["outputs"]:
        item["depends_on"] = [dependency for dependency in item["depends_on"] if dependency != output["id"]]
    for run in graph["runs"]:
        run["output_ids"] = [item for item in run["output_ids"] if item != output["id"]]


class EvidenceDependencyNegativeTest(unittest.TestCase):
    atlas_bin: Path
    core_dir: Path

    def copy_repository(self, destination: Path) -> None:
        tracked = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            text=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        ).stdout.split(b"\0")
        destination.mkdir(parents=True, exist_ok=True)
        for raw in sorted({item for item in tracked if item}):
            relative = Path(raw.decode("utf-8"))
            source = ROOT / relative
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_symlink():
                target.symlink_to(os.readlink(source))
            else:
                shutil.copy2(source, target)

    def mutate(self, root: Path, mutation: str) -> None:
        graph_path = root / "evidence/dependency-graph.json"
        graph = load(graph_path)
        if mutation == "input-change-digest-only":
            input_node = next(item for item in graph["inputs"] if item["id"] == "source.policy-model")
            member = root / input_node["members"][0]
            member.write_bytes(member.read_bytes() + b"\n// negative fixture input change\n")
            new_digest = aggregate_members(root, input_node["members"])
            input_node["current_digest"] = new_digest
            input_node["observed_at"] = "2030-01-01T00:00:00Z"
            graph["status"] = "current"
            for output in graph["outputs"]:
                output["status"] = "current"
            for run in graph["runs"]:
                for binding in run["input_bindings"]:
                    if binding["input_id"] == input_node["id"]:
                        binding["digest"] = new_digest
        elif mutation == "output-omission":
            proof = next(item for item in graph["outputs"] if item["path"].endswith(".proof.json"))
            remove_output(graph, proof)
        elif mutation == "output-relocation":
            output = output_for_path(graph, "evidence/generated/normal.json")
            source = root / output["path"]
            destination = root / "evidence/retired/normal.json"
            destination.parent.mkdir(parents=True, exist_ok=True)
            source.rename(destination)
            graph["required_outputs"] = [
                "evidence/retired/normal.json" if path == output["path"] else path
                for path in graph["required_outputs"]
            ]
            output["path"] = "evidence/retired/normal.json"
            output["digest"] = sha(destination.read_bytes())
        elif mutation == "proof-structure-shrink":
            index_path = root / "evidence/scenarios/index.json"
            index = load(index_path)
            index["denominator"] = "structure was narrowed after rerun"
            write(index_path, index)
            index_output = output_for_path(graph, "evidence/scenarios/index.json")
            index_output["digest"] = sha(index_path.read_bytes())
        elif mutation == "closure-plan-shrink":
            plan_path = root / "evidence/scenarios/closure-plan.json"
            plan = load(plan_path)
            plan["scope"] = "structure was narrowed after rerun"
            write(plan_path, plan)
            output_for_path(graph, "evidence/scenarios/closure-plan.json")["digest"] = sha(plan_path.read_bytes())
        elif mutation == "profile-threshold-shrink":
            atlas_path = root / "atlas.yaml"
            text = atlas_path.read_text(encoding="utf-8")
            atlas_path.write_text(text.replace("required_profiles: [local, container]", "required_profiles: [local]"), encoding="utf-8")
        elif mutation == "rerun-ledger-digest-mismatch":
            ledger_path = root / "evidence/rerun-ledger.json"
            ledger = load(ledger_path)
            run = next(item for item in ledger["runs"] if item["id"] == "run.container-integration")
            run["output_bindings"][0]["digest"] = "sha256:" + "0" * 64
            write(ledger_path, ledger)
        elif mutation == "input-contract-shrink":
            script_path = root / "scripts/generate_evidence_dependency.py"
            text = script_path.read_text(encoding="utf-8")
            script_path.write_text(
                text.replace('            "scripts/verify_surface_inventory_gap.py",\n', ""),
                encoding="utf-8",
            )
        else:
            self.fail(f"未知のmutationです: {mutation}")
        write(graph_path, graph)

    def verify_core(self, root: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.atlas_bin), "audit", str(root), "--gate", "evidence-dependency"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )

    def verify_core_unit(self, test_name: str) -> subprocess.CompletedProcess[str]:
        environment = dict(os.environ)
        environment["GOCACHE"] = str(ROOT / ".cache/go-build")
        return subprocess.run(
            ["go", "-C", str(self.core_dir), "test", "./internal/validate", "-run", f"^{test_name}$", "-count=1"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            env=environment,
        )

    def verify_subject(self, root: Path) -> subprocess.CompletedProcess[str]:
        environment = dict(os.environ)
        environment["ZERO_TRUST_ATLAS_ROOT"] = str(root)
        return subprocess.run(
            [sys.executable, str(root / "scripts/generate_evidence_dependency.py"), "--check"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            env=environment,
        )

    def generate_subject(self, root: Path) -> subprocess.CompletedProcess[str]:
        environment = dict(os.environ)
        environment["ZERO_TRUST_ATLAS_ROOT"] = str(root)
        return subprocess.run(
            [sys.executable, str(root / "scripts/generate_evidence_dependency.py")],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            env=environment,
        )

    def set_input_mtime(self, root: Path, timestamp: int) -> None:
        graph = load(root / "evidence/dependency-graph.json")
        members = {member for item in graph["inputs"] for member in item["members"]}
        for relative in members:
            os.utime(root / relative, (timestamp, timestamp))

    def test_graph_render_is_independent_of_checkout_mtime(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            first = Path(temporary) / "first-clone"
            second = Path(temporary) / "second-clone"
            self.copy_repository(first)
            self.copy_repository(second)
            self.set_input_mtime(first, 1_700_000_000)
            self.set_input_mtime(second, 1_900_000_000)
            first_result = self.generate_subject(first)
            second_result = self.generate_subject(second)
            self.assertEqual(0, first_result.returncode, first_result.stdout)
            self.assertEqual(0, second_result.returncode, second_result.stdout)
            self.assertEqual(
                (first / "evidence/dependency-graph.json").read_bytes(),
                (second / "evidence/dependency-graph.json").read_bytes(),
            )

    def test_source_and_harness_digest_changes_make_outputs_stale(self) -> None:
        cases = [
            ("source.policy-model", "source"),
            ("harness.dedicated-runtime", "harness"),
        ]
        for input_id, label in cases:
            with self.subTest(kind=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "repository"
                self.copy_repository(root)
                graph = load(root / "evidence/dependency-graph.json")
                input_node = next(item for item in graph["inputs"] if item["id"] == input_id)
                member = root / input_node["members"][0]
                member.write_bytes(member.read_bytes() + f"\n# {label} digest change\n".encode())
                result = self.generate_subject(root)
                self.assertEqual(0, result.returncode, result.stdout)
                regenerated = load(root / "evidence/dependency-graph.json")
                changed = next(item for item in regenerated["inputs"] if item["id"] == input_id)
                self.assertNotEqual(changed["baseline_digest"], changed["current_digest"])
                affected = [
                    item
                    for item in regenerated["outputs"]
                    if input_id in item["depends_on"] and item["status"] == "stale"
                ]
                self.assertTrue(affected, f"{input_id}の影響outputがstaleになっていません")
                self.assertEqual("stale", regenerated["status"])

    def test_additive_input_contract_expansion_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "repository"
            self.copy_repository(root)
            result = self.generate_subject(root)
            self.assertEqual(0, result.returncode, result.stdout)
            regenerated = load(root / "evidence/dependency-graph.json")
            input_node = next(item for item in regenerated["inputs"] if item["id"] == "harness.gap-staging")
            self.assertIn("schemas/surface-inventory-gap.schema.json", input_node["members"])
            self.assertIn("fixtures/surface-inventory-gap/negative.fixture.json", input_node["members"])
            self.assertIn("scripts/verify_surface_inventory_gap.py", input_node["members"])
            baseline = load(root / "baseline/evidence-dependency-v1.json")
            baseline_node = next(item for item in baseline["inputs"] if item["id"] == "harness.gap-staging")
            self.assertTrue(set(baseline_node["members"]).issubset(set(input_node["members"])))
            self.assertEqual(baseline_node["baseline_digest"], input_node["baseline_digest"])
            self.assertNotEqual(input_node["baseline_digest"], input_node["current_digest"])
            self.assertEqual("current", regenerated["status"])

    def test_negative_fixtures(self) -> None:
        fixtures = [load(path) for path in sorted(FIXTURE_ROOT.glob("*.fixture.json"))]
        self.assertEqual(8, len(fixtures))
        for fixture in fixtures:
            with self.subTest(fixture["id"]):
                if fixture["verifier"] == "core-unit":
                    result = self.verify_core_unit(fixture["core_test"])
                    self.assertEqual(0, result.returncode, result.stdout)
                    continue
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary) / "repository"
                    self.copy_repository(root)
                    self.mutate(root, fixture["mutation"])
                    result = self.verify_subject(root)
                    self.assertNotEqual(0, result.returncode, result.stdout)
                    self.assertIn(fixture["expected_fragment"], result.stdout)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--atlas-bin", required=True, type=Path)
    args, remaining = parser.parse_known_args()
    EvidenceDependencyNegativeTest.atlas_bin = args.atlas_bin.resolve()
    EvidenceDependencyNegativeTest.core_dir = (ROOT / ".deps/reference-atlas-core").resolve()
    result = unittest.main(argv=[sys.argv[0], *remaining], exit=False).result
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
