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
from typing import Any, Optional


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = ROOT / "fixtures/evidence-dependency"
GO_ENV = {
    **os.environ,
    "GOCACHE": str(ROOT / ".cache/go-build"),
    "GOMODCACHE": str(ROOT / ".cache/go-mod"),
}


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
    path.parent.mkdir(parents=True, exist_ok=True)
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

    def create_core_fixture(self, root: Path) -> None:
        inputs = [
            ("source-fixture", "fixture/source.txt", b"source fixture v1\n", "2026-08-28T00:10:00Z"),
            ("harness-fixture", "fixture/harness.txt", b"harness fixture v1\n", "2026-08-28T00:11:00Z"),
            ("runtime-fixture", "fixture/runtime.txt", b"runtime fixture v1\n", "2026-08-28T00:12:00Z"),
            ("profile-fixture", "fixture/profile.txt", b"profile fixture v1\n", "2026-08-28T00:13:00Z"),
        ]
        for _, relative, data, _ in inputs:
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

        proof_path = "evidence/scenarios/proofs/counter.normal.proof.json"
        proof = {
            "id": "proof.counter.normal",
            "target_id": "counter.increment",
            "target_set": "foundation",
            "behavior_scope": "counter.increment",
            "source_bindings": [
                {"variant_id": "local", "path": "fixture/source.txt"},
                {"variant_id": "container", "path": "fixture/runtime.txt"},
            ],
        }
        index = {
            "id": "scenario-proof-index-fixture",
            "atlas_id": "counter-reference-atlas",
            "denominator": "behavior-scenario-proof",
            "files": [
                {
                    "id": "file.counter.normal",
                    "pattern_id": "counter.increment",
                    "scenario": "normal",
                    "path": proof_path,
                }
            ],
        }
        closure_plan = {
            "id": "scenario-closure-plan-fixture",
            "scope": "counter-reference-atlas-runtime-closure",
            "policy": {"commit": "signed+dco", "retry_budget": 0},
            "baseline": {"completed_rows_floor": 0},
            "completed_tranches": [],
            "tranches": [
                {
                    "id": "tranche-001",
                    "risk_rank": 1,
                    "scenario": "normal",
                    "row_ids": ["row.counter.normal"],
                    "pattern_rows": ["counter.increment"],
                    "variant_runs": 2,
                    "commit_policy": "signed+dco",
                }
            ],
            "rows": [
                {
                    "id": "row.counter.normal",
                    "behavior_id": "counter.increment",
                    "scenario": "normal",
                    "proof_path": proof_path,
                    "variant_profile_ids": ["local", "container"],
                    "status": "runtime-closed",
                }
            ],
        }
        write(root / proof_path, proof)
        write(root / "evidence/scenarios/index.json", index)
        write(root / "evidence/scenarios/closure-plan.json", closure_plan)

        input_nodes = []
        for input_id, relative, _, observed_at in inputs:
            current_digest = aggregate_members(root, [relative])
            input_nodes.append(
                {
                    "id": input_id,
                    "kind": input_id.split("-")[0],
                    "members": [relative],
                    "baseline_digest": current_digest,
                    "current_digest": current_digest,
                    "observed_at": observed_at,
                }
            )

        output_paths = [
            "evidence/scenarios/index.json",
            "evidence/scenarios/closure-plan.json",
            proof_path,
        ]
        output_nodes = []
        output_ids = []
        dependency_ids = [item[0] for item in inputs]
        for index_id, relative in enumerate(output_paths, start=1):
            output_id = f"output-fixture-{index_id}"
            output_ids.append(output_id)
            output_nodes.append(
                {
                    "id": output_id,
                    "kind": "derived-evidence",
                    "path": relative,
                    "digest": sha((root / relative).read_bytes()),
                    "depends_on": dependency_ids,
                    "status": "current",
                    "run_id": "rerun-001",
                }
            )

        proof_structure = canonical_digest(
            {
                "id": index["id"],
                "atlas_id": index["atlas_id"],
                "denominator": index["denominator"],
                "files": [
                    {
                        "id": index["files"][0]["id"],
                        "pattern_id": index["files"][0]["pattern_id"],
                        "scenario": index["files"][0]["scenario"],
                        "path": index["files"][0]["path"],
                        "proof_id": proof["id"],
                        "target_id": proof["target_id"],
                        "target_set": proof["target_set"],
                        "behavior_scope": proof["behavior_scope"],
                        "source_bindings": [
                            {"variant_id": item["variant_id"], "path": item["path"]}
                            for item in proof["source_bindings"]
                        ],
                    }
                ],
            }
        )
        plan_structure = canonical_digest(
            {
                "id": closure_plan["id"],
                "scope": closure_plan["scope"],
                "policy": closure_plan["policy"],
                "baseline": closure_plan["baseline"],
                "tranches": [
                    {
                        "id": closure_plan["tranches"][0]["id"],
                        "risk_rank": closure_plan["tranches"][0]["risk_rank"],
                        "scenario": closure_plan["tranches"][0]["scenario"],
                        "row_ids": closure_plan["tranches"][0]["row_ids"],
                        "pattern_rows": closure_plan["tranches"][0]["pattern_rows"],
                        "variant_runs": closure_plan["tranches"][0]["variant_runs"],
                        "commit_policy": closure_plan["tranches"][0]["commit_policy"],
                    }
                ],
                "ordered_row_ids": ["row.counter.normal"],
            }
        )
        write(
            root / "evidence/dependency-graph.json",
            {
                "schema_version": 1,
                "atlas_id": "counter-reference-atlas",
                "generated_at": "2026-08-28T01:30:00Z",
                "status": "current",
                "policy": {
                    "transitive_staleness": True,
                    "digest_only_closure_forbidden": True,
                    "actual_rerun_required": True,
                    "missing_rerun_targets_fail": True,
                    "proof_structure_invariant": True,
                    "closure_plan_structure_invariant": True,
                },
                "inputs": input_nodes,
                "outputs": output_nodes,
                "required_outputs": output_paths,
                "runs": [
                    {
                        "id": "rerun-001",
                        "execution_kind": "runtime",
                        "command": "fixture runtime",
                        "started_at": "2026-08-28T01:00:00Z",
                        "completed_at": "2026-08-28T01:20:00Z",
                        "result": "passed",
                        "attempts": 1,
                        "runtime_identity": {"runtime": "fixture", "platform": "local"},
                        "input_bindings": [
                            {"input_id": item["id"], "digest": item["current_digest"]}
                            for item in input_nodes
                        ],
                        "output_ids": output_ids,
                    }
                ],
                "structures": [
                    {
                        "id": "proof-topology-v1",
                        "kind": "scenario-proof-index",
                        "path": "evidence/scenarios/index.json",
                        "baseline_digest": proof_structure,
                    },
                    {
                        "id": "closure-topology-v1",
                        "kind": "scenario-closure-plan",
                        "path": "evidence/scenarios/closure-plan.json",
                        "baseline_digest": plan_structure,
                    },
                ],
            },
        )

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
            # Mutate a currently valid run.  Using an already-stale run can make the
            # rendered graph remain unchanged and would let ledger corruption hide
            # behind an unrelated, honestly reported stale output set.
            run = next(
                item
                for item in ledger["runs"]
                if item["id"] == "run.dedicated-tranches"
            )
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

    def mutate_core_fixture(self, root: Path, mutation: str, *, input_id: Optional[str] = None) -> None:
        graph_path = root / "evidence/dependency-graph.json"
        graph = load(graph_path)
        if mutation == "input-change-digest-only":
            if input_id is None:
                self.fail("input-change-digest-only requires input_id")
            input_node = next(item for item in graph["inputs"] if item["id"] == input_id)
            member = root / input_node["members"][0]
            member.write_bytes(member.read_bytes() + b"changed input\n")
            new_digest = aggregate_members(root, input_node["members"])
            input_node["current_digest"] = new_digest
            input_node["observed_at"] = "2026-08-28T02:00:00Z"
            run = graph["runs"][0]
            for binding in run["input_bindings"]:
                if binding["input_id"] == input_id:
                    binding["digest"] = new_digest
        elif mutation == "output-omission":
            proof = next(item for item in graph["outputs"] if item["path"].endswith(".proof.json"))
            remove_output(graph, proof)
        elif mutation == "proof-structure-shrink":
            index_path = root / "evidence/scenarios/index.json"
            index = load(index_path)
            index["denominator"] = "structure was narrowed after rerun"
            write(index_path, index)
            output_for_path(graph, "evidence/scenarios/index.json")["digest"] = sha(index_path.read_bytes())
        elif mutation == "closure-plan-shrink":
            plan_path = root / "evidence/scenarios/closure-plan.json"
            plan = load(plan_path)
            plan["scope"] = "structure was narrowed after rerun"
            write(plan_path, plan)
            output_for_path(graph, "evidence/scenarios/closure-plan.json")["digest"] = sha(plan_path.read_bytes())
        else:
            self.fail(f"未知のcore fixture mutationです: {mutation}")
        write(graph_path, graph)

    def verify_core(self, root: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.atlas_bin), "audit", str(root), "--gate", "evidence-dependency"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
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
            published = load(root / "evidence/dependency-graph.json")
            published_stale = {
                item["path"] for item in published["outputs"] if item["status"] == "stale"
            }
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
            affected = [
                item
                for item in regenerated["outputs"]
                if "harness.gap-staging" in item["depends_on"] and item["status"] == "stale"
            ]
            self.assertEqual([], affected)
            regenerated_stale = {
                item["path"] for item in regenerated["outputs"] if item["status"] == "stale"
            }
            self.assertEqual(published_stale, regenerated_stale)
            self.assertEqual(published["status"], regenerated["status"])

    def test_negative_fixtures(self) -> None:
        fixtures = [load(path) for path in sorted(FIXTURE_ROOT.glob("*.fixture.json"))]
        self.assertEqual(8, len(fixtures))
        for fixture in fixtures:
            with self.subTest(fixture["id"]):
                if fixture["verifier"] == "core-unit":
                    cases = [None]
                    if fixture["core_test"] == "TestEvidenceDependencyRejectsDigestOnlyClosureForEveryInputKind":
                        cases = ["source-fixture", "harness-fixture", "runtime-fixture", "profile-fixture"]
                    for input_id in cases:
                        with self.subTest(core_case=input_id or fixture["mutation"]), tempfile.TemporaryDirectory() as temporary:
                            root = Path(temporary) / "repository"
                            self.create_core_fixture(root)
                            self.mutate_core_fixture(root, fixture["mutation"], input_id=input_id)
                            result = self.verify_core(root)
                            self.assertNotEqual(0, result.returncode, result.stdout)
                            self.assertIn(fixture["expected_fragment"], result.stdout)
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
    result = unittest.main(argv=[sys.argv[0], *remaining], exit=False).result
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
