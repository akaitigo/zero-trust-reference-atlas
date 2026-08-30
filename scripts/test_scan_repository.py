#!/usr/bin/env python3
"""Repository scannerが禁止表現・秘密fixtureを確実に拒否することを検証する。"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCANNER = Path(__file__).with_name("scan_repository.py")


class RepositoryScannerTest(unittest.TestCase):
    def git(self, root: Path, *arguments: str) -> None:
        result = subprocess.run(
            ["git", "-C", str(root), *arguments],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stdout)

    def initialize(self, root: Path) -> None:
        self.git(root, "init", "--quiet")

    def track(self, root: Path, *paths: str) -> None:
        self.git(root, "add", "--", *paths)

    def run_scanner(self, root: Path, profile: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCANNER), "--root", str(root), "--profile", profile],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )

    def test_neutral_language_fixture_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.initialize(root)
            prohibited = "決定" + "版"
            (root / "README.md").write_text(f"この成果は{prohibited}です。\n", encoding="utf-8")
            self.track(root, "README.md")
            result = self.run_scanner(root, "neutral-language")
            self.assertEqual(1, result.returncode, result.stdout)
            self.assertIn("README.md:1", result.stdout)

    def test_secret_fixture_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.initialize(root)
            marker = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n"
            (root / "leak.txt").write_text(marker, encoding="utf-8")
            self.track(root, "leak.txt")
            result = self.run_scanner(root, "secrets")
            self.assertEqual(1, result.returncode, result.stdout)
            self.assertIn("leak.txt:1", result.stdout)

    def test_clean_repository_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.initialize(root)
            (root / "README.md").write_text("再現可能なEvidenceを記録します。\n", encoding="utf-8")
            self.track(root, "README.md")
            for profile in ("neutral-language", "secrets"):
                result = self.run_scanner(root, profile)
                self.assertEqual(0, result.returncode, result.stdout)

    def test_missing_scanner_root_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self.run_scanner(Path(temporary) / "missing", "secrets")
            self.assertEqual(2, result.returncode, result.stdout)

    def test_missing_scanner_program_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing-scanner.py"
            result = subprocess.run(
                [sys.executable, str(missing), "--version"],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
            )
            self.assertNotEqual(0, result.returncode, result.stdout)

    def test_untracked_dependency_is_not_subject_content(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.initialize(root)
            (root / "README.md").write_text("tracked clean content\n", encoding="utf-8")
            dependency = root / ".deps"
            dependency.mkdir()
            prohibited = "決定" + "版"
            (dependency / "vendor.txt").write_text(prohibited + "\n", encoding="utf-8")
            self.track(root, "README.md")
            result = self.run_scanner(root, "neutral-language")
            self.assertEqual(0, result.returncode, result.stdout)

    def test_tracked_non_utf8_text_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.initialize(root)
            (root / "invalid.txt").write_bytes(b"invalid-utf8-\xff\n")
            self.track(root, "invalid.txt")
            result = self.run_scanner(root, "secrets")
            self.assertEqual(2, result.returncode, result.stdout)
            self.assertIn("tracked textがUTF-8ではありません", result.stdout)

    def test_tracked_nul_binary_has_explicit_binary_rule(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.initialize(root)
            marker = b"\0-----BEGIN OPENSSH " + b"PRIVATE KEY-----\n"
            (root / "fixture.bin").write_bytes(marker)
            self.track(root, "fixture.bin")
            result = self.run_scanner(root, "secrets")
            self.assertEqual(0, result.returncode, result.stdout)

    def test_scanner_version_contract(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCANNER), "--version"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual("zero-trust-repository-scanner 1", result.stdout.strip())


if __name__ == "__main__":
    raise SystemExit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
