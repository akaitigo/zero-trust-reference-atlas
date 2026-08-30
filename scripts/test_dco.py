#!/usr/bin/env python3
"""DCO event range契約をfixture repositoryで検証する。"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts/check_dco.py"


class DCORangeTest(unittest.TestCase):
    def git(self, repository: Path, *arguments: str) -> str:
        result = subprocess.run(
            ["git", "-C", str(repository), *arguments],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stdout)
        return result.stdout.strip()

    def commit(self, repository: Path, name: str, signed_off: bool) -> str:
        (repository / name).write_text(name + "\n", encoding="utf-8")
        self.git(repository, "add", name)
        arguments = [
            "-c", "user.name=DCO Fixture", "-c", "user.email=dco@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-m", name,
        ]
        if signed_off:
            arguments.extend(["-m", "Signed-off-by: DCO Fixture <dco@example.invalid>"])
        self.git(repository, *arguments)
        return self.git(repository, "rev-parse", "HEAD")

    def checker(self, repository: Path, base: str, head: str) -> subprocess.CompletedProcess[str]:
        environment = dict(os.environ)
        for key in ("DCO_EVENT_NAME", "DCO_BASE_SHA", "DCO_HEAD_SHA"):
            environment.pop(key, None)
        return subprocess.run(
            [sys.executable, str(CHECKER), "--repository", str(repository), "--base", base, "--head", head],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            env=environment,
        )

    def repository(self) -> tuple[tempfile.TemporaryDirectory[str], Path]:
        temporary = tempfile.TemporaryDirectory()
        repository = Path(temporary.name) / "repository"
        repository.mkdir()
        self.git(repository, "init", "--quiet")
        return temporary, repository

    def test_historical_non_dco_commit_does_not_block_current_range(self) -> None:
        temporary, repository = self.repository()
        with temporary:
            historical = self.commit(repository, "historical.txt", signed_off=False)
            current = self.commit(repository, "current.txt", signed_off=True)
            result = self.checker(repository, historical, current)
            self.assertEqual(0, result.returncode, result.stdout)
            self.assertIn("commits=1", result.stdout)

    def test_non_dco_commit_inside_current_range_is_rejected(self) -> None:
        temporary, repository = self.repository()
        with temporary:
            base = self.commit(repository, "base.txt", signed_off=True)
            head = self.commit(repository, "unsigned.txt", signed_off=False)
            result = self.checker(repository, base, head)
            self.assertNotEqual(0, result.returncode, result.stdout)
            self.assertIn(head, result.stdout)

    def test_ci_event_without_explicit_range_fails_closed(self) -> None:
        temporary, repository = self.repository()
        with temporary:
            self.commit(repository, "head.txt", signed_off=True)
            environment = dict(os.environ)
            environment["DCO_EVENT_NAME"] = "push"
            environment.pop("DCO_BASE_SHA", None)
            environment.pop("DCO_HEAD_SHA", None)
            result = subprocess.run(
                [sys.executable, str(CHECKER), "--repository", str(repository)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
                env=environment,
            )
            self.assertNotEqual(0, result.returncode, result.stdout)
            self.assertIn("fail-closed", result.stdout)


if __name__ == "__main__":
    raise SystemExit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
