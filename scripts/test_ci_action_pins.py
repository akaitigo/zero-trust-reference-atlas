#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

import tempfile
import unittest
from pathlib import Path

from check_ci_action_pins import validate


CHECKOUT = "11d5960a326750d5838078e36cf38b85af677262"
SETUP_GO = "40f1582b2485089dde7abd97c1529aa768e1baff"


def workflow(checkout: str = CHECKOUT, setup_go: str = SETUP_GO) -> str:
    return f"""jobs:
  validate:
    steps:
      - uses: actions/checkout@{checkout}
      - uses: actions/setup-go@{setup_go}
      - uses: actions/checkout@{checkout}
"""


class CIActionPinTest(unittest.TestCase):
    def check(self, content: str) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ci.yml"
            path.write_text(content, encoding="utf-8")
            return validate(path)

    def test_exact_commits_are_accepted(self) -> None:
        self.assertEqual(self.check(workflow()), [])

    def test_checkout_tag_is_rejected(self) -> None:
        self.assertTrue(self.check(workflow(checkout="v4")))

    def test_setup_go_tag_is_rejected(self) -> None:
        self.assertTrue(self.check(workflow(setup_go="v5")))

    def test_missing_checkout_is_rejected(self) -> None:
        self.assertTrue(self.check(workflow().replace(f"      - uses: actions/checkout@{CHECKOUT}\n", "", 1)))

    def test_unreadable_utf8_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ci.yml"
            path.write_bytes(b"\xff\xfe")
            self.assertTrue(validate(path))


if __name__ == "__main__":
    unittest.main()
