#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

import argparse
import re
from pathlib import Path


VERSION = "zero-trust-ci-action-pin-checker 1"
EXPECTED = {
    "actions/checkout": ("11d5960a326750d5838078e36cf38b85af677262", 2),
    "actions/setup-go": ("40f1582b2485089dde7abd97c1529aa768e1baff", 1),
}
USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)\s*(?:#.*)?$")


def validate(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"workflow read failed: {exc}"]
    observed: dict[str, list[str]] = {name: [] for name in EXPECTED}
    for line_number, line in enumerate(text.splitlines(), 1):
        match = USES.match(line)
        if not match:
            continue
        value = match.group(1)
        for action in EXPECTED:
            prefix = action + "@"
            if value.startswith(prefix):
                observed[action].append(value[len(prefix) :])
                break
    errors: list[str] = []
    for action, (digest, count) in EXPECTED.items():
        values = observed[action]
        if len(values) != count:
            errors.append(f"{action}: expected occurrences={count}, observed={len(values)}")
        for value in values:
            if value != digest:
                errors.append(f"{action}: mutable or unexpected ref rejected: {value}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workflow", type=Path, default=Path(".github/workflows/ci.yml"))
    parser.add_argument("--version", action="store_true")
    args = parser.parse_args()
    if args.version:
        print(VERSION)
        return 0
    errors = validate(args.workflow)
    if errors:
        for error in errors:
            print(f"CI action pin error: {error}")
        return 1
    print("CI action pin検証済み: checkout=2 setup-go=1 immutable-sha=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
