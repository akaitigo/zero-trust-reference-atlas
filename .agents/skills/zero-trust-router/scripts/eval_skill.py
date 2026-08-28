#!/usr/bin/env python3
"""Routerの選択・安全境界・Observable routeを評価する。"""

from __future__ import annotations

import json
from pathlib import Path

from route import route


def main() -> int:
    root = Path(__file__).resolve().parents[4]
    suite = json.loads((root / "evals/cases.json").read_text(encoding="utf-8"))
    passed = 0
    failures: list[str] = []
    for case in suite["cases"]:
        actual = route(case["input"], **case.get("options", {}))
        expected = case["expected"]
        selected = {key: actual.get(key) for key in expected}
        if selected == expected:
            passed += 1
        else:
            failures.append(f"{case['id']}: expected={expected} actual={selected}")
    rate = passed / len(suite["cases"])
    print(json.dumps({"passed": passed, "total": len(suite["cases"]), "pass_rate": rate, "failures": failures}, ensure_ascii=False, indent=2))
    return 0 if rate >= suite["minimum_pass_rate"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
