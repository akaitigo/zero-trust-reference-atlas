#!/usr/bin/env python3
"""CI eventが明示する新規Commit範囲だけをDCO検証する。"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path


SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SIGN_OFF_PATTERN = re.compile(r"(?im)^Signed-off-by: .+ <[^>]+>$")


def git(repository: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repository), *arguments],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )


def require_commit(repository: Path, commit: str, label: str) -> None:
    if not SHA_PATTERN.fullmatch(commit) or commit == "0" * 40:
        raise RuntimeError(f"DCO {label} SHAが不明または不正です: {commit or '<empty>'}")
    result = git(repository, "cat-file", "-e", f"{commit}^{{commit}}")
    if result.returncode != 0:
        raise RuntimeError(f"DCO {label} commitがcheckout履歴にありません: {commit}")


def records_for_range(repository: Path, base: str, head: str) -> list[tuple[str, str]]:
    require_commit(repository, base, "base")
    require_commit(repository, head, "head")
    result = git(repository, "log", "--format=%H%x00%B%x00", f"{base}..{head}")
    if result.returncode != 0:
        raise RuntimeError(f"DCO commit範囲を取得できません: {base}..{head}: {result.stdout.strip()}")
    values = [value for value in result.stdout.split("\0") if value.strip()]
    records = [
        (values[index].strip(), values[index + 1] if index + 1 < len(values) else "")
        for index in range(0, len(values), 2)
    ]
    if not records:
        raise RuntimeError(f"DCO検証対象Commitがありません: {base}..{head}")
    return records


def local_head_record(repository: Path) -> list[tuple[str, str]]:
    result = git(repository, "log", "-1", "--format=%H%x00%B%x00", "HEAD")
    if result.returncode != 0:
        raise RuntimeError(f"local HEADを取得できません: {result.stdout.strip()}")
    values = [value for value in result.stdout.split("\0") if value.strip()]
    if len(values) < 2:
        raise RuntimeError("local HEADのDCO recordが不正です")
    return [(values[0].strip(), values[1])]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", type=Path, default=Path("."))
    parser.add_argument("--base")
    parser.add_argument("--head")
    args = parser.parse_args()
    repository = args.repository.resolve()
    event = os.environ.get("DCO_EVENT_NAME", "").strip()
    base = (args.base or os.environ.get("DCO_BASE_SHA", "")).strip()
    head = (args.head or os.environ.get("DCO_HEAD_SHA", "")).strip()
    try:
        if base and head:
            records = records_for_range(repository, base, head)
            scope = f"{base}..{head}"
        elif event:
            raise RuntimeError(f"DCO event範囲が不明です: event={event} (fail-closed)")
        elif base or head:
            raise RuntimeError("DCO base/headは両方必要です")
        else:
            records = local_head_record(repository)
            scope = "local:HEAD"
        failed = [commit for commit, message in records if not SIGN_OFF_PATTERN.search(message)]
        if failed:
            raise RuntimeError("DCO Signed-off-byがないCommit:\n" + "\n".join(failed))
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1
    print(f"DCO検証済み: scope={scope} commits={len(records)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
