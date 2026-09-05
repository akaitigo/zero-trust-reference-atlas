#!/usr/bin/env python3
"""中立表現と秘密materialを標準Pythonだけでfail-closed scanする。"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


PATTERNS = {
    "neutral-language": re.compile(
        "|".join(["世" + "界一", "唯一" + "無二", "決定" + "版", "作者" + "称賛", "akaitigo" + "氏", "おすすめ" + "したく", "勧め" + "たく"])
    ),
    "secrets": re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}"),
}


def tracked_paths(root: Path) -> list[Path]:
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        diagnostic = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"tracked Subject集合を取得できません: {diagnostic}")
    paths: list[Path] = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        try:
            relative = Path(raw.decode("utf-8"))
        except UnicodeDecodeError as error:
            raise RuntimeError("tracked pathがUTF-8ではありません") from error
        paths.append(relative)
    return sorted(paths)


def scan(root: Path, profile: str) -> list[str]:
    if not root.is_dir():
        raise RuntimeError(f"scan rootがありません: {root}")
    matches: list[str] = []
    pattern = PATTERNS[profile]
    for relative in tracked_paths(root):
        path = root / relative
        if path.is_symlink():
            raise RuntimeError(f"tracked symlinkはscanできません: {relative.as_posix()}")
        if profile == "neutral-language" and relative.as_posix() == "Makefile":
            continue
        try:
            data = path.read_bytes()
        except OSError as error:
            raise RuntimeError(f"tracked fileを読めません: {relative.as_posix()}: {error}") from error
        if b"\0" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as error:
            raise RuntimeError(f"tracked textがUTF-8ではありません: {relative.as_posix()}") from error
        for line_number, line in enumerate(text.splitlines(), 1):
            if pattern.search(line):
                matches.append(f"{relative.as_posix()}:{line_number}:{line.strip()}")
    return matches


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", action="version", version="zero-trust-repository-scanner 1")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--profile", choices=sorted(PATTERNS), required=True)
    args = parser.parse_args()
    try:
        matches = scan(args.root.resolve(), args.profile)
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 2
    if matches:
        print(f"Repository scan違反: profile={args.profile}", *matches, sep="\n", file=sys.stderr)
        return 1
    print(f"Repository scan検証済み: profile={args.profile}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
