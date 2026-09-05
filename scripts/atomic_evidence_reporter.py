#!/usr/bin/env python3
"""成功runのEvidence directoryだけを原子的に公開する。"""

from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path
from typing import Callable


Build = Callable[[Path], None]
Verify = Callable[[Path], None]
Failpoint = Callable[[str], None]


class AtomicEvidencePublisher:
    """同一filesystem上のdirectory renameとrollbackでEvidence世代を公開する。"""

    def __init__(self, final_root: Path) -> None:
        self.final_root = final_root.resolve()
        if self.final_root.parent == self.final_root or not self.final_root.name:
            raise ValueError("Evidence publish rootが広すぎます")
        self.parent = self.final_root.parent

    def publish(self, build: Build, verify: Verify, failpoint: Failpoint | None = None) -> None:
        self.parent.mkdir(parents=True, exist_ok=True)
        transaction = uuid.uuid4().hex
        staging = self.parent / f".{self.final_root.name}-next-{transaction}"
        backup = self.parent / f".{self.final_root.name}-previous-{transaction}"
        published_new = False
        retained_previous = False
        try:
            staging.mkdir()
            build(staging)
            verify(staging)
            self._sync_tree(staging)
            self._inject(failpoint, "before_swap")
            if self.final_root.exists():
                self.final_root.rename(backup)
                retained_previous = True
            self._inject(failpoint, "after_backup")
            staging.rename(self.final_root)
            published_new = True
            self._sync_directory(self.parent)
            self._inject(failpoint, "after_publish")
        except BaseException:
            if published_new and self.final_root.exists():
                self.final_root.rename(staging)
                published_new = False
            if retained_previous and backup.exists():
                backup.rename(self.final_root)
                retained_previous = False
                self._sync_directory(self.parent)
            raise
        finally:
            if staging.exists():
                shutil.rmtree(staging)
            if published_new and backup.exists():
                shutil.rmtree(backup)
            if not published_new and backup.exists() and not self.final_root.exists():
                backup.rename(self.final_root)
            self._sync_directory(self.parent)

    @staticmethod
    def _inject(failpoint: Failpoint | None, phase: str) -> None:
        if failpoint is not None:
            failpoint(phase)

    @staticmethod
    def _sync_tree(root: Path) -> None:
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                raise RuntimeError(f"Evidence stagingにsymlinkは使用できません: {path}")
            if path.is_file():
                with path.open("rb") as handle:
                    os.fsync(handle.fileno())
        for path in sorted((item for item in root.rglob("*") if item.is_dir()), reverse=True):
            AtomicEvidencePublisher._sync_directory(path)
        AtomicEvidencePublisher._sync_directory(root)

    @staticmethod
    def _sync_directory(path: Path) -> None:
        descriptor = os.open(path, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
