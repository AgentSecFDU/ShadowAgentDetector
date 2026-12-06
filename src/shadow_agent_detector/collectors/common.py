"""Shared limits and per-surface coverage; unreadable is not empty."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from ..models import Inventory


class Reader:
    def __init__(self, inventory: Inventory, max_entries: int = 50000, max_seconds: float = 30):
        self.inventory = inventory
        self.max_entries = max_entries
        self.max_seconds = max_seconds
        self.entries = 0
        self.started = time.monotonic()

    def begin(self, scope: str) -> None:
        self.inventory.coverage.setdefault(scope, {"status": "ok", "reasons": []})

    def fail(self, scope: str, reason: str) -> None:
        self.begin(scope)
        record = self.inventory.coverage[scope]
        record["status"] = "partial"
        if reason not in record["reasons"]:
            record["reasons"].append(reason)

    def allowed(self, scope: str) -> bool:
        if self.entries >= self.max_entries or time.monotonic() - self.started > self.max_seconds:
            self.fail(scope, "scan_budget_exhausted")
            return False
        return True

    def children(self, path: Path, scope: str) -> list[Path]:
        self.begin(scope)
        if not self.allowed(scope):
            return []
        result = []
        try:
            with os.scandir(path) as iterator:
                for entry in iterator:
                    if not self.allowed(scope):
                        break
                    self.entries += 1
                    result.append(Path(entry.path))
        except FileNotFoundError:
            pass
        except OSError:
            self.fail(scope, "directory_unreadable")
        return sorted(result)

    def read(self, path: Path, scope: str, limit: int = 1024 * 1024) -> bytes | None:
        if not self.allowed(scope):
            return None
        try:
            # Refuse large files and non-regular inputs before opening (including FIFOs).
            import stat
            metadata = path.stat()
            if not stat.S_ISREG(metadata.st_mode):
                self.fail(scope, "not_regular_file")
                return None
            if metadata.st_size > limit:
                self.fail(scope, "file_too_large")
                return None
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) |
                                 getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(descriptor, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
                    self.fail(scope, "file_changed_during_read")
                    return None
                raw = stream.read(limit + 1)
            if len(raw) > limit:
                self.fail(scope, "file_too_large")
                return None
            return raw
        except FileNotFoundError:
            return None
        except OSError:
            self.fail(scope, "file_unreadable")
            return None

    def json(self, path: Path, scope: str):
        raw = self.read(path, scope)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except (ValueError, UnicodeError):
            self.fail(scope, "invalid_json")
            return None


def safe_directory(path: Path, reader: Reader | None = None, scope: str = "") -> bool:
    try:
        return path.is_dir() and not path.is_symlink()
    except OSError:
        if reader:
            reader.fail(scope, "entry_unreadable")
        return False
