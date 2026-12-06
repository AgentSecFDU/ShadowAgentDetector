"""Bounded home-relative path rules adapted from ai-detection-spec §6 semantics.

Paths establish an installation hint, never a binary signature. Names adjacent
to a known executable (claude-monitor, claude.bak) must not inherit its identity.
"""
from __future__ import annotations

from pathlib import Path

from .models import normalize_path


def expand_home(template: str, home: str) -> str:
    if not template.startswith("~/") or ".." in template.split("/"):
        raise ValueError("catalog path must be a contained home-relative path")
    return home.rstrip("/\\") + "/" + template[2:]


def matches_path(template: str, path: str, home: str, *, directory_only: bool = False) -> bool:
    target = normalize_path(expand_home(template, home))
    path = normalize_path(path)
    return path == target if directory_only else path == target or path.startswith(target + "/")


def identity_root(template: str, home: Path, candidate: Path) -> str:
    # A versions/ directory keeps asset identity stable across release versions.
    return str(Path(expand_home(template, str(home)))) if template.endswith("/") else str(candidate)
