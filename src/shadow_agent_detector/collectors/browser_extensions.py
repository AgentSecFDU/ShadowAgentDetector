"""Chromium agent extensions across profiles. No browser history or preferences read."""
from __future__ import annotations

import re
from pathlib import Path

from ..catalog import evidence, lookup
from ..models import Asset, Inventory
from .common import Reader, safe_directory


def browser_roots(home: Path, system: str) -> list[tuple[str, Path]]:
    names = {
        "Darwin": [("chrome", "Library/Application Support/Google/Chrome"),
                   ("edge", "Library/Application Support/Microsoft Edge"),
                   ("brave", "Library/Application Support/BraveSoftware/Brave-Browser")],
        "Linux": [("chrome", ".config/google-chrome"), ("chromium", ".config/chromium"),
                  ("edge", ".config/microsoft-edge"), ("brave", ".config/BraveSoftware/Brave-Browser")],
        "Windows": [("chrome", "AppData/Local/Google/Chrome/User Data"),
                    ("edge", "AppData/Local/Microsoft/Edge/User Data"),
                    ("brave", "AppData/Local/BraveSoftware/Brave-Browser/User Data")],
    }
    return [(name, home / suffix) for name, suffix in names.get(system, [])]


def collect_browser_extensions(reader: Reader, result: Inventory, home: Path, owner: str, system: str,
                               roots: list[tuple[str, Path]] | None = None) -> None:
    for browser, root in roots if roots is not None else browser_roots(home, system):
        scope = f"browser_extensions:{owner}:{browser}:{root}"
        reader.begin(scope)
        for profile in reader.children(root, scope):
            # Profile directories need not have the name Default; inspect only Extensions below them.
            if not safe_directory(profile, reader, scope):
                continue
            for extension in reader.children(profile / "Extensions", scope):
                if not re.fullmatch("[a-p]{32}", extension.name) or not safe_directory(extension, reader, scope):
                    continue
                entry = lookup("browser_extension_ids", extension.name, system)
                if not entry:
                    continue
                for version_dir in reader.children(extension, scope):
                    if not safe_directory(version_dir, reader, scope):
                        continue
                    manifest = reader.json(version_dir / "manifest.json", scope)
                    if not isinstance(manifest, dict) or manifest.get("manifest_version") not in (2, 3):
                        reader.fail(scope, "browser_extension_manifest_unavailable")
                        continue
                    result.assets.append(Asset(
                        entry["id"], entry["name"], "browser_extension", str(version_dir), owner, scope,
                        "browser_extension", identity_path=str(extension),
                        version=str(manifest["version"]) if isinstance(manifest.get("version"), (str, int)) else None,
                        host_editor=f"{browser}/{profile.name}", extension_id=extension.name,
                        evidence=[evidence(entry, "browser_extension_ids", extension.name, "browser_extension_id", str(version_dir))],
                    ))
