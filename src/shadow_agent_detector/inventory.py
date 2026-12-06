"""Installation orchestration, stable assets and conservative runtime correlation."""
from __future__ import annotations

import copy
import os
import platform
import time
from pathlib import Path

from .catalog import by_id
from .accounts import current_user
from .collectors.applications import (
    collect_desktop_files, collect_linux_packages, collect_macos, collect_windows,
)
from .collectors.common import Reader, safe_directory
from .collectors.agent_config import STATE_EXCLUDED, STATE_KINDS, collect_agent_configuration
from .collectors.extensions import collect_extensions
from .collectors.browser_extensions import collect_browser_extensions
from .collectors.known_paths import collect_known_paths
from .collectors.packages import collect_bin, collect_brew, collect_npm, collect_python, package_roots
from .models import Asset, Inventory, normalize_path
from .policy import Policy


def discover_installations(
    *, homes: list[Path] | None = None, extension_roots: list[tuple[str, Path]] | None = None,
    browser_roots: list[tuple[str, Path]] | None = None,
    npm_roots: list[Path] | None = None, python_roots: list[Path] | None = None,
    app_roots: list[Path] | None = None, bin_roots: list[Path] | None = None,
    include_system: bool = True, system: str | None = None, policy: Policy | None = None,
    include_agent_config: bool = False,
    max_entries: int = 50000, max_seconds: float = 30,
) -> Inventory:
    started = time.monotonic()
    result = Inventory()
    reader = Reader(result, max_entries, max_seconds)
    system = system or platform.system()
    policy = policy or Policy()
    current_home = Path.home()
    homes = homes if homes is not None else [current_home]
    home_owners = {home: current_user() if home == current_home else home.name
                   for home in dict.fromkeys(Path(p).expanduser().absolute() for p in homes)}
    for home, owner in home_owners.items():
        collect_extensions(reader, result, home, owner, extension_roots)
        collect_browser_extensions(reader, result, home, owner, system, browser_roots)
        default_npm, default_python = package_roots(reader, home, owner, system)
        for root in dict.fromkeys(npm_roots if npm_roots is not None else default_npm):
            collect_npm(reader, result, root, owner)
        for root in dict.fromkeys(python_roots if python_roots is not None else default_python):
            collect_python(reader, result, root, owner)
        for root in bin_roots if bin_roots is not None else [home / ".local/bin", home / "bin",
                                                           home / "AppData/Roaming/npm"]:
            collect_bin(reader, result, root, owner)
        collect_known_paths(reader, result, home, owner, system)
        roots = app_roots if app_roots is not None else [home / "Applications"]
        if system == "Darwin":
            for root in roots:
                collect_macos(reader, result, root, owner)
        elif system == "Linux":
            for root in app_roots if app_roots is not None else [home / ".local/share/applications"]:
                collect_desktop_files(reader, result, root, owner)
    if include_system:
        if system == "Darwin":
            collect_macos(reader, result, Path("/Applications"), "system")
            for root in [Path("/opt/homebrew/Cellar"), Path("/usr/local/Cellar")]:
                collect_brew(reader, result, root)
        elif system == "Windows":
            collect_windows(reader, result, current_user())
        elif system == "Linux":
            for root in [Path("/usr/share/applications"), Path("/usr/local/share/applications")]:
                collect_desktop_files(reader, result, root, "system")
            collect_linux_packages(reader, result)
        else:
            reader.fail("platform", "unsupported_platform")
        for root in [Path("/opt/homebrew/lib/node_modules"), Path("/usr/local/lib/node_modules"),
                     Path("/usr/lib/node_modules")]:
            if system != "Windows":
                collect_npm(reader, result, root, "system")
        if system in {"Darwin", "Linux"}:
            for base in [Path("/opt/homebrew/lib"), Path("/usr/local/lib"), Path("/usr/lib")]:
                scope = f"python_roots:system:{base}"
                for directory in reader.children(base, scope):
                    if directory.name.startswith("python") and safe_directory(directory, reader, scope):
                        collect_python(reader, result, directory / "site-packages", "system")
                        collect_python(reader, result, directory / "dist-packages", "system")
        # PATH belongs to the scanner account, not to every supplied user home.
        for item in dict.fromkeys(os.get_exec_path()):
            root = Path(item).absolute()
            owner = current_user() if root.is_relative_to(current_home) else "system"
            collect_bin(reader, result, root, owner)
    result.assets = merge_assets(result.assets)
    if include_agent_config:
        for home, owner in home_owners.items():
            collect_agent_configuration(reader, result, home, owner, system)
        for row in result.review_queue:
            if row.get("reason") != "state_directory_only" or "evidence" in row:
                continue
            matches = [asset for asset in result.assets
                       if asset.product_id == row["suspected_product_id"] and asset.owner == row["owner"]
                       and asset.asset_type in STATE_KINDS and asset.product_id not in STATE_EXCLUDED]
            if len(matches) == 1 and not any(e.get("path") == row["path"] for e in matches[0].evidence):
                matches[0].evidence.append({"type": "agent_state_directory", "identity": Path(row["path"]).name,
                                            "path": row["path"], "config_owner": row["owner"],
                                            "host_product_id": row["suspected_product_id"]})
    confirmed = {(asset.product_id, asset.owner) for asset in result.assets}
    result.review_queue = [item for item in result.review_queue if not (
        item.get("reason") == "state_directory_only" and (item.get("suspected_product_id"), item.get("owner")) in confirmed
    )]
    for asset in result.assets:
        asset.authorization = policy.classify(asset.to_dict())
    result.duration_seconds = time.monotonic() - started
    return result


def merge_assets(assets: list[Asset]) -> list[Asset]:
    merged: dict[str, Asset] = {}
    for asset in assets:
        existing = merged.get(asset.asset_id)
        if existing is None:
            merged[asset.asset_id] = asset
            continue
        existing.pids = sorted(set(existing.pids + asset.pids))
        existing.related_paths = sorted(set(existing.related_paths + asset.related_paths))
        if asset.running is True:
            existing.running = True
        for evidence in asset.evidence:
            if evidence not in existing.evidence:
                existing.evidence.append(evidence)
        if existing.version != asset.version and existing.version and asset.version:
            # Multiple extension versions can coexist; directory order is not version order.
            existing.version = None
            existing.evidence.append({"type": "version_conflict", "path": asset.install_path})
        elif not existing.version and not any(e["type"] == "version_conflict" for e in existing.evidence):
            existing.version = asset.version
        if asset.install_path != existing.install_path and asset.install_path not in existing.related_paths:
            existing.related_paths.append(asset.install_path)
    return sorted(merged.values(), key=lambda a: (a.product_id, a.owner, a.install_path))


def _under(path: str, root: str) -> bool:
    path, root = normalize_path(path), normalize_path(root)
    return bool(root) and (path == root or path.startswith(root + "/"))


def correlate_runtime(inventory: Inventory, detections: list[dict], *, reliable: bool,
                      policy: Policy | None = None) -> Inventory:
    """Product identity alone cannot attribute a process to one installation or editor."""
    result = copy.deepcopy(inventory)
    policy = policy or Policy()
    for asset in result.assets:
        asset.running = False if reliable and not asset.stale and asset.asset_type not in {"ide_extension", "browser_extension"} else None
        asset.pids = []
    result.coverage["runtime"] = {"status": "ok" if reliable else "partial",
                                   "reasons": [] if reliable else ["process_collection_unavailable"]}
    if not reliable:
        return result
    for detection in detections:
        observations = detection.get("observations") or [{
            "pid": detection.get("pid"), "exe": detection.get("executable", ""),
            "script_path": detection.get("script_path", ""), "owner": detection.get("owner", ""),
        }]
        for observation in observations:
            context = detection.get("platform_context", "host")
            paths = [p for p in (observation.get("exe"), observation.get("script_path")) if p]
            candidates = [a for a in result.assets if a.product_id == detection["agent_id"]
                          and a.platform_context == context and paths
                          and (a.owner == "system" or a.owner == observation.get("owner"))
                          and (a.asset_id == observation.get("asset_id") or
                               any(_under(p, root) for p in paths for root in [a.install_path, *a.related_paths]))]
            # A stale installation is still eligible for correlation, but not deletion inference.
            if candidates:
                for asset in candidates:
                    asset.running = True
                    if observation.get("pid") not in asset.pids:
                        asset.pids.append(observation["pid"])
                    for evidence in observation.get("network_evidence", []):
                        if evidence not in asset.evidence:
                            asset.evidence.append(evidence)
                continue
            path = observation.get("script_path") or observation.get("exe") or f"pid:{observation.get('pid')}"
            entry = by_id(detection["agent_id"])
            kind = "ide_extension" if any(e["type"] == "ide_extension" for e in detection["evidence"]) else entry.get("kind", "cli")
            if kind == "ide_extension" and not any(e["type"] == "ide_extension" for e in detection["evidence"]):
                kind = "cli"  # e.g. Cline/Continue now also ship independently as CLI tools
            result.assets.append(Asset(
                entry["id"], entry["name"], kind, path, observation.get("owner") or "unknown",
                "runtime", "runtime_observation", installed=None, running=True,
                pids=[observation["pid"]], evidence=[e for e in detection["evidence"] if "network" not in e]
                + observation.get("network_evidence", []),
                confidence=detection["confidence"], platform_context=context,
            ))
    result.assets = merge_assets(result.assets)
    for asset in result.assets:
        asset.authorization = policy.classify(asset.to_dict())
    return result


class InventoryState:
    """Retain previous assets while their particular collection surface is unavailable."""
    def __init__(self):
        self.assets: dict[str, Asset] = {}

    def update(self, snapshot: Inventory) -> tuple[Inventory, list[tuple[str, dict]]]:
        result = copy.deepcopy(snapshot)
        current = {a.asset_id: a for a in result.assets}
        events = []
        for ident, previous in self.assets.items():
            if ident in current:
                continue
            coverage = snapshot.coverage.get(previous.scope)
            if coverage is None or coverage["status"] != "ok":
                retained = copy.deepcopy(previous)
                retained.stale, retained.running = True, None
                retained.pids = []
                current[ident] = retained
            else:
                event_type = "asset_removed" if previous.installed is True else "runtime_observation_ended"
                events.append((event_type, previous.to_dict()))
        for ident, asset in current.items():
            previous = self.assets.get(ident)
            if previous is None:
                events.append(("asset_discovered", asset.to_dict()))
            elif asset.to_dict() != previous.to_dict():
                events.append(("asset_changed", asset.to_dict()))
        self.assets = current
        result.assets = list(current.values())
        return result, events
