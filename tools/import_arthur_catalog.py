"""Adapt a proof-carrying ai-detection-spec/0.2 catalog without executing its matcher.

python tools/import_arthur_catalog.py /path/to/catalog.json

Input is the upstream strict JSON export, not a YAML file or an endpoint scan.
PyYAML/osquery/telemetry are deliberately not dependencies of our endpoint.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALIASES = {"codex-cli": "openai-codex", "copilot-cli": "github-copilot", "grok": "grok-cli"}
FIELDS = {"bundle_ids": "bundle_ids", "homebrew": "packages", "npm": "packages", "pypi": "packages",
          "vscode_extensions": "extension_ids", "extension_ids": "browser_extension_ids",
          "desktop_ids": "desktop_ids", "msix_families": "windows_package_ids",
          "uninstall_keys": "windows_uninstall_keys", "deb_packages": "packages", "rpm_packages": "packages",
          "binaries": "binary_paths", "process_paths": "process_paths", "state_dirs": "state_paths"}
PREFIXES = {"homebrew": "brew:", "npm": "npm:", "pypi": "pypi:", "deb_packages": "deb:", "rpm_packages": "rpm:"}
IDE_IDS = {"cursor", "windsurf", "antigravity", "kiro", "trae", "zed"}


def product_id(source: dict, identifier: dict) -> str:
    # Existing CLI and extension IDs are already used in deployed policies.
    if source["id"] == "kilo-code" and identifier["route"] in {"npm", "homebrew", "binaries", "process_paths"}:
        return "kilo-cli"
    return ALIASES.get(source["id"], source["id"])


def adapt(document: dict, existing: list[dict]) -> tuple[list[dict], dict]:
    if document.get("format") != "ai-detection-spec/0.2":
        raise ValueError("Unsupported ai-detection-spec format")
    commit = document.get("source", {}).get("commit", "")
    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        raise ValueError("Catalog must name its pinned source commit")
    entries = {entry["id"]: copy.deepcopy(entry) for entry in existing}
    # Repeat imports replace only our previously derived Arthur additions.
    for entry in entries.values():
        for record in entry.pop("arthur_identifiers", []):
            field, value = record["field"], record["mapped_value"]
            if record.get("added") and value in entry.get(field, []):
                entry[field].remove(value)
    owners = {}
    supported, skipped, superseded = 0, {}, 0
    for source in document["agents"]:
        for identifier in source["identifiers"]:
            route_name, value = identifier["route"], identifier["value"]
            route = document["routes"][route_name]
            if route.get("retired"):
                continue
            if identifier["status"] not in {"current", "superseded"}:
                raise ValueError("Unknown identifier lifecycle status")
            if identifier["status"] == "current" and not identifier.get("proof"):
                raise ValueError(f"Unproved current identifier: {source['id']} {route_name}")
            if route_name not in FIELDS:
                skipped[route_name] = skipped.get(route_name, 0) + 1
                continue
            if not isinstance(value, str) or not value:
                raise ValueError("Identifier must be a nonempty string")
            field = FIELDS[route_name]
            mapped = PREFIXES.get(route_name, "") + value
            ident = product_id(source, identifier)
            if field == "packages" and mapped.startswith("npm:"):
                # npm package names are already canonical and are not path substrings.
                mapped = "npm:" + value
            kind = "browser_extension" if source["classification"] == "Browser agent" else (
                "ai_browser" if source["classification"] == "AI browser" else
                "ai_ide" if ident in IDE_IDS else "desktop" if source["classification"] == "Desktop assistant" else
                "ide_extension" if route_name == "vscode_extensions" and not any(
                    i["route"] in {"npm", "pypi", "binaries", "bundle_ids"} for i in source["identifiers"]
                ) else "desktop" if route_name == "bundle_ids" else "cli")
            target = entries.setdefault(ident, {"id": ident, "name": source["name"], "kind": kind,
                                               "process_names": [], "markers": []})
            owner_key = (field, mapped.casefold())
            if owner_key in owners and owners[owner_key] != ident:
                raise ValueError(f"Ambiguous imported identity: {mapped}")
            owners[owner_key] = ident
            # Proven upstream mappings supersede a conflicting older catalog alias (e.g. brew:claude).
            for other_id, other in entries.items():
                if other_id != ident and mapped in other.get(field, []):
                    other[field].remove(mapped)
            target.setdefault(field, [])
            added = mapped not in target[field]
            if added:
                target[field].append(mapped)
                target[field].sort()
            target.setdefault("arthur_identifiers", []).append({
                "field": field, "mapped_value": mapped, "route": route_name,
                "value": value, "match": route["match"], "platform": route["platform"],
                "platforms": source["platforms"], "status": identifier["status"], "proof": identifier.get("proof", []),
                "source_agent_id": source["id"], "commit": commit, "added": added,
            })
            if route_name == "bundle_ids":
                target["app_kind"] = "ai_browser" if kind == "ai_browser" else "ai_ide" if ident in IDE_IDS else "desktop"
            supported += 1
            superseded += identifier["status"] == "superseded"
    # Normalize proof order and fields so repeated imports produce identical output.
    for target in entries.values():
        if "arthur_identifiers" in target:
            target["arthur_identifiers"].sort(key=lambda i: (i["route"], i["value"]))
    stats = {"source_commit": commit, "source_agents": len(document["agents"]),
             "source_identifiers": sum(len(a["identifiers"]) for a in document["agents"]),
             "adapted_identifiers": supported, "superseded_identifiers_retained": superseded,
             "unsupported_routes": skipped, "products": len(entries),
             "local_additions": sum("local_verification" in entry for entry in entries.values())}
    return list(entries.values()), stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path)
    args = parser.parse_args()
    destination = ROOT / "src/shadow_agent_detector/fingerprints.json"
    document = json.loads(args.catalog.read_text(encoding="utf-8"))
    updated, report = adapt(document, json.loads(destination.read_text(encoding="utf-8")))
    destination.write_text(json.dumps(updated, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (destination.parent / "catalog_sources.json").write_text(json.dumps({
        "arthur": report, "note": "Adapted catalog only; not an osquery binding or complete spec implementation."
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
