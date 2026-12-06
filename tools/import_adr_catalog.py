"""Merge the pinned Apache-2.0 ADR catalog into our existing product identities.

Usage: python tools/import_adr_catalog.py /path/to/ADR/Discovery/adr_discovery/catalog/catalog.json
Review the generated diff before shipping a new upstream catalog.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

DESTINATION = Path(__file__).resolve().parents[1] / "src/shadow_agent_detector/fingerprints.json"
ALIASES = {"codex-cli": "openai-codex", "github-copilot-cli": "github-copilot"}
KINDS = {"cli_agent": "cli", "app": "desktop", "extension": "ide_extension"}
IDE_IDS = {"cursor", "windsurf", "kiro", "trae", "zed", "antigravity"}
WINDOWS_NAMES = {
    "cursor": ["Cursor"], "windsurf": ["Windsurf"], "kiro": ["Kiro"], "trae": ["Trae"],
    "claude-desktop": ["Claude"], "chatgpt-desktop": ["ChatGPT"], "antigravity": ["Antigravity"],
    "zed": ["Zed"], "perplexity-desktop": ["Perplexity"], "open-webui": ["Open WebUI"],
}


def main():
    upstream = json.loads(Path(sys.argv[1]).read_text())
    entries = {entry["id"]: entry for entry in json.loads(DESTINATION.read_text())}
    for source in upstream["entries"]:
        if source["kind"] not in KINDS or source["id"] in {"vscode", "jetbrains-ai"}:
            continue
        ident = ALIASES.get(source["id"], source["id"])
        target = entries.setdefault(ident, {"id": ident, "name": source["name"], "process_names": [], "markers": []})
        target["kind"] = "ai_ide" if ident in IDE_IDS else KINDS[source["kind"]]
        for key in ("packages", "bundle_ids", "desktop_ids", "extension_ids"):
            values = source.get("fingerprints", {}).get(key, [])
            if key == "packages":
                values += source.get("proofs", {}).get("provenance", [])
                values = [v.replace("pip:", "pypi:") for v in values]
            if values:
                target[key] = sorted(set(target.get(key, []) + values))
        # New CLI identities are also available to the existing runtime scanner.
        if source["kind"] == "cli_agent":
            binaries = source.get("fingerprints", {}).get("binaries", [])
            target["process_names"] = sorted(set(target.get("process_names", []) + binaries + [v + ".exe" for v in binaries]))
        target["upstream"] = "uber/ADR@6b33dffecd719708c435f772c9e93f1210944e31"
    for ident, entry in entries.items():
        entry.setdefault("kind", "ai_ide" if ident in IDE_IDS else "cli")
        if ident in WINDOWS_NAMES:
            entry["windows_names"] = WINDOWS_NAMES[ident]
        if entry.get("packages"):
            entry["packages"] = sorted(set(entry["packages"] + [
                "pypi:" + value.split(":", 1)[1] for value in entry["packages"]
                if value.startswith(("pipx:", "uv:"))
            ]))
            for package in entry["packages"]:
                if package.startswith("npm:"):
                    name = package[4:]
                    if name.startswith("@") or "-" in name:
                        entry["markers"] = sorted(set(entry.get("markers", []) + [name]))
    # User-supplied source rules that predate ADR remain first-class entries.
    entries["openclaw"]["packages"] = ["npm:openclaw", "npm:clawdbot", "npm:moltbot"]
    entries["kiro"]["bundle_ids"] = ["dev.kiro.desktop"]
    entries["github-copilot"]["kind"] = "cli"  # same product; CLI and extension are separate assets
    for ident in ("cursor", "windsurf", "trae", "kiro"):
        entry = entries[ident]
        entry["windows_names"] = sorted(set(entry["windows_names"] + [entry["name"] + " (User)"]))
    entries["chatgpt-desktop"]["windows_names"] = ["ChatGPT", "OpenAI.ChatGPT-Desktop"]
    for ident in ("cursor", "windsurf", "antigravity"):
        entries[ident]["packages"] = sorted(set(entries[ident].get("packages", []) + ["deb:" + ident, "rpm:" + ident]))
    DESTINATION.write_text(json.dumps(list(entries.values()), ensure_ascii=False, indent=2) + "\n")
    print(f"Merged {len(entries)} product identities")


if __name__ == "__main__":
    main()
