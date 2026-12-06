"""Installed VS Code-family extensions, identified from manifests, not folder names.

Reading an extension manifest establishes neither activation nor AI usage.
"""
from __future__ import annotations

from pathlib import Path

from ..catalog import evidence, lookup
from ..models import Asset, Inventory
from .common import Reader, safe_directory

EDITOR_ROOTS = {
    "vscode": ".vscode/extensions",
    "vscode-insiders": ".vscode-insiders/extensions",
    "vscode-server": ".vscode-server/extensions",
    "cursor": ".cursor/extensions",
    "windsurf": ".windsurf/extensions",
    "trae": ".trae/extensions",
    "vscodium": ".vscode-oss/extensions",
    "kiro": ".kiro/extensions",
}


def collect_extensions(reader: Reader, result: Inventory, home: Path, owner: str,
                       roots: list[tuple[str, Path]] | None = None) -> None:
    roots = roots if roots is not None else [(editor, home / path) for editor, path in EDITOR_ROOTS.items()]
    for editor, root in roots:
        scope = f"extensions:{owner}:{editor}:{root}"
        reader.begin(scope)
        obsolete = reader.json(root / ".obsolete", scope)
        if obsolete is not None and not isinstance(obsolete, dict):
            reader.fail(scope, "invalid_obsolete_index")
            obsolete = {}
        for folder in reader.children(root, scope):
            if folder.is_symlink():
                reader.fail(scope, "linked_extension_not_followed")
                continue
            if not safe_directory(folder, reader, scope) or folder.name.startswith("."):
                continue
            if (obsolete or {}).get(folder.name) is True:
                continue
            manifest = reader.json(folder / "package.json", scope)
            if not isinstance(manifest, dict):
                # Missing/corrupt metadata must not become a folder-name identity.
                reader.fail(scope, "extension_manifest_unavailable")
                continue
            publisher, name = manifest.get("publisher"), manifest.get("name")
            if not all(isinstance(v, str) and v for v in (publisher, name)):
                reader.fail(scope, "invalid_extension_identity")
                continue
            ident = f"{publisher}.{name}".casefold()
            entry = lookup("extension_ids", ident)
            if entry is None:
                categories = manifest.get("categories", [])
                if isinstance(categories, list) and "AI" in categories:
                    result.review_queue.append({"kind": "ide_extension", "path": str(folder),
                                                "owner": owner, "host_editor": editor,
                                                "identity": ident, "reason": "uncatalogued_ai_category"})
                continue
            version = manifest.get("version")
            try:
                canonical_folder, canonical_root = folder.resolve(strict=True), root.resolve(strict=True)
            except OSError:
                reader.fail(scope, "extension_path_unavailable")
                continue
            result.assets.append(Asset(
                product_id=entry["id"], product_name=entry["name"], asset_type="ide_extension",
                install_path=str(canonical_folder), identity_path=str(canonical_root / ident), owner=owner,
                scope=scope, install_method="editor_extension", host_editor=editor, extension_id=ident,
                version=str(version) if isinstance(version, (str, int, float)) else None,
                evidence=[evidence(entry, "extension_ids", ident, "extension_manifest", str(folder / "package.json"))],
            ))
