"""Read only explicitly catalogued vendor locations; no whole-disk traversal."""
from __future__ import annotations

import os
from pathlib import Path

from ..catalog import applicable, evidence, load_catalog
from ..models import Asset, Inventory, normalize_path
from ..path_rules import expand_home, identity_root
from .common import Reader, safe_directory


def collect_known_paths(reader: Reader, result: Inventory, home: Path, owner: str, system: str) -> None:
    for entry in load_catalog():
        for record in entry.get("arthur_identifiers", []):
            if record["route"] not in {"binaries", "process_paths", "state_dirs"} or not applicable(record, system):
                continue
            template = record["value"]
            try:
                path = Path(expand_home(template, str(home)))
            except ValueError:
                reader.fail("catalog_paths", "invalid_home_path_rule")
                continue
            scope = f"known_paths:{owner}:{path}"
            reader.begin(scope)
            if record["route"] == "state_dirs":
                if safe_directory(path, reader, scope):
                    result.review_queue.append({"kind": "state_directory", "path": str(path), "owner": owner,
                                                "suspected_product_id": entry["id"], "reason": "state_directory_only"})
                continue
            # Process-only prefixes are used for matching live observations, not to infer installation.
            if record["route"] == "process_paths":
                continue
            try:
                if not path.exists():
                    continue
                candidates = reader.children(path, scope) if safe_directory(path) else [path]
                for candidate in candidates:
                    real = candidate.resolve(strict=True)
                    if not real.is_file():
                        continue
                    # On POSIX the artifact must actually be executable, not a backup text file.
                    if system != "Windows" and not os.access(real, os.X_OK):
                        continue
                    proof = evidence(entry, "binary_paths", template, "catalog_path", str(path))
                    existing = next((asset for asset in result.assets if asset.product_id == entry["id"]
                                     and asset.owner in {owner, "system"} and asset.asset_type not in {"ide_extension", "browser_extension"}
                                     and (normalize_path(str(real)) == normalize_path(asset.install_path)
                                          or normalize_path(str(real)).startswith(normalize_path(asset.install_path) + "/"))), None)
                    if existing:
                        existing.evidence.append(proof)
                        continue
                    result.assets.append(Asset(
                        entry["id"], entry["name"], "cli", str(real), owner, scope, "catalog_vendor_path",
                        identity_path=identity_root(template, home, path), confidence="medium",
                        evidence=[proof],
                    ))
            except OSError:
                reader.fail(scope, "catalog_path_unreadable")
