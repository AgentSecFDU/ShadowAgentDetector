"""Read language-package metadata and CLI launchers without invoking runtimes."""
from __future__ import annotations

import email.parser
import configparser
import re
import shlex
from pathlib import Path

from ..catalog import evidence, lookup, load_catalog
from ..models import Asset, Inventory
from .common import Reader, safe_directory


def _asset(reader: Reader, result: Inventory, package: dict, manager: str, root: Path,
           owner: str, scope: str) -> None:
    name = package.get("name")
    if not isinstance(name, str):
        return
    entry = lookup("packages", f"{manager}:{name}")
    if not entry:
        return
    version = package.get("version")
    try:
        canonical = root.resolve(strict=True)
    except OSError:
        reader.fail(scope, "package_path_unreadable")
        return
    result.assets.append(Asset(
        product_id=entry["id"], product_name=entry["name"], asset_type="cli" if manager == "npm" else entry.get("kind", "cli"),
        install_path=str(canonical), identity_path=str(canonical), owner=owner, scope=scope, install_method=manager,
        version=str(version) if isinstance(version, (str, int, float)) else None,
        evidence=[evidence(entry, "packages", f"{manager}:{name}", "package_record", str(root))],
    ))


def collect_npm(reader: Reader, result: Inventory, root: Path, owner: str) -> None:
    scope = f"npm:{owner}:{root}"
    reader.begin(scope)
    for item in reader.children(root, scope):
        if item.is_symlink():
            reader.fail(scope, "linked_package_not_followed")
            continue
        if not safe_directory(item, reader, scope) or item.name.startswith("."):
            continue
        packages = reader.children(item, scope) if item.name.startswith("@") else [item]
        for package in packages:
            if package.is_symlink():
                reader.fail(scope, "linked_package_not_followed")
                continue
            if not safe_directory(package, reader, scope):
                continue
            manifest = reader.json(package / "package.json", scope)
            if isinstance(manifest, dict):
                _asset(reader, result, manifest, "npm", package, owner, scope)
            else:
                reader.fail(scope, "package_manifest_unavailable")


def collect_python(reader: Reader, result: Inventory, root: Path, owner: str,
                   install_method: str = "pypi") -> None:
    scope = f"python:{owner}:{root}"
    reader.begin(scope)
    for info in reader.children(root, scope):
        if not info.name.endswith((".dist-info", ".egg-info")) or not safe_directory(info, reader, scope):
            continue
        raw = reader.read(info / "METADATA", scope) or reader.read(info / "PKG-INFO", scope)
        if raw is None:
            reader.fail(scope, "distribution_metadata_unavailable")
            continue
        metadata = email.parser.BytesParser().parsebytes(raw, headersonly=True)
        name = metadata.get("Name", "")
        name = re.sub(r"[-_.]+", "-", name).lower()
        entry = lookup("packages", f"pypi:{name}")
        if entry is None:
            continue
        related = []
        modules = reader.read(info / "top_level.txt", scope, limit=65536)
        if modules:
            for module in modules.decode("utf-8", errors="replace").splitlines():
                dedicated = {p.removesuffix(".exe").replace("-", "_") for p in entry.get("process_names", [])}
                if module in dedicated and re.fullmatch(r"[A-Za-z_]\w*", module) and safe_directory(root / module, reader, scope):
                    related.append(str(root / module))
        # Bind console scripts to this distribution, never to its shared Python interpreter.
        points = reader.read(info / "entry_points.txt", scope, limit=65536)
        if points:
            try:
                parser = configparser.ConfigParser(interpolation=None)
                parser.read_string(points.decode("utf-8"))
                environment = root.parent.parent if root.parent.name.casefold() == "lib" else root.parents[2]
                for script_name in parser["console_scripts"] if parser.has_section("console_scripts") else []:
                    if script_name not in {p.removesuffix(".exe") for p in entry.get("process_names", [])}:
                        continue
                    for folder in ("bin", "Scripts"):
                        for suffix in ("", ".exe"):
                            launcher = environment / folder / (script_name + suffix)
                            if launcher.is_file():
                                related.append(str(launcher.resolve()))
            except (ValueError, UnicodeError, OSError, IndexError, configparser.Error):
                reader.fail(scope, "python_entry_points_unreadable")
        # Metadata directory is package-specific; the site-packages directory is shared.
        result.assets.append(Asset(
            product_id=entry["id"], product_name=entry["name"], asset_type="cli",
            install_path=str(info), identity_path=str(root / re.sub(r"[-_.]+", "-", metadata.get("Name", "")).lower()), version=metadata.get("Version"),
            owner=owner, scope=scope, install_method=install_method,
            related_paths=related,
            evidence=[evidence(entry, "packages", f"pypi:{name}", "package_record", str(info))],
        ))


def package_roots(reader: Reader, home: Path, owner: str, system: str) -> tuple[list[Path], list[Path]]:
    """Known user roots plus bounded version-manager enumeration."""
    scope = f"package_roots:{owner}:{home}"
    reader.begin(scope)
    npm = [home / ".npm-global/lib/node_modules", home / ".local/lib/node_modules",
           home / "AppData/Roaming/npm/node_modules", home / ".bun/install/global/node_modules"]
    python = []
    for base in (home / ".nvm/versions/node", home / ".local/share/fnm/node-versions",
                 home / "AppData/Roaming/nvm", home / "AppData/Local/fnm/node-versions"):
        for version in reader.children(base, scope):
            if safe_directory(version, reader, scope):
                npm.extend([version / "lib/node_modules", version / "installation/lib/node_modules",
                            version / "node_modules"])
    for base in (home / ".local/lib", home / "Library/Python", home / "AppData/Roaming/Python"):
        for version in reader.children(base, scope):
            if safe_directory(version, reader, scope):
                python.extend([version / "site-packages", version / "lib/python/site-packages"])
    for base in (home / ".local/share/pipx/venvs", home / ".local/pipx/venvs", home / ".local/share/uv/tools"):
        for tool in reader.children(base, scope):
            if not safe_directory(tool, reader, scope):
                continue
            python.append(tool / "Lib/site-packages")
            for lib in reader.children(tool / "lib", scope):
                if safe_directory(lib, reader, scope):
                    python.append(lib / "site-packages")
    for base in (home / ".pyenv/versions", home / "AppData/Local/Programs/Python"):
        for environment in reader.children(base, scope):
            if safe_directory(environment, reader, scope):
                python.append(environment / "Lib/site-packages")
                for lib in reader.children(environment / "lib", scope):
                    if lib.name.startswith("python") and safe_directory(lib, reader, scope):
                        python.append(lib / "site-packages")
    return npm, python


def collect_brew(reader: Reader, result: Inventory, cellar: Path) -> None:
    scope = f"brew:system:{cellar}"
    reader.begin(scope)
    for formula in reader.children(cellar, scope):
        entry = lookup("packages", "brew:" + formula.name, "Darwin")
        if not entry or not safe_directory(formula, reader, scope):
            continue
        for version in reader.children(formula, scope):
            if not safe_directory(version, reader, scope):
                continue
            receipt = reader.json(version / "INSTALL_RECEIPT.json", scope)
            if not isinstance(receipt, dict):
                reader.fail(scope, "brew_receipt_unavailable")
                continue
            result.assets.append(Asset(
                entry["id"], entry["name"], entry.get("kind", "cli"), str(version), "system", scope,
                "brew", identity_path=str(formula), version=version.name,
                evidence=[evidence(entry, "packages", "brew:" + formula.name, "package_record", str(version / "INSTALL_RECEIPT.json"))],
            ))


def collect_bin(reader: Reader, result: Inventory, root: Path, owner: str) -> None:
    """Recognize vendor paths/package wrappers; a dedicated filename alone is review-only."""
    scope = f"bin:{owner}:{root}"
    reader.begin(scope)
    for path in reader.children(root, scope):
        relevant = next((entry for entry in load_catalog() if path.name.casefold() in {
            name.casefold() for name in entry.get("process_names", [])
        } and entry.get("kind") == "cli"), None)
        if relevant is None:
            continue
        try:
            real = path.resolve(strict=True)
            if not real.is_file():
                continue
        except OSError:
            reader.fail(scope, "launcher_unreadable")
            continue
        # npm bin links point inside the owning package, possibly several directories deep.
        matched = False
        for parent in list(real.parents)[:6]:
            manifest = reader.json(parent / "package.json", scope)
            if isinstance(manifest, dict) and lookup("packages", f"npm:{manifest.get('name', '')}"):
                _asset(reader, result, manifest, "npm", parent, owner, scope)
                matched = True
                break
        # Native Claude installer: release executable and symlink are the same install.
        if not matched and relevant["id"] == "claude-code" and "/.local/share/claude/versions/" in str(real):
            version = real.name if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+].*)?", real.name) else None
            result.assets.append(Asset(
                relevant["id"], relevant["name"], "cli", str(real), owner, scope, "vendor_installer",
                identity_path=str(real.parent), version=version,
                evidence=[{"type": "installer_layout", "path": str(real)}],
            ))
            matched = True
        if not matched:
            # Read only small Python entry-point scripts. No shell/python/AI binary is executed.
            try:
                raw = reader.read(real, scope, limit=65536) if real.stat().st_size <= 65536 else None
            except OSError:
                reader.fail(scope, "launcher_unreadable")
                continue
            if raw and raw.startswith(b"#!"):
                try:
                    first = raw.decode("utf-8").splitlines()[0][2:]
                    interpreter = Path(shlex.split(first)[0])
                    if not interpreter.is_absolute() or not interpreter.name.startswith("python"):
                        raise ValueError("not a Python environment entrypoint")
                    env = interpreter.parent.parent
                    before = len(result.assets)
                    for lib in reader.children(env / "lib", scope):
                        if lib.name.startswith("python"):
                            collect_python(reader, result, lib / "site-packages", owner)
                    collect_python(reader, result, env / "Lib/site-packages", owner)
                    matched = len(result.assets) > before
                except (ValueError, UnicodeError, IndexError):
                    pass
            if not matched:
                result.review_queue.append({"kind": "cli", "path": str(real), "owner": owner,
                                            "reason": "filename_only", "suspected_product_id": relevant["id"]})
