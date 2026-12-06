"""Native application and OS package registries. All subprocesses are fixed helpers."""
from __future__ import annotations

import configparser
import json
import os
import plistlib
import shlex
import subprocess
from pathlib import Path
from xml.parsers.expat import ExpatError

from ..catalog import evidence, lookup
from ..models import Asset, Inventory
from .common import Reader, safe_directory


def collect_macos(reader: Reader, result: Inventory, root: Path, owner: str) -> None:
    scope = f"applications:{owner}:{root}"
    reader.begin(scope)
    for app in reader.children(root, scope):
        if app.suffix != ".app" or not safe_directory(app, reader, scope):
            continue
        raw = reader.read(app / "Contents/Info.plist", scope)
        if raw is None:
            reader.fail(scope, "application_manifest_unavailable")
            continue
        try:
            info = plistlib.loads(raw)
            if not isinstance(info, dict):
                raise ValueError("not a plist object")
        except (ValueError, plistlib.InvalidFileException, TypeError, ExpatError):
            reader.fail(scope, "invalid_application_manifest")
            continue
        ident = info.get("CFBundleIdentifier")
        if not isinstance(ident, str):
            continue
        entry = lookup("bundle_ids", ident, "Darwin")
        if entry:
            version = info.get("CFBundleShortVersionString") or info.get("CFBundleVersion")
            result.assets.append(Asset(
                entry["id"], entry["name"], entry.get("app_kind", entry["kind"]), str(app), owner, scope, "app_bundle",
                version=str(version) if version is not None else None,
                evidence=[evidence(entry, "bundle_ids", ident, "bundle_id", str(app))],
            ))


def windows_app_record(reader: Reader, result: Inventory, row: dict, scope: str, owner: str) -> None:
    """Shared adapter for Uninstall records and AppX PackageFamilyName records."""
    name = row.get("DisplayName") or row.get("Name") or ""
    ident = row.get("PackageFamilyName") or ""
    if not isinstance(name, str) or not isinstance(ident, str):
        return
    key = str(row.get("RegistryKey", "")).rsplit("\\", 1)[-1]
    channels = [("windows_uninstall_keys", key), ("windows_package_ids", ident), ("windows_names", name)]
    hits = [(field, value, lookup(field, value, "Windows")) for field, value in channels if value]
    products = {entry["id"] for _, _, entry in hits if entry}
    if len(products) > 1:
        reader.fail(scope, "application_identity_conflict")
        result.review_queue.append({"kind": "application", "identity": key or ident or name,
                                    "reason": "application_identity_conflict", "owner": owner})
        return
    chosen = next(((field, value, entry) for field, value, entry in hits if entry), None)
    entry = chosen[2] if chosen else None
    if not entry:
        return
    location = row.get("InstallLocation") or ""
    if not location:
        # Keep the registry identity without inventing an executable from DisplayIcon.
        location = "registry:" + str(row.get("RegistryKey") or ident or name)
    version = row.get("DisplayVersion") or row.get("Version")
    result.assets.append(Asset(
        entry["id"], entry["name"], entry.get("app_kind", entry.get("kind", "desktop")), str(location), owner, scope,
        "appx" if ident else "uninstall_registry", version=str(version) if version is not None else None,
        evidence=[evidence(entry, chosen[0], chosen[1], "application_registry")],
    ))


def helper(reader: Reader, scope: str, argv: list[str]) -> str | None:
    if not reader.allowed(scope):
        return None
    try:
        ran = subprocess.run(argv, capture_output=True, timeout=5, check=False)
        if ran.returncode or len(ran.stdout) > 8 * 1024 * 1024:
            reader.fail(scope, "helper_failed_or_output_truncated")
            return None
        return ran.stdout.decode("utf-8-sig")
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        reader.fail(scope, "helper_unavailable")
        return None


def collect_windows(reader: Reader, result: Inventory, owner: str) -> None:
    import winreg

    key_name = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive, label, record_owner in ((winreg.HKEY_LOCAL_MACHINE, "HKLM", "system"),
                                     (winreg.HKEY_CURRENT_USER, "HKCU", owner)):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            scope = f"applications:{record_owner}:{label}:{view}"
            reader.begin(scope)
            try:
                with winreg.OpenKey(hive, key_name, 0, winreg.KEY_READ | view) as key:
                    count = winreg.QueryInfoKey(key)[0]
                    for index in range(count):
                        if not reader.allowed(scope):
                            break
                        reader.entries += 1
                        try:
                            child_name = winreg.EnumKey(key, index)
                            row = {"RegistryKey": label + "\\" + key_name + "\\" + child_name}
                            with winreg.OpenKey(key, child_name) as child:
                                for field in ("DisplayName", "DisplayVersion", "InstallLocation", "Publisher"):
                                    try:
                                        row[field] = winreg.QueryValueEx(child, field)[0]
                                    except FileNotFoundError:
                                        pass
                            windows_app_record(reader, result, row, scope, record_owner)
                        except OSError:
                            reader.fail(scope, "registry_record_unreadable")
            except FileNotFoundError:
                pass
            except OSError:
                reader.fail(scope, "registry_unreadable")
    scope = f"applications:{owner}:appx"
    reader.begin(scope)
    script = ("[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
              "Get-AppxPackage | Select-Object Name,PackageFamilyName,InstallLocation,"
              "@{n='Version';e={$_.Version.ToString()}} | ConvertTo-Json -Compress")
    powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    raw = helper(reader, scope, [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script])
    if raw:
        try:
            rows = json.loads(raw)
            for row in rows if isinstance(rows, list) else [rows]:
                if isinstance(row, dict):
                    windows_app_record(reader, result, row, scope, owner)
        except ValueError:
            reader.fail(scope, "invalid_appx_response")


def collect_desktop_files(reader: Reader, result: Inventory, root: Path, owner: str) -> None:
    scope = f"applications:{owner}:{root}"
    reader.begin(scope)
    for path in reader.children(root, scope):
        if path.suffix != ".desktop":
            continue
        raw = reader.read(path, scope)
        if raw is None:
            continue
        try:
            config = configparser.ConfigParser(interpolation=None, strict=False)
            config.read_string(raw.decode("utf-8"))
            section = config["Desktop Entry"]
            if section.get("Hidden", "false").lower() == "true":
                continue
            entry = lookup("desktop_ids", path.stem, "Linux") or lookup("desktop_ids", path.name, "Linux")
            if not entry:
                continue
            argv = shlex.split(section.get("Exec", ""))
            executable = argv[0] if argv and argv[0].startswith("/") else None
            if executable and not Path(executable).is_file():
                continue
            result.assets.append(Asset(
                entry["id"], entry["name"], entry.get("app_kind", entry["kind"]), executable or str(path), owner,
                scope, "desktop_entry", identity_path=str(path),
                evidence=[evidence(entry, "desktop_ids", path.name, "desktop_id", str(path))],
            ))
        except (ValueError, UnicodeError, KeyError, configparser.Error):
            reader.fail(scope, "invalid_desktop_entry")


def collect_linux_packages(reader: Reader, result: Inventory, status: Path = Path("/var/lib/dpkg/status")) -> None:
    scope = "packages:system:os"
    reader.begin(scope)
    raw = reader.read(status, scope, limit=16 * 1024 * 1024)
    records = []
    if raw is not None:
        for block in raw.decode("utf-8", errors="replace").split("\n\n"):
            row = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(" "))
            if row.get("Status") == "install ok installed":
                records.append(("deb", row.get("Package", ""), row.get("Version")))
    elif Path("/usr/bin/rpm").is_file():
        output = helper(reader, scope, ["/usr/bin/rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
        if output:
            records = [("rpm", *line.split("\t", 1)) for line in output.splitlines() if "\t" in line]
    else:
        reader.fail(scope, "os_package_database_unavailable")
    for manager, name, version in records:
        entry = lookup("packages", f"{manager}:{name}", "Linux")
        if not entry:
            continue
        # Link to a desktop install where its registry evidence already identifies it.
        existing = next((a for a in result.assets if a.product_id == entry["id"] and a.owner == "system"), None)
        if existing:
            existing.version = existing.version or version
            existing.evidence.append(evidence(entry, "packages", f"{manager}:{name}", "package_record"))
            continue
        result.assets.append(Asset(
            entry["id"], entry["name"], entry.get("kind", "cli"), f"package:{manager}:{name}",
            "system", scope, manager, version=version,
            evidence=[evidence(entry, "packages", f"{manager}:{name}", "package_record")],
        ))
