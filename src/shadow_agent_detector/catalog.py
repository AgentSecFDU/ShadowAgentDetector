"""Validated product identities shared by installation and runtime discovery."""
from __future__ import annotations

import json
import platform
import re
from functools import lru_cache
from importlib.resources import files


@lru_cache(maxsize=1)
def load_catalog() -> tuple[dict, ...]:
    entries = json.loads(files(__package__).joinpath("fingerprints.json").read_text(encoding="utf-8"))
    ids: set[str] = set()
    indexes: dict[tuple[str, str], str] = {}
    for entry in entries:
        ident = entry["id"]
        if not isinstance(ident, str) or not ident or ident in ids:
            raise ValueError("Invalid or duplicate product id")
        ids.add(ident)
        for key in ("packages", "bundle_ids", "extension_ids", "browser_extension_ids", "windows_names",
                    "windows_package_ids", "windows_uninstall_keys", "desktop_ids", "binary_paths", "process_paths"):
            if not isinstance(entry.get(key, []), list):
                raise ValueError(f"{ident} {key} must be an array")
            for value in entry.get(key, []):
                if not isinstance(value, str) or not value:
                    raise ValueError(f"{ident} {key} contains an invalid identifier")
                index = (key, normalize_identifier(key, value))
                if index in indexes and indexes[index] != ident:
                    raise ValueError(f"Ambiguous {key}: {value}")
                indexes[index] = ident
    return tuple(entries)


def normalize_identifier(field: str, value: str) -> str:
    if field in {"bundle_ids", "binary_paths", "process_paths"} or field == "packages" and value.startswith("npm:"):
        return value
    if field == "packages" and value.startswith("pypi:"):
        return "pypi:" + re.sub(r"[-_.]+", "-", value[5:]).lower()
    return value.casefold()


def applicable(record: dict, system: str | None = None) -> bool:
    system = {"Darwin": "darwin", "Windows": "windows", "Linux": "linux"}.get(system or platform.system(), system)
    route = record["platform"]
    return (route == "all" or route == system or route == "posix" and system in {"darwin", "linux"}) and system in record["platforms"]


@lru_cache(maxsize=4096)
def lookup(field: str, value: str, system: str | None = None) -> dict | None:
    value = normalize_identifier(field, value)
    for entry in load_catalog():
        if value not in {normalize_identifier(field, item) for item in entry.get(field, [])}:
            continue
        records = [r for r in entry.get("arthur_identifiers", []) if r["field"] == field
                   and normalize_identifier(field, r["mapped_value"]) == value]
        if not records or any(applicable(r, system) for r in records):
            return entry
    return None


def evidence(entry: dict, field: str, value: str, kind: str, path: str | None = None) -> dict:
    result = {"type": kind, "identity": value}
    if path:
        result["path"] = path
    records = [r for r in entry.get("arthur_identifiers", []) if r["field"] == field
               and normalize_identifier(field, r["mapped_value"]) == normalize_identifier(field, value)]
    if records:
        result["catalog_provenance"] = [{"source": "arthur-ai/ai-detection-spec", "commit": r["commit"],
                                          "route": r["route"], "status": r["status"], "proof": r["proof"]}
                                         for r in records]
    return result


def by_id(product_id: str) -> dict:
    return next(entry for entry in load_catalog() if entry["id"] == product_id)
