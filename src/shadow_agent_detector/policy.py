"""Local tenant policy. Explicit deny takes precedence over every allow rule."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_APPROVED = frozenset({"opencode", "openclaw", "claude-code"})


def _strings(value, field: str) -> frozenset[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"policy {field} must be an array of nonempty strings")
    return frozenset(value)


@dataclass(frozen=True)
class Policy:
    approved: frozenset[str] = DEFAULT_APPROVED
    forbidden: frozenset[str] = frozenset()
    rules: tuple[dict, ...] = ()

    @classmethod
    def load(cls, path: str | None = None) -> "Policy":
        if path is None:
            return cls()
        file = Path(path)
        with file.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("policy exceeds 1 MiB")
        data = json.loads(raw)
        if not isinstance(data, dict) or set(data) - {"approved", "forbidden", "rules"}:
            raise ValueError("policy has unknown fields or is not an object")
        approved = _strings(data.get("approved", []), "approved")
        forbidden = _strings(data.get("forbidden", []), "forbidden")
        rules = data.get("rules", [])
        if not isinstance(rules, list):
            raise ValueError("policy rules must be an array")
        for rule in rules:
            if not isinstance(rule, dict) or set(rule) - {
                "action", "product_id", "extension_id", "asset_type", "versions", "owners", "host_editor"
            } or rule.get("action") not in {"allow", "deny"}:
                raise ValueError("invalid policy rule")
            if not (rule.get("product_id") or rule.get("extension_id")):
                raise ValueError("policy rule needs product_id or extension_id")
            for key, value in rule.items():
                if key in {"versions", "owners"}:
                    _strings(value, key)
                elif not isinstance(value, str) or not value:
                    raise ValueError(f"invalid policy rule field {key}")
        return cls(approved, forbidden, tuple(rules))

    @staticmethod
    def _match(rule: dict, asset: dict, *, version: bool = True) -> bool:
        for field in ("product_id", "extension_id", "asset_type", "host_editor"):
            if field in rule and rule[field] != asset.get(field):
                return False
        if "owners" in rule and asset.get("owner") not in rule["owners"]:
            return False
        return not version or "versions" not in rule or asset.get("version") in rule["versions"]

    def classify(self, asset: dict) -> str:
        ident = asset.get("product_id", asset.get("agent_id"))
        asset = {**asset, "product_id": ident}
        rules = [r for r in self.rules if self._match(r, asset)]
        if ident in self.forbidden or any(r["action"] == "deny" for r in rules):
            return "forbidden"
        # A version-specific deny cannot be ruled out while the version is unknown.
        if asset.get("version") is None and any(
            r["action"] == "deny" and "versions" in r and self._match(r, asset, version=False)
            for r in self.rules
        ):
            return "unknown"
        if ident in self.approved or any(r["action"] == "allow" for r in rules):
            return "approved"
        addressed = bool(self.approved) or any(
            r["action"] == "allow" and self._match(r, asset, version=False) for r in self.rules
        )
        return "unsanctioned" if addressed else "unknown"
