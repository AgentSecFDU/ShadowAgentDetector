"""Versioned asset records: installation, running and enablement are independent."""
from __future__ import annotations

import hashlib
import os
from dataclasses import asdict, dataclass, field


def normalize_path(path: str) -> str:
    value = path.replace("\\", "/").rstrip("/")
    return value.casefold() if os.name == "nt" or (len(value) > 1 and value[1] == ":") else value


@dataclass
class Asset:
    product_id: str
    product_name: str
    asset_type: str
    install_path: str
    owner: str
    scope: str
    install_method: str
    # identity_path excludes the versioned part of a plugin/package installation.
    identity_path: str = ""
    version: str | None = None
    host_editor: str | None = None
    extension_id: str | None = None
    installed: bool | None = True
    running: bool | None = None
    enabled: bool | None = None
    pids: list[int] = field(default_factory=list)
    authorization: str = "unknown"
    confidence: str = "medium"
    evidence: list[dict] = field(default_factory=list)
    related_paths: list[str] = field(default_factory=list)
    stale: bool = False
    platform_context: str = "host"

    @property
    def asset_id(self) -> str:
        parts = (self.product_id, self.asset_type, self.owner, self.host_editor or "",
                 normalize_path(self.identity_path or self.install_path), self.platform_context)
        return hashlib.sha256("\0".join(parts).encode()).hexdigest()[:32]

    def to_dict(self) -> dict:
        return {"asset_id": self.asset_id, **asdict(self)}


@dataclass
class Inventory:
    assets: list[Asset] = field(default_factory=list)
    coverage: dict[str, dict] = field(default_factory=dict)
    review_queue: list[dict] = field(default_factory=list)
    duration_seconds: float = 0

    @property
    def complete(self) -> bool:
        return all(item["status"] == "ok" for item in self.coverage.values())

    def to_dict(self) -> dict:
        return {"schema_version": 2, "assets": [a.to_dict() for a in self.assets],
                "coverage": self.coverage, "review_queue": self.review_queue,
                "complete": self.complete, "duration_seconds": round(self.duration_seconds, 4)}
