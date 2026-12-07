"""与界面无关的扫描服务：桌面客户端及其他前端共享的单次扫描、统计与事件差分。

输出结构与 ``shadow-agent-detector --once --json`` 保持一致，便于 CLI 导出文件与界面互相读取。
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .inventory import correlate_runtime, discover_installations
from .main import _runtime_policy
from .policy import Policy
from .scanner import scan_snapshot

RISKY_AUTHORIZATIONS = frozenset({"unsanctioned", "forbidden"})


@dataclass
class ScanOptions:
    """一次扫描的参数；默认值对应 ``--once --agent-config``。"""
    include_agent_config: bool = True
    include_system: bool = True
    policy_path: str | None = None
    homes: list[Path] | None = None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_scan(options: ScanOptions | None = None) -> dict[str, Any]:
    """执行安装盘点 + 运行检测 + 运行关联，返回与 CLI JSON 一致的结果字典。"""
    options = options or ScanOptions()
    started = time.monotonic()
    policy = Policy.load(options.policy_path)
    kwargs: dict[str, Any] = {"policy": policy, "include_system": options.include_system,
                              "include_agent_config": options.include_agent_config}
    if options.homes is not None:
        kwargs["homes"] = options.homes
    installations = discover_installations(**kwargs)
    known = [asset.to_dict() for asset in installations.assets]
    agents, reliable = scan_snapshot(known_assets=known)
    agents = _runtime_policy(agents, policy)
    inventory = correlate_runtime(installations, agents, reliable=reliable, policy=policy)
    return {
        "reliable": reliable,
        "agents": agents,
        "inventory": inventory.to_dict(),
        "scanned_at": _now(),
        "scan_seconds": round(time.monotonic() - started, 4),
        "policy": options.policy_path,
    }


def load_result(path: str | Path) -> dict[str, Any]:
    """读取导出的扫描 JSON；兼容不含 inventory 的旧版纯运行检测输出。"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "agents" not in data:
        raise ValueError("不是有效的扫描结果文件：缺少 agents 字段")
    data.setdefault("reliable", True)
    data.setdefault("inventory", {"schema_version": 2, "assets": [], "coverage": {}, "review_queue": [],
                                  "complete": False, "duration_seconds": 0})
    return data


def save_result(result: dict[str, Any], path: str | Path) -> None:
    Path(path).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    """总览页统计数字。"""
    inventory = result.get("inventory") or {}
    assets = inventory.get("assets", [])
    by_type: dict[str, int] = {}
    by_auth: dict[str, int] = {}
    for asset in assets:
        by_type[asset["asset_type"]] = by_type.get(asset["asset_type"], 0) + 1
        by_auth[asset["authorization"]] = by_auth.get(asset["authorization"], 0) + 1
    coverage = inventory.get("coverage", {})
    return {
        "assets": len(assets),
        "installed": sum(asset.get("installed") is True for asset in assets),
        "running": sum(asset.get("running") is True for asset in assets),
        "risky": sum(asset["authorization"] in RISKY_AUTHORIZATIONS for asset in assets),
        "review": len(inventory.get("review_queue", [])),
        "agents": len(result.get("agents", [])),
        "by_type": dict(sorted(by_type.items(), key=lambda item: -item[1])),
        "by_authorization": by_auth,
        "attention": [asset for asset in assets
                      if asset["authorization"] in RISKY_AUTHORIZATIONS and asset.get("running") is True],
        "coverage_total": len(coverage),
        "coverage_partial": sum(item.get("status") != "ok" for item in coverage.values()),
    }


@dataclass
class ScanTracker:
    """对比相邻两次扫描，生成界面时间线事件；事件名沿用检测器既有事件类型。"""
    assets: dict[str, dict] = field(default_factory=dict)
    agents: dict[tuple[str, str], dict] = field(default_factory=dict)
    initialized: bool = False

    def update(self, result: dict[str, Any]) -> list[dict[str, Any]]:
        observed = result.get("scanned_at") or _now()
        inventory = result.get("inventory") or {}
        coverage = inventory.get("coverage", {})
        current = {asset["asset_id"]: asset for asset in inventory.get("assets", [])}
        events: list[dict[str, Any]] = []

        def add(kind: str, record: dict, detail: str = "") -> None:
            events.append({
                "event_type": kind, "observed_at": observed,
                "product_id": record.get("product_id") or record.get("agent_id"),
                "product_name": record.get("product_name") or record.get("agent_name"),
                "authorization": record.get("authorization", "unknown"),
                "detail": detail, "record": record,
            })

        for ident, asset in current.items():
            previous = self.assets.get(ident)
            if previous is None:
                add("asset_discovered", asset, asset.get("install_path", ""))
            elif _comparable(previous) != _comparable(asset):
                add("asset_changed", asset, _change_summary(previous, asset))
        for ident, previous in self.assets.items():
            if ident in current:
                continue
            scope = coverage.get(previous.get("scope", ""))
            # 采集来源不完整时无法断言卸载，保留旧记录
            if scope is not None and scope.get("status") != "ok":
                current[ident] = {**previous, "stale": True, "running": None, "pids": []}
                continue
            kind = "asset_removed" if previous.get("installed") is True else "runtime_observation_ended"
            add(kind, previous, previous.get("install_path", ""))

        if result.get("reliable", True):
            agents = {(agent["agent_id"], agent.get("platform_context", "host")): agent
                      for agent in result.get("agents", [])}
            for key, agent in agents.items():
                if key not in self.agents:
                    add("agent_started", agent, f"{len(agent.get('pids') or [agent.get('pid')])} 个进程")
            for key, agent in self.agents.items():
                if key not in agents:
                    add("agent_stopped", agent)
            self.agents = agents
        self.assets = current
        self.initialized = True
        return events

    def reset(self) -> None:
        self.assets, self.agents, self.initialized = {}, {}, False


_VOLATILE = {"pids", "evidence"}


def _comparable(asset: dict) -> dict:
    return {key: value for key, value in asset.items() if key not in _VOLATILE}


def _change_summary(previous: dict, current: dict) -> str:
    labels = {"version": "版本", "authorization": "授权", "running": "运行", "stale": "状态", "installed": "安装"}
    parts = [f"{label} {previous.get(key)} → {current.get(key)}"
             for key, label in labels.items() if previous.get(key) != current.get(key)]
    return "；".join(parts) or "字段变化"
