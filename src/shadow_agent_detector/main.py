"""Runtime lifecycle events plus optional version-2 installation inventory."""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from .inventory import InventoryState, correlate_runtime, discover_installations
from .models import Inventory
from .network import NetworkScan
from .policy import Policy
from .reporter import Reporter
from .scanner import scan_network_snapshot, scan_snapshot
from . import console


def _key(agent: dict[str, Any]) -> tuple[str, str]:
    return agent["agent_id"], agent["platform_context"]


def _members(agent: dict[str, Any]) -> tuple[int, ...]:
    return tuple(sorted(agent.get("pids") or [agent["pid"]]))


def _transitions(previous, agents, reliable, reporter, emit=None):
    if not reliable:
        return previous
    current = {_key(agent): agent for agent in agents}
    for key, agent in current.items():
        event = None
        if key not in previous:
            event = reporter.event("agent_started", agent)
        elif _members(agent) != _members(previous[key]) or agent.get("classification") != previous[key].get("classification"):
            event = reporter.event("agent_updated", agent)
            event["previous_pids"] = list(_members(previous[key]))
        if event:
            reporter.publish(event)
            if emit:
                emit(event)
    for key, agent in previous.items():
        if key not in current:
            event = reporter.event("agent_stopped", agent)
            reporter.publish(event)
            if emit:
                emit(event)
    return current


def run_once(previous, reporter: Reporter, emit: Callable[[dict], None] | None = None,
             policy: Policy | None = None):
    agents, reliable = scan_snapshot()
    # 与主循环保持一致：运行结果统一经过授权策略分类，避免沿用扫描器内置白名单
    agents = _runtime_policy(agents, policy or Policy())
    return _transitions(previous, agents, reliable, reporter, emit)


def _runtime_policy(agents: list[dict], policy: Policy) -> list[dict]:
    output = []
    for agent in agents:
        authorization = policy.classify(agent)
        output.append({**agent, "authorization": authorization,
                       "classification": "allowlisted" if authorization == "approved" else
                       "unknown" if authorization == "unknown" else "non_allowlisted"})
    return output


def _positive(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite positive number")
    return number


def main() -> None:
    parser = argparse.ArgumentParser(description="Detect AI installations and running AI agents.")
    parser.add_argument("--once", action="store_true", help="Print a snapshot and exit.")
    parser.add_argument("--interval", type=_positive, default=2, help="Runtime scan interval in seconds.")
    parser.add_argument("--inventory", action="store_true", help="Enable installation inventory and schema-2 asset events.")
    parser.add_argument("--agent-config", action="store_true", help="Include Agent configuration evidence in installation inventory.")
    parser.add_argument("--network", action="store_true", help="Observe model-related TCP listeners and connections.")
    parser.add_argument("--resolve-providers", action="store_true", help="Enable network scanning and DNS lookup of known model providers.")
    parser.add_argument("--network-interval", type=_positive, default=10, help="Network snapshot interval in seconds, default 10s.")
    parser.add_argument("--inventory-interval", type=_positive, default=300, help="Installation scan interval, default 300s.")
    parser.add_argument("--policy", help="JSON authorization policy; defaults preserve the original allowlist.")
    parser.add_argument("--home", action="append", help="User home to inventory; repeat for accessible users.")
    parser.add_argument("--extension-root", action="append", default=[], metavar="EDITOR=PATH", help="Custom extension roots (replace default roots).")
    parser.add_argument("--browser-root", action="append", default=[], metavar="BROWSER=PATH", help="Custom Chromium user-data roots (replace default browser roots).")
    parser.add_argument("--npm-root", action="append", help="Custom npm node_modules root; repeatable.")
    parser.add_argument("--python-root", action="append", help="Custom Python site-packages root; repeatable.")
    parser.add_argument("--app-root", action="append", help="Custom macOS .app/Linux .desktop directory.")
    parser.add_argument("--bin-root", action="append", help="Custom CLI launcher directory.")
    parser.add_argument("--no-system", action="store_true", help="Skip native system registries and system PATH.")
    parser.add_argument("--api-url", help="Detection endpoint; overrides SHADOW_AGENT_API_URL.")
    parser.add_argument("--api-token", help="Bearer token; overrides SHADOW_AGENT_API_TOKEN.")
    parser.add_argument("--stdout", action="store_true", help="Print state-change events as JSON.")
    parser.add_argument("--verbose", action="store_true", help="Print each runtime snapshot.")
    parser.add_argument("--format", choices=("table", "json"), default="table", dest="output_format",
                        help="Console format: readable table (default) or complete JSON.")
    parser.add_argument("--json", action="store_const", const="json", dest="output_format", help="Alias for --format json.")
    parser.add_argument("--details", action="store_true", help="Show evidence and all coverage sources in table output.")
    args = parser.parse_args()
    args.inventory = args.inventory or args.agent_config
    try:
        policy = Policy.load(args.policy)
        roots = []
        for spec in args.extension_root:
            editor, separator, path = spec.partition("=")
            if not separator or not editor or not path:
                raise ValueError("--extension-root must be EDITOR=PATH")
            roots.append((editor, Path(path).expanduser().absolute()))
        browser_roots = []
        for spec in args.browser_root:
            browser, separator, path = spec.partition("=")
            if not separator or not browser or not path:
                raise ValueError("--browser-root must be BROWSER=PATH")
            browser_roots.append((browser, Path(path).expanduser().absolute()))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    options = {"policy": policy, "include_system": not args.no_system, "extension_roots": roots or None,
               "browser_roots": browser_roots or None, "include_agent_config": args.agent_config}
    for argument, name in [("home", "homes"), ("npm_root", "npm_roots"), ("python_root", "python_roots"),
                           ("app_root", "app_roots"), ("bin_root", "bin_roots")]:
        values = getattr(args, argument)
        if values is not None:
            options[name] = [Path(value).expanduser().absolute() for value in values]
    reporter = Reporter(args.api_url, args.api_token) if args.once else Reporter(args.api_url, args.api_token, background=True)
    network = NetworkScan(resolve_names=args.resolve_providers) if args.network or args.resolve_providers else None
    if args.once:
        installations = discover_installations(**options) if args.inventory else None
        known = [a.to_dict() for a in installations.assets] if installations is not None else None
        network_report = None
        if network:
            agents, reliable, network_report = scan_network_snapshot(network, known_assets=known)
        else:
            agents, reliable = scan_snapshot(known_assets=known) if known is not None else scan_snapshot()
        agents = _runtime_policy(agents, policy)
        if reliable:
            for agent in agents:
                reporter.publish(reporter.event("agent_snapshot", agent))
        output = {"reliable": reliable, "agents": agents}
        if network_report is not None:
            output["network"] = network_report
        if args.inventory:
            inventory = correlate_runtime(installations, agents, reliable=reliable, policy=policy)
            if network_report is not None:
                inventory.coverage["network"] = network_report["coverage"]
            output["inventory"] = inventory.to_dict()
            reporter.publish(reporter.inventory_event("inventory_snapshot", {"inventory": inventory.to_dict()}))
        if network_report is not None:
            reporter.publish(reporter.inventory_event("network_snapshot", {"network": network_report}))
        print(json.dumps(output, indent=2, ensure_ascii=False) if args.output_format == "json"
              else console.snapshot(output, details=args.details))
        return

    show_events = args.stdout or not reporter.url
    def emit(event):
        if show_events:
            print(json.dumps(event, ensure_ascii=False) if args.output_format == "json"
                  else console.event(event, details=args.details), flush=True)

    previous = {}
    install_state, asset_state = InventoryState(), InventoryState()
    installations = Inventory(coverage={"installation_scan": {"status": "partial", "reasons": ["scan_pending"]}})
    last_coverage = None
    next_inventory = 0.0
    future = None
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="shadow-installations") if args.inventory else None
    network_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="shadow-network") if network else None
    network_future = last_network = None
    next_network = 0.0
    print(f"检测已启动：进程间隔 {args.interval:g} 秒；安装盘点{'开启' if args.inventory else '关闭'}；"
          f"API {'已配置' if reporter.url else '未配置'}。按 Ctrl+C 停止。", file=sys.stderr, flush=True)
    try:
        while True:
            started = time.monotonic()
            reporter.flush()
            if executor and future is None and started >= next_inventory:
                future = executor.submit(discover_installations, **options)
            inventory_changed = False
            if future is not None and future.done():
                try:
                    scanned = future.result()
                except Exception as exc:
                    print(f"installation scan failed: {type(exc).__name__}", file=sys.stderr, flush=True)
                    scanned = Inventory(coverage={"installation_scan": {"status": "partial", "reasons": ["collector_failed"]}})
                installations, _ = install_state.update(scanned)
                future, next_inventory = None, time.monotonic() + args.inventory_interval
                inventory_changed = True
            agents, reliable = scan_snapshot(known_assets=[a.to_dict() for a in installations.assets]) if executor else scan_snapshot()
            agents = _runtime_policy(agents, policy)
            previous = _transitions(previous, agents, reliable, reporter, emit)
            if network_future is not None and network_future.done():
                try:
                    _, _, report = network_future.result()
                except Exception as exc:
                    print(f"network scan failed: {type(exc).__name__}", file=sys.stderr, flush=True)
                    report = {"coverage": {"status": "partial", "reasons": ["socket_collection_failed"],
                                           "provider_resolution": "not_run"}, "observations": []}
                if report != last_network:
                    event = reporter.inventory_event("network_snapshot", {"network": report})
                    reporter.publish(event)
                    emit(event)
                    last_network = report
                network_future = None
                next_network = time.monotonic() + args.network_interval
            if network_executor and network_future is None and started >= next_network:
                network_future = network_executor.submit(scan_network_snapshot, network,
                                                         known_assets=[a.to_dict() for a in installations.assets])
            if args.verbose:
                output = {"type": "scan", "reliable": reliable, "agents": agents}
                print(json.dumps(output, ensure_ascii=False) if args.output_format == "json"
                      else console.snapshot(output, details=args.details), flush=True)
            if executor:
                current = correlate_runtime(installations, agents, reliable=reliable, policy=policy)
                current, events = asset_state.update(current)
                for event_type, asset in events:
                    event = reporter.inventory_event(event_type, {"asset": asset})
                    reporter.publish(event)
                    emit(event)
                if inventory_changed or current.coverage != last_coverage:
                    event = reporter.inventory_event("inventory_snapshot", {"inventory": current.to_dict()})
                    reporter.publish(event)
                    emit(event)
                    last_coverage = current.coverage
            if reporter.delivery_error:
                print(f"delivery queue error: {reporter.delivery_error}", file=sys.stderr, flush=True)
            time.sleep(max(0.05, args.interval - (time.monotonic() - started)))
    except KeyboardInterrupt:
        pass
    finally:
        reporter.close()
        if executor:
            executor.shutdown(wait=False, cancel_futures=True)
        if network_executor:
            network_executor.shutdown(wait=False, cancel_futures=True)


if __name__ == "__main__":
    main()
