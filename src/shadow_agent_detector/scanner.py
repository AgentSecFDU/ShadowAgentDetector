"""Cross-platform runtime collection and explainable fingerprint matching."""
from __future__ import annotations

import os
import platform
import re
import shlex
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .catalog import applicable, evidence as catalog_evidence, load_catalog
from .models import normalize_path
from .network import NetworkScan
from .path_rules import matches_path
from .policy import DEFAULT_APPROVED


_ENDPOINT_CACHE: tuple[float, dict[int, list[str]]] = (0, {})
_CACHE_TTL_SECONDS = 10
ALLOWLISTED_AGENT_IDS = DEFAULT_APPROVED


@dataclass(frozen=True)
class Process:
    pid: int
    ppid: int
    name: str
    cmdline: str = ""
    exe: str = ""
    cwd: str = ""
    started_at: float | None = None
    context: str = "host"
    owner: str = ""


def _norm(value: str) -> str:
    return value.replace("\\", "/").lower()


def load_fingerprints() -> list[dict[str, Any]]:
    return list(load_catalog())


def collect_processes() -> list[Process]:
    """Use psutil because it provides the needed fields on all three target OSes."""
    if platform.system() == "Darwin":
        return _collect_macos_processes()
    try:
        import psutil
    except ImportError as exc:  # pragma: no cover - installation boundary
        raise RuntimeError("psutil is required; run: python -m pip install psutil") from exc

    results: list[Process] = []
    for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline", "exe", "cwd", "create_time", "username"]):
        try:
            info = proc.info
            results.append(
                Process(
                    pid=info["pid"], ppid=info.get("ppid") or 0, name=info.get("name") or "",
                    cmdline=" ".join(info.get("cmdline") or []), exe=info.get("exe") or "",
                    cwd=info.get("cwd") or "", started_at=info.get("create_time"),
                    owner=info.get("username") or "",
                )
            )
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            continue
    if platform.system() == "Windows":
        results.extend(_collect_wsl_processes())
    return results


def _collect_macos_processes() -> list[Process]:
    """Use bounded ``ps`` plus the kernel's immutable executable path."""
    try:
        run = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,uid=,args="],
            capture_output=True, text=True, timeout=3, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise PermissionError("macOS process enumeration unavailable")
    if run.returncode:
        raise PermissionError("macOS process enumeration failed")
    import pwd  # 仅 POSIX 可用，放在 macOS 分支内且只导入一次

    rows: list[Process] = []
    for line in run.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        pid, ppid, cmdline = int(parts[0]), int(parts[1]), parts[2]
        uid_args = cmdline.split(None, 1)
        owner = ""
        if len(uid_args) == 2 and uid_args[0].isdigit():
            try:
                owner = pwd.getpwuid(int(uid_args[0])).pw_name
            except KeyError:
                owner = uid_args[0]
            cmdline = uid_args[1]
        # ``argv[0]`` in ``ps args`` is attacker-controlled (for example,
        # ``exec -a claude codex``). proc_pidpath reports the Mach-O actually
        # executed and therefore anchors classification to the binary identity.
        executable = _macos_executable_path(pid) or _macos_executable_from_args(cmdline)
        rows.append(Process(pid, ppid, Path(executable).name, cmdline, executable, owner=owner))
    return rows


def _macos_executable_path(pid: int) -> str:
    """Return the kernel-reported executable path without using psutil."""
    try:
        import ctypes

        buffer = ctypes.create_string_buffer(4096)
        result = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath(pid, buffer, len(buffer))
        return buffer.value.decode() if result else ""
    except (OSError, ValueError):
        return ""


def _macos_executable_from_args(cmdline: str) -> str:
    """Recover app-bundle executable names without splitting paths containing spaces.

    ``ps args`` is the only bounded process view that is reliable on macOS, but
    its command line is unquoted.  Electron helpers such as ``Codex
    (Renderer)`` therefore cannot be parsed by simply taking the first word.
    """
    for marker in ("/Contents/MacOS/", "/Contents/Resources/"):
        if marker in cmdline:
            tail = cmdline.rsplit(marker, 1)[1]
            # Bundle executables are followed by a flag in the observed macOS
            # process form.  Resource binaries (for example ``codex``) use the
            # first word as their executable name.
            return tail.split(" --", 1)[0].split(None, 1)[0] if marker.endswith("Resources/") else tail.split(" --", 1)[0]
    # Framework crash handlers live under ``Helpers/`` without a nested app
    # bundle.  Recognize that form before falling back to the whitespace split.
    if "/Helpers/" in cmdline:
        return cmdline.rsplit("/Helpers/", 1)[1].split(None, 1)[0]
    return cmdline.split(None, 1)[0]


def _collect_wsl_processes() -> list[Process]:
    """Best-effort WSL process view; failures must never stop Windows host detection."""
    try:
        run = subprocess.run(
            ["wsl.exe", "-e", "ps", "-eo", "pid=,ppid=,comm=,args="],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if run.returncode:
        return []
    rows: list[Process] = []
    for line in run.stdout.splitlines():
        parts = line.split(None, 3)
        if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
            rows.append(Process(int(parts[0]), int(parts[1]), parts[2], parts[3] if len(parts) == 4 else "", context="wsl"))
    return rows


def collect_remote_endpoints() -> dict[int, list[str]]:
    """Return PID-owned established sockets, never infer an Agent from a domain alone."""
    global _ENDPOINT_CACHE
    if time.monotonic() - _ENDPOINT_CACHE[0] < _CACHE_TTL_SECONDS:
        return _ENDPOINT_CACHE[1]
    try:
        import psutil
    except ImportError:
        return {}
    try:
        rows = psutil.net_connections(kind="inet")
    except (OSError, psutil.AccessDenied):
        return {}
    result: dict[int, list[str]] = {}
    for conn in rows:
        if not conn.pid or not conn.raddr or getattr(conn, "status", "") not in {"ESTABLISHED", "SYN_SENT"}:
            continue
        host = getattr(conn.raddr, "ip", conn.raddr[0])
        port = getattr(conn.raddr, "port", conn.raddr[1])
        result.setdefault(conn.pid, []).append(f"{host}:{port}")
    _ENDPOINT_CACHE = (time.monotonic(), result)
    return result


def _parents(process: Process, by_pid: dict[int, Process]) -> list[Process]:
    chain: list[Process] = []
    current = process
    for _ in range(5):
        current = by_pid.get(current.ppid)  # type: ignore[assignment]
        if not current:
            break
        chain.append(current)
    return chain


def _instance_root(item: dict[str, Any], candidates: set[int], processes: dict[int, Process]) -> int:
    """Merge only a matching Agent process into a matching ancestor's instance."""
    current = processes.get(item["pid"])
    root = item["pid"]
    visited = set()
    while current and current.ppid in processes and current.pid not in visited:
        visited.add(current.pid)
        parent = processes[current.ppid]
        if parent.pid in candidates:
            root = parent.pid
        current = parent
    return root


def _collapse_instances(found: list[dict[str, Any]], processes: dict[int, Process]) -> list[dict[str, Any]]:
    """Return one Agent row per platform, retaining its active process roots."""
    candidates: dict[tuple[str, str], set[int]] = {}
    for item in found:
        candidates.setdefault((item["agent_id"], item["platform_context"]), set()).add(item["pid"])
    groups: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for item in found:
        key = (item["agent_id"], item["platform_context"])
        root = _instance_root(item, candidates[key], processes)
        groups.setdefault((*key, root), []).append(item)
    collapsed = []
    for (_, _, root), items in groups.items():
        # Prefer the actual process-tree root when it matched.  A child may
        # have a richer marker score, but its PID is not the Agent instance the
        # caller needs to track for start/stop events.
        primary = dict(next((item for item in items if item["pid"] == root), max(items, key=lambda item: item["score"])))
        primary["observations"] = [observation for item in items for observation in item.get("observations", [])]
        pids = sorted({item["pid"] for item in items})
        primary["pids"] = pids
        primary["instance_count"] = len(pids)
        primary["instance_id"] = str(root)
        collapsed.append(primary)
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in collapsed:
        grouped.setdefault((item["agent_id"], item["platform_context"]), []).append(item)
    agents = []
    for items in grouped.values():
        primary = dict(max(items, key=lambda item: item["score"]))
        primary["observations"] = [observation for item in items for observation in item.get("observations", [])]
        primary["pids"] = sorted(item["pid"] for item in items)
        primary["instance_count"] = len(items)
        primary["instance_id"] = primary["agent_id"]
        agents.append(primary)
    return sorted(agents, key=lambda item: (item["agent_id"], item["platform_context"]))


def match_processes(
    processes: list[Process], endpoints: dict[int, list[str]] | None = None, extensions: set[str] | None = None,
    known_assets: list[dict] | None = None,
) -> list[dict[str, Any]]:
    """Only process identity is runtime evidence; installed plugins are inventoried separately.

    ``extensions`` remains accepted for source compatibility. It no longer turns
    a running editor into evidence that every installed extension is active.
    """
    fingerprints = load_fingerprints()
    contexts = {context: {p.pid: p for p in processes if p.context == context}
                for context in {p.context for p in processes}}
    found: list[dict[str, Any]] = []
    for process in processes:
        by_pid = contexts[process.context]
        executable = _norm(process.exe)
        name = executable.rsplit("/", 1)[-1] if executable else _norm(process.name)
        script = _script_path(process)
        matches = []
        for agent in fingerprints:
            evidence: list[dict[str, Any]] = []
            rank, score = 0, 0
            if name in {_norm(v) for v in agent.get("process_names", [])}:
                evidence.append({"type": "process_name", "value": process.name})
                rank, score = (3, 60) if executable else (1, 40)
            markers = [_norm(v) for v in agent.get("markers", []) if "/" in _norm(v) or ".app" in v]
            matched = [m for m in markers if _path_marker(m, executable) or _path_marker(m, _norm(script))]
            if matched:
                evidence.append({"type": "command_or_path", "value": matched[0]})
                rank, score = max(rank, 4 if any(_path_marker(m, executable) for m in matched) else 2), score + 60
            extension = next((ident for ident in agent.get("extension_ids", []) if any(
                re.search(r"/extensions/" + re.escape(ident) + r"(?:-[^/]+)?/", _norm(path))
                for path in (process.exe, script)
            )), None)
            if extension:
                evidence.append({"type": "ide_extension", "value": extension})
                rank, score = 4, score + 60
            for rule in agent.get("arthur_identifiers", []):
                if rule["route"] != "process_paths" or not applicable(rule):
                    continue
                home = _process_home(process.exe)
                if home and matches_path(rule["value"], process.exe, home):
                    rank, score = max(rank, 4), max(score, 65)
                    evidence.append(catalog_evidence(agent, "process_paths", rule["value"], "catalog_process_path", process.exe))
            installation = next((asset for asset in known_assets or []
                                 if asset["product_id"] == agent["id"] and _installation_matches(process, script, asset)), None)
            if installation:
                # A nested CLI/extension keeps its own identity even when bundled
                # beneath a desktop app (e.g. ChatGPT ships a Codex executable).
                installation_rank = 2 if installation["asset_type"] in {"desktop", "ai_ide", "ai_browser"} else 5
                root = normalize_path(installation["install_path"])
                executable_path = normalize_path(process.exe)
                mac_main = root + "/Contents/MacOS/"
                if executable_path == root or (executable_path.startswith(mac_main) and "/" not in executable_path[len(mac_main):]):
                    installation_rank = 5
                rank, score = max(rank, installation_rank), max(score, 70)
                evidence.append({"type": "installed_asset_path", "value": installation["asset_id"]})
                if installation["asset_type"] == "ide_extension" and not extension:
                    evidence.append({"type": "ide_extension", "value": installation["extension_id"]})
            if not rank:
                continue
            parents = _parents(process, by_pid)
            if parents:
                evidence.append({"type": "parent_process", "value": parents[0].name})
            remote = (endpoints or {}).get(process.pid, []) if process.context == "host" else []
            if remote:
                evidence.append({"type": "active_network", "value": remote[0]})
                score += 5
            matches.append((rank, {
                "agent_id": agent["id"], "agent_name": agent["name"], "pid": process.pid,
                "classification": "allowlisted" if agent["id"] in ALLOWLISTED_AGENT_IDS else "non_allowlisted",
                "process_start_time": process.started_at, "platform_context": process.context,
                "confidence": "high" if score >= 60 else "medium", "score": score,
                "evidence": evidence,
                "observations": [{"pid": process.pid, "exe": process.exe, "script_path": script,
                                  "owner": process.owner, "started_at": process.started_at,
                                  "asset_id": installation["asset_id"] if installation else None}],
            }))
        if matches:
            strongest = max(rank for rank, _ in matches)
            winners = [item for rank, item in matches if rank == strongest]
            # An ambiguous identity is not resolved by order in the JSON catalog.
            if len(winners) == 1:
                found.append(winners[0])
    collapsed = []
    for context in {p.context for p in processes}:
        collapsed.extend(_collapse_instances([r for r in found if r["platform_context"] == context],
                                            {p.pid: p for p in processes if p.context == context}))
    return sorted(collapsed, key=lambda item: (item["agent_id"], item["platform_context"]))


def _path_marker(marker: str, text: str) -> bool:
    marker = marker.rstrip("/")
    return bool(marker and re.search(r"(?:^|[/\\\s\"'])" + re.escape(marker) + r"(?:$|[/\\\s\"'])", text))


def _script_path(process: Process) -> str:
    """The script position of a generic interpreter, never arbitrary later arguments."""
    name = _norm(process.exe or process.name).rsplit("/", 1)[-1]
    if not (name.startswith("python") or name in {"node", "node.exe", "bun", "bun.exe", "deno", "deno.exe"}):
        return ""
    try:
        argv = shlex.split(process.cmdline, posix=os.name != "nt")
    except ValueError:
        return ""
    if len(argv) > 1 and not argv[1].startswith("-"):
        return argv[1].strip('"')
    return ""


def _installation_matches(process: Process, script: str, asset: dict) -> bool:
    if asset.get("platform_context", "host") != process.context:
        return False
    if asset["owner"] != "system" and asset["owner"] != process.owner:
        return False
    paths = [p for p in (process.exe, script) if p]
    for path in paths:
        variants = [normalize_path(path)]
        if Path(path).is_absolute():
            try:
                variants.append(normalize_path(str(Path(path).resolve())))
            except OSError:
                pass
        for root in [asset["install_path"], *asset.get("related_paths", [])]:
            root = normalize_path(root)
            if root and any(p == root or p.startswith(root + "/") for p in variants):
                return True
    return False


def _process_home(path: str) -> str | None:
    normalized = path.replace("\\", "/")
    # Home names are anchored at the OS's profile roots, never found inside an arbitrary suffix.
    match = re.match(r"^((?:[A-Za-z]:/Users|/Users|/home)/[^/]+)(?:/|$)", normalized)
    if match:
        return match.group(1)
    return "/root" if normalized.startswith("/root/") else None


def scan() -> list[dict[str, Any]]:
    return scan_snapshot()[0]


def scan_network_snapshot(network: NetworkScan, known_assets: list[dict] | None = None) -> tuple[list[dict], bool, dict]:
    try:
        processes = collect_processes()
    except (OSError, PermissionError):
        return [], False, {"coverage": {"status": "partial", "reasons": ["process_collection_unavailable"],
                                        "provider_resolution": "not_run"}, "observations": []}
    agents = match_processes(processes, known_assets=known_assets)
    report = network.observe(processes, agents)
    by_pid: dict[int, list[dict]] = {}
    for item in report["observations"]:
        if item["product_id"]:
            by_pid.setdefault(item["pid"], []).append(item)
    for agent in agents:
        if agent["platform_context"] != "host":
            continue
        for observation in agent["observations"]:
            if signals := by_pid.get(observation["pid"]):
                evidence = [{"type": signal["type"], "identity": signal["service"] or
                             ", ".join(signal.get("provider_hosts", [])) or
                             f"TCP {signal.get('remote_port', signal.get('local_port'))}",
                             "network": signal} for signal in signals]
                observation["network_evidence"] = evidence
                agent["evidence"].extend(evidence)
    return agents, True, report


def scan_snapshot(include_network: bool = False, known_assets: list[dict] | None = None) -> tuple[list[dict[str, Any]], bool]:
    """Return detections plus whether an empty result is trustworthy.

    macOS privacy controls and endpoint security products can deny global process
    enumeration. Consumers must preserve their previous state in that case.

    Network enumeration is opt-in because macOS may stall `net_connections()`
    while inspecting protected processes; it is only supporting evidence and
    must never delay real-time process detection.
    """
    try:
        return match_processes(collect_processes(), collect_remote_endpoints() if include_network else {}, known_assets=known_assets), True
    except (OSError, PermissionError):
        return [], False
