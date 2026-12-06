"""TCP snapshot evidence for model services, without inspecting traffic contents."""
from __future__ import annotations

import ipaddress
import json
import os
import platform
import subprocess
import sys
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

import psutil

if TYPE_CHECKING:
    from .scanner import Process


PROVIDER_HOSTS = {
    "api.anthropic.com": "Anthropic",
    "api.openai.com": "OpenAI",
    "api.mistral.ai": "Mistral AI",
    "api.groq.com": "Groq",
    "api.together.xyz": "Together AI",
    "api.x.ai": "xAI",
    "openrouter.ai": "OpenRouter",
}
MODEL_PORTS = frozenset({1234, 5000, 7860, 8000, 8080, 11434})


@dataclass(frozen=True)
class TcpSocket:
    pid: int | None
    state: str
    local_ip: str
    local_port: int
    remote_ip: str = ""
    remote_port: int = 0


def _ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return ""
    return str(getattr(address, "ipv4_mapped", None) or address)


def _endpoint(text: str) -> tuple[str, int]:
    address, _, port = text.rpartition(":")
    return ("*" if address == "*" else _ip(address.strip("[]"))), int(port)


def _parse_lsof(text: str) -> list[TcpSocket]:
    rows = []
    pid = None
    family = name = ""
    for line in text.splitlines():
        field, value = line[:1], line[1:]
        if field == "p":
            pid = int(value) if value.isdecimal() else None
            family = name = ""
        elif field == "f":
            family = name = ""
        elif field == "t":
            family = value
        elif field == "n":
            name = value
        elif field == "T" and value in {"ST=LISTEN", "ST=ESTABLISHED"} and name:
            local, _, remote = name.partition("->")
            try:
                local_ip, local_port = _endpoint(local)
                remote_ip, remote_port = _endpoint(remote) if remote else ("", 0)
            except ValueError:
                continue
            if local_ip == "*":
                local_ip = "::" if family == "IPv6" else "0.0.0.0" if family == "IPv4" else ""
            if local_ip and (value == "ST=LISTEN" or remote_ip):
                rows.append(TcpSocket(pid, value[3:], local_ip, local_port, remote_ip, remote_port))
    return rows


def collect_tcp() -> tuple[list[TcpSocket], list[str]]:
    system = platform.system()
    try:
        if system == "Darwin":
            result = subprocess.run(
                ["/usr/sbin/lsof", "-nP", "-a", "-iTCP", "-sTCP:LISTEN,ESTABLISHED", "-FpfntT"],
                capture_output=True, text=True, errors="replace", timeout=2.5, check=False,
            )
            if result.returncode not in (0, 1) or (result.returncode == 1 and result.stderr):
                return [], ["socket_collection_failed"]
            rows = _parse_lsof(result.stdout)
        else:
            rows = [TcpSocket(row.pid, row.status, _ip(row.laddr.ip), row.laddr.port,
                              _ip(row.raddr.ip) if row.raddr else "", row.raddr.port if row.raddr else 0)
                    for row in psutil.net_connections(kind="tcp")
                    if row.laddr and row.status in {"ESTABLISHED", "LISTEN"}]
    except (OSError, subprocess.TimeoutExpired, psutil.Error):
        return [], ["socket_collection_failed"]
    reasons = []
    if system in {"Darwin", "Linux"} and os.geteuid() != 0:
        reasons.append("socket_visibility_limited")
    if any(row.pid is None for row in rows):
        reasons.append("socket_owner_unavailable")
    return rows, reasons


# Run the resolver separately so the system resolver cannot hang the scanner.
_LOOKUP = """
import json, socket, sys
for name in sys.argv[1:]:
    try:
        answers = socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
    except OSError:
        continue
    print(json.dumps([name, sorted({row[4][0] for row in answers})]), flush=True)
"""


def _resolve_providers() -> tuple[dict[str, tuple[str, ...]], bool]:
    try:
        result = subprocess.run([sys.executable, "-I", "-c", _LOOKUP, *PROVIDER_HOSTS],
                                capture_output=True, timeout=2.0, check=False)
        output = result.stdout
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or b""
    except OSError:
        return {}, False
    matches: dict[str, set[str]] = defaultdict(set)
    answered = set()
    for line in output.splitlines():
        try:
            host, addresses = json.loads(line)
        except ValueError:
            continue
        answered.add(host)
        for raw in addresses:
            if (address := _ip(raw)) and ipaddress.ip_address(address).is_global:
                matches[address].add(host)
    return {address: tuple(sorted(names)) for address, names in matches.items()}, answered == set(PROVIDER_HOSTS)


def _model_service(executable: str) -> str | None:
    path = executable.replace("\\", "/").lower()
    name = path.rsplit("/", 1)[-1]
    if not path or "/" not in path:
        return None
    if name in {"ollama", "ollama.exe"}:
        return "Ollama"
    if "/lm studio.app/contents/" in path:
        return "LM Studio"
    if name in {"llama-server", "llama-server.exe"}:
        return "llama.cpp"
    return None


def _listen_matches(listener: TcpSocket, target_ip: str) -> bool:
    address = ipaddress.ip_address(target_ip)
    wildcard = "0.0.0.0" if address.version == 4 else "::"
    return listener.local_ip in {target_ip, wildcard}


def correlate_tcp(rows: list[TcpSocket], processes: list[Process], agents: list[dict],
                  providers: dict[str, tuple[str, ...]]) -> list[dict]:
    """Use host PID ownership and socket endpoints independently of policy."""
    by_pid = {item.pid: item for item in processes if item.context == "host"}
    identities = {observation["pid"]: agent for agent in agents if agent["platform_context"] == "host"
                  for observation in agent["observations"]}
    listeners = defaultdict(list)
    peers = defaultdict(set)
    for row in rows:
        if row.state == "LISTEN":
            listeners[row.local_port].append(row)
        elif row.remote_ip:
            peers[(row.local_ip, row.local_port, row.remote_ip, row.remote_port)].add(row.pid)

    observations = []
    for row in rows:
        process = by_pid.get(row.pid)
        agent = identities.get(row.pid)
        service = _model_service(process.exe) if process else None
        item = {"pid": row.pid, "process_name": process.name if process else None,
                "executable": process.exe if process else None,
                "product_id": agent["agent_id"] if agent else None,
                "product_name": agent["agent_name"] if agent else None}
        if row.state == "LISTEN":
            if row.local_port in MODEL_PORTS or service:
                observations.append({**item, "type": "model_listener", "local_ip": row.local_ip,
                                     "local_port": row.local_port, "service": service,
                                     "review": service is None})
            continue
        if not row.remote_ip:
            continue
        target = {**item, "remote_ip": row.remote_ip, "remote_port": row.remote_port}
        remote = ipaddress.ip_address(row.remote_ip)
        reverse = peers.get((row.remote_ip, row.remote_port, row.local_ip, row.local_port), set()) - {None}
        if row.pid and (remote.is_loopback or reverse):
            # Prefer the exact reverse TCP endpoint when several processes listen on the same port.
            server_pids = {listener.pid for listener in listeners[row.remote_port] if listener.pid
                           and _listen_matches(listener, row.remote_ip)}
            if reverse:
                server_pids &= reverse
            if len(server_pids) != 1:
                continue
            server_pid = next(iter(server_pids))
            server = by_pid.get(server_pid)
            service = _model_service(server.exe) if server else None
            if service or row.remote_port in MODEL_PORTS:
                observations.append({**target, "type": "local_model_connection", "server_pid": server_pid,
                                     "service": service, "review": service is None or agent is None})
        elif remote.is_global and row.remote_port == 443 and (names := providers.get(row.remote_ip)):
            observations.append({**target, "type": "model_provider_connection", "provider_hosts": list(names),
                                 "service": PROVIDER_HOSTS[names[0]] if len(names) == 1 else None,
                                 "attribution": "dns_ip_match",
                                 "review": agent is None or len(names) > 1})

    # Several sockets can provide the same process-to-service evidence.
    unique = {json.dumps(item, sort_keys=True): item for item in observations}
    return [unique[key] for key in sorted(unique)]


class NetworkScan:
    def __init__(self, *, resolve_names: bool = False):
        self.resolve_names = resolve_names
        self._addresses: dict[str, tuple[str, ...]] = {}
        self._resolution_complete = False
        self._next_resolution = 0.0

    def observe(self, processes: list[Process], agents: list[dict]) -> dict:
        rows, reasons = collect_tcp()
        resolver = "disabled"
        if self.resolve_names:
            resolver = "not_needed"
            if any(row.state == "ESTABLISHED" and row.remote_ip and row.remote_port == 443
                   and ipaddress.ip_address(row.remote_ip).is_global for row in rows):
                if time.monotonic() >= self._next_resolution:
                    self._addresses, self._resolution_complete = _resolve_providers()
                    self._next_resolution = time.monotonic() + (300 if self._resolution_complete else 60)
                resolver = "ok" if self._resolution_complete else "partial"
                if resolver == "partial":
                    reasons.append("provider_dns_incomplete")
        observations = correlate_tcp(rows, processes, agents, self._addresses)
        return {"coverage": {"status": "partial" if reasons else "ok", "reasons": reasons,
                             "provider_resolution": resolver}, "observations": observations}
