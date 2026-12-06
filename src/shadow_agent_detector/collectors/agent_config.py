"""Static configuration evidence from known Agent hosts."""
from __future__ import annotations

import json
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from ..catalog import load_catalog
from ..models import Inventory
from .common import Reader


# Each host has its own configuration shape. Do not guess from arbitrary JSON keys.
COMMON_FILES = (
    ("openai-codex", "cli", ".codex/config.toml", ("mcp_servers",)),
    ("claude-code", "cli", ".claude.json", ("mcpServers",)),
    ("claude-code", "cli", ".claude/settings.json", ()),
    ("cursor", "ai_ide", ".cursor/mcp.json", ("mcpServers",)),
    ("windsurf", "ai_ide", ".codeium/windsurf/mcp_config.json", ("mcpServers",)),
    ("opencode", "cli", ".config/opencode/opencode.json", ("mcp",)),
    ("opencode", "cli", ".config/opencode/opencode.jsonc", ("mcp",)),
)
EDITOR_ROOTS = {
    "Darwin": "Library/Application Support/Code/User",
    "Windows": "AppData/Roaming/Code/User",
    "Linux": ".config/Code/User",
}
CLAUDE_ROOTS = {
    "Darwin": "Library/Application Support/Claude",
    "Windows": "AppData/Roaming/Claude",
}
STATE_KINDS = {"cli", "desktop", "ai_ide", "ide_extension"}
STATE_EXCLUDED = {"qwen-agent", "open-webui"}
BASE_VARS = {"OPENAI_BASE_URL", "OPENAI_API_BASE", "ANTHROPIC_BASE_URL", "OLLAMA_HOST",
             "GEMINI_BASE_URL", "GOOGLE_GEMINI_BASE_URL", "AZURE_OPENAI_ENDPOINT"}
CREDENTIAL_VARS = {"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "GEMINI_API_KEY",
                   "GOOGLE_API_KEY", "AZURE_OPENAI_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY",
                   "MISTRAL_API_KEY", "DEEPSEEK_API_KEY", "XAI_API_KEY", "DASHSCOPE_API_KEY"}
MAX_RECORDS = 100
SAFE_LABEL = re.compile(r"[\w][\w .:@/-]{0,79}\Z")
JSONC_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*[\s\S]*?\*/|[^\s{}\[\],:"/]+|\S', re.ASCII)


def _config_paths(system: str):
    yield from COMMON_FILES
    if root := CLAUDE_ROOTS.get(system):
        yield "claude-desktop", "desktop", root + "/claude_desktop_config.json", ("mcpServers",)
    if root := EDITOR_ROOTS.get(system):
        yield "vscode", "host", root + "/mcp.json", ("servers",)
        yield ("cline", "ide_extension",
               root + "/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
               ("mcpServers",))


def _directory_or_file(home: Path, relative: str, reader: Reader, scope: str, *, directory: bool = False) -> Path | None:
    """Check each component without accepting links out of a user's directory."""
    path = home
    try:
        parts = Path(relative).parts
        for index, part in enumerate(parts):
            path /= part
            metadata = path.lstat()
            if stat.S_ISLNK(metadata.st_mode) or getattr(metadata, "st_file_attributes", 0) & 0x400:
                reader.fail(scope, "config_link_skipped")
                return None
            check = stat.S_ISDIR if directory or index < len(parts) - 1 else stat.S_ISREG
            if not check(metadata.st_mode):
                reader.fail(scope, "config_unexpected_entry")
                return None
    except FileNotFoundError:
        return None
    except OSError:
        reader.fail(scope, "config_unreadable")
        return None
    return path


def _read_config(reader: Reader, path: Path, scope: str, *, jsonc: bool) -> dict | None:
    raw = reader.read(path, scope, limit=512 * 1024)
    if raw is None:
        return None
    try:
        decoded = raw.decode("utf-8-sig")
        if path.suffix == ".toml":
            document = tomllib.loads(decoded)
        elif jsonc:
            tokens = [match.group() for match in JSONC_TOKEN.finditer(decoded)
                      if not match.group().startswith(("//", "/*"))]
            # Whitespace between tokens prevents two invalid tokens becoming valid.
            # A string token remains intact, including URLs with comment-like text.
            document = json.loads(" ".join(
                token for i, token in enumerate(tokens)
                if token != "," or i == 0 or tokens[i - 1] in {"{", "[", ","}
                or i + 1 == len(tokens) or tokens[i + 1] not in {"}", "]"}
            ))
        else:
            document = json.loads(decoded)
    except (ValueError, RecursionError):
        reader.fail(scope, "agent_config_invalid")
        return None
    if not isinstance(document, dict):
        reader.fail(scope, "agent_config_invalid")
        return None
    return document


def _origin(value: object, *, use_http_default: bool = False) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 4096:
        return None
    if any(ord(char) < 32 for char in value):
        return None
    if use_http_default and "://" not in value:
        value = "http://" + value
    try:
        url = urlsplit(value)
        if url.scheme not in {"http", "https"} or not url.hostname:
            return None
        host = url.hostname
        if not re.fullmatch(r"[a-zA-Z0-9.:-]+", host):
            return None
        host = f"[{host}]" if ":" in host else host
        return f"{url.scheme}://{host}" + (f":{url.port}" if url.port is not None else "")
    except ValueError:
        return None


def _credential_names(env: object) -> list[str]:
    return sorted(CREDENTIAL_VARS.intersection(env)) if isinstance(env, dict) else []


def _env_signals(env: object):
    if not isinstance(env, dict):
        return
    for name in _credential_names(env):
        yield {"type": "credential_variable_declared", "identity": name, "declared": True}
    for name in sorted(BASE_VARS.intersection(env)):
        yield {"type": "model_endpoint_configured", "identity": name,
               "origin": _origin(env[name], use_http_default=name == "OLLAMA_HOST")}


def _server_signals(servers: dict, reader: Reader, scope: str):
    if len(servers) > MAX_RECORDS:
        reader.fail(scope, "config_record_limit")
    for index, (name, body) in enumerate(servers.items()):
        if index >= MAX_RECORDS:
            break
        if not isinstance(body, dict):
            reader.fail(scope, "agent_config_invalid")
            continue
        declared_type = body.get("type")
        if not isinstance(declared_type, str):
            declared_type = ""
        if declared_type in {"sse", "http", "streamable-http", "stdio"}:
            transport = declared_type
        elif "url" in body or declared_type == "remote":
            transport = "http"
        elif "command" in body or declared_type == "local":
            transport = "stdio"
        else:
            transport = "unknown"
        enabled = body.get("enabled")
        disabled = body.get("disabled")
        if disabled is True:
            enabled = False
        elif disabled is False and not isinstance(enabled, bool):
            enabled = True
        env = body.get("env", body.get("environment"))
        yield {"type": "mcp_server_declared",
               "identity": name if SAFE_LABEL.fullmatch(name) else f"server #{index + 1}",
               "transport": transport, "enabled_declared": enabled if isinstance(enabled, bool) else None,
               "origin": _origin(body.get("url")), "credential_variables": _credential_names(env)}


def _model_signals(product: str, document: dict, reader: Reader, scope: str):
    if product == "claude-code":
        yield from _env_signals(document.get("env"))
    if product == "openai-codex":
        providers = document.get("model_providers")
        config_key = "base_url"
        if "openai_base_url" in document:
            yield {"type": "model_endpoint_configured", "identity": "openai_base_url",
                   "origin": _origin(document["openai_base_url"])}
    elif product == "opencode":
        providers = document.get("provider")
        config_key = "baseURL"
    else:
        return
    if not isinstance(providers, dict):
        return
    if len(providers) > MAX_RECORDS:
        reader.fail(scope, "config_record_limit")
    for index, (name, provider) in enumerate(providers.items()):
        if index >= MAX_RECORDS:
            break
        if not isinstance(provider, dict):
            continue
        config = provider.get("options") if product == "opencode" else provider
        if not isinstance(config, dict):
            continue
        label = name if SAFE_LABEL.fullmatch(name) else f"provider #{index + 1}"
        if config_key in config:
            yield {"type": "model_endpoint_configured", "identity": f"{label}.{config_key}",
                   "origin": _origin(config[config_key])}
        key = config.get("env_key")
        if isinstance(key, str) and key in CREDENTIAL_VARS:
            yield {"type": "credential_variable_referenced", "identity": key, "declared": True}


def _attach(result: Inventory, product: str, kind: str, owner: str, path: Path, evidence: list[dict],
            *, directory: bool = False) -> None:
    user_matches = [a for a in result.assets if a.product_id == product and a.owner == owner and a.asset_type == kind]
    system_matches = [a for a in result.assets if a.product_id == product and a.owner == "system" and a.asset_type == kind]
    matches = user_matches or system_matches
    if len(matches) == 1:
        matches[0].evidence.extend(e for e in evidence if e not in matches[0].evidence)
        return
    if directory and any(row.get("suspected_product_id") == product and row.get("owner") == owner and
                         row.get("path") == str(path) for row in result.review_queue):
        return
    result.review_queue.append({"kind": "state_directory" if directory else "agent_configuration",
                                "reason": "state_directory_only" if directory and not matches else "configuration_only",
                                "path": str(path), "owner": owner, "suspected_product_id": product,
                                "evidence": evidence})


def collect_agent_configuration(reader: Reader, result: Inventory, home: Path, owner: str, system: str) -> None:
    scope = f"agent_config:{owner}:{home}"
    reader.begin(scope)
    for product, kind, relative, keys in _config_paths(system):
        if not reader.allowed(scope):
            return
        path = _directory_or_file(home, relative, reader, scope)
        if path is None:
            continue
        document = _read_config(reader, path, scope, jsonc=product == "vscode" or path.suffix == ".jsonc")
        if document is None:
            continue
        signals = list(_model_signals(product, document, reader, scope))
        for key in keys:
            block = document.get(key)
            if isinstance(block, dict):
                signals.extend(_server_signals(block, reader, scope))
            elif key in document:
                reader.fail(scope, "agent_config_invalid")
        if signals:
            for signal in signals:
                signal.update(path=str(path), config_owner=owner, host_product_id=product)
            _attach(result, product, kind, owner, path, signals)

    state_paths = [("kiro-crew", "desktop", ".kiro/crew")] if system == "Darwin" else []
    for entry in load_catalog():
        if entry["kind"] in STATE_KINDS and entry["id"] not in STATE_EXCLUDED:
            # The Arthur collector handles its upstream paths with platform gating.
            # Reuse only explicitly listed local configuration directories here.
            for template in entry.get("config_paths", []):
                if template.startswith("~/") and not Path(template).suffix and ".." not in Path(template).parts:
                    state_paths.append((entry["id"], entry["kind"], template[2:]))
    for product, kind, relative in dict.fromkeys(state_paths):
        if not reader.allowed(scope):
            return
        path = _directory_or_file(home, relative, reader, scope, directory=True)
        if path is None:
            continue
        _attach(result, product, kind, owner, path, [
            {"type": "agent_state_directory", "identity": Path(relative).name, "path": str(path),
             "config_owner": owner, "host_product_id": product},
        ], directory=True)
