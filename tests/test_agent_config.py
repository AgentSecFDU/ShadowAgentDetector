import json
import sys

from shadow_agent_detector.collectors.agent_config import collect_agent_configuration
from shadow_agent_detector.collectors.common import Reader
from shadow_agent_detector.main import main
from shadow_agent_detector.models import Asset, Inventory


def write(root, relative, content):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_cli_attaches_config_evidence_without_exporting_secrets(tmp_path, monkeypatch, capsys):
    write(tmp_path, ".codex/config.toml", """
[mcp_servers.internal]
url = "https://user:PASS_SENTINEL@gateway.example:8443/SECRET_PATH?token=QUERY_SENTINEL"
enabled = false
[mcp_servers.internal.http_headers]
Authorization = "HEADER_SENTINEL"
[mcp_servers.internal.env]
OPENAI_API_KEY = "KEY_SENTINEL"
[model_providers.office]
base_url = "http://127.0.0.1:9000/v1/SECRET_PATH"
env_key = "OPENAI_API_KEY"
""")
    asset = Asset("openai-codex", "OpenAI Codex", "cli", "/opt/codex", tmp_path.name, "packages", "fixture")

    def discover(**options):
        assert options["include_agent_config"]
        result = Inventory([asset])
        collect_agent_configuration(Reader(result), result, options["homes"][0], tmp_path.name, "Linux")
        return result

    monkeypatch.delenv("SHADOW_AGENT_API_URL", raising=False)
    monkeypatch.setattr(sys, "argv", ["shadow-agent-detector", "--once", "--agent-config", "--json", "--home", str(tmp_path)])
    monkeypatch.setattr("shadow_agent_detector.main.discover_installations", discover)
    monkeypatch.setattr("shadow_agent_detector.main.scan_snapshot", lambda **_: ([], True))
    main()
    output = capsys.readouterr().out
    assert not any(value in output for value in ("PASS_SENTINEL", "SECRET_PATH", "QUERY_SENTINEL",
                                                  "HEADER_SENTINEL", "KEY_SENTINEL"))
    found = json.loads(output)["inventory"]["assets"][0]
    evidence = {entry["type"]: entry for entry in found["evidence"]}
    assert evidence["mcp_server_declared"]["origin"] == "https://gateway.example:8443"
    assert evidence["mcp_server_declared"]["enabled_declared"] is False
    assert evidence["mcp_server_declared"]["credential_variables"] == ["OPENAI_API_KEY"]
    assert evidence["model_endpoint_configured"]["origin"] == "http://127.0.0.1:9000"
    assert evidence["credential_variable_referenced"]["identity"] == "OPENAI_API_KEY"
    assert found["installed"] and found["running"] is False and found["authorization"] == "unsanctioned"


def test_jsonc_host_config_does_not_invent_plugin_assets(tmp_path):
    write(tmp_path, ".config/Code/User/mcp.json", """
    {
      // User configuration
      "unusedNumber": 123,
      "servers": {
        "remote": {"type": "http", "url": "https://models.example/v1//test", "enabled": true,},
      },
    }
    """)
    result = Inventory()
    collect_agent_configuration(Reader(result), result, tmp_path, "alice", "Linux")
    assert not result.assets and result.complete
    (row,) = result.review_queue
    assert row["suspected_product_id"] == "vscode"
    assert row["evidence"][0]["origin"] == "https://models.example"
    assert row["evidence"][0]["enabled_declared"] is True


def test_unreadable_or_malformed_files_do_not_erase_other_config_evidence(tmp_path):
    outside = write(tmp_path, "unrelated.json", '{"mcpServers":{"wrong":{"command":"bad"}}}')
    (tmp_path / ".claude.json").symlink_to(outside)
    write(tmp_path, ".cursor/mcp.json", '{"mcpServers":')
    write(tmp_path, ".claude/settings.json", json.dumps({"env": {
        "ANTHROPIC_BASE_URL": "https://gateway.example/r",
        "ANTHROPIC_API_KEY": "secret",
    }}))
    result = Inventory()
    collect_agent_configuration(Reader(result), result, tmp_path, "alice", "Linux")
    assert not result.assets and not result.complete
    coverage = next(iter(result.coverage.values()))
    assert {"config_link_skipped", "agent_config_invalid"} <= set(coverage["reasons"])
    row = next(item for item in result.review_queue if item["kind"] == "agent_configuration")
    assert row["suspected_product_id"] == "claude-code"
    assert {item["type"] for item in row["evidence"]} == {"model_endpoint_configured", "credential_variable_declared"}
    assert "secret" not in json.dumps(result.to_dict())
