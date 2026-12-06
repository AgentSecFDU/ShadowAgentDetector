import json
import sys
from unittest.mock import patch

from shadow_agent_detector.console import event, snapshot, table, width
from shadow_agent_detector.main import main


def sample():
    return {"reliable": True, "agents": [], "inventory": {
        "duration_seconds": 0.1,
        "assets": [
            {"product_name": "Antigravity", "asset_type": "ai_ide", "version": "2.0",
             "authorization": "unsanctioned", "running": True, "installed": True,
             "owner": "system", "install_path": "/Applications/Antigravity.app",
             "pids": list(range(100, 120)), "asset_id": "hidden-in-default-view"},
            {"product_name": "Cline", "asset_type": "ide_extension", "version": "3.0",
             "authorization": "approved", "running": None, "installed": True,
             "owner": "alice", "host_editor": "vscode", "install_path": "/home/alice/.vscode/extensions/cline"},
        ],
        "review_queue": [{"identity": "corp.assistant", "reason": "uncatalogued_ai_category"}],
        "coverage": {"healthy-source": {"status": "ok", "reasons": []},
                     "applications": {"status": "partial", "reasons": ["invalid_application_manifest"]}},
    }}


def test_default_view_deduplicates_detail_and_explains_unknown_states():
    text = snapshot(sample(), columns=120)
    assert "资产 2 项" in text and "运行中 1 项" in text
    assert "运行未知" in text and "未批准" in text
    assert "hidden-in-default-view" not in text and "119" not in text
    assert "healthy-source" not in text and "应用清单损坏" in text
    assert "corp.assistant" in text and "系统安装不代表已批准" in text


def test_details_keep_full_paths_and_expose_evidence():
    text = snapshot(sample(), details=True, columns=160)
    assert "hidden-in-default-view" in text and "healthy-source" in text
    assert "/Applications/Antigravity.app" in text


def test_narrow_terminal_uses_cards_instead_of_a_wide_table():
    text = snapshot(sample(), columns=60)
    assert "[1] Antigravity (AI IDE)" in text
    assert "[2] Cline (IDE插件)" in text


def test_unicode_table_alignment_wraps_without_losing_text():
    text = table(["产品", "状态"], [["中文工具很长的名字", "运行未知"], ["Codex", "已批准"]], [8, 8])
    assert "中文工具很长的名字" in "".join("".join(line.split()) for line in text.splitlines()[2:]).replace("运行未知", "")
    assert all(width(line) <= 18 for line in text.splitlines())


def test_terminal_control_sequences_are_neutralized():
    output = sample()
    output["inventory"]["assets"][0]["product_name"] = "AI\x1b[2J\nInjected"
    assert "\x1b" not in snapshot(output)


def test_runtime_collection_failure_is_visible_without_inventory():
    assert "不可用" in snapshot({"reliable": False, "agents": []})


def test_event_is_one_readable_line_without_pid_dump():
    text = event({"event_type": "asset_changed", "asset": sample()["inventory"]["assets"][0]})
    assert "资产变化" in text and "Antigravity" in text and "运行中" in text
    assert "\n" not in text and "119" not in text


def test_cli_default_table_and_explicit_json(capsys, monkeypatch):
    monkeypatch.delenv("SHADOW_AGENT_API_URL", raising=False)
    for options in ([], ["--format", "json"], ["--json"]):
        with patch("shadow_agent_detector.main.scan_snapshot", return_value=([], True)), patch.object(
            sys, "argv", ["shadow-agent-detector", "--once", *options]
        ):
            main()
        text = capsys.readouterr().out
        if options:
            assert json.loads(text) == {"reliable": True, "agents": []}
        else:
            assert "扫描结果" in text and not text.startswith("{")
