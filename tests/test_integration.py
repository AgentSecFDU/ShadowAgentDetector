import json
import sys
import threading
from unittest.mock import patch

from shadow_agent_detector.main import main
from shadow_agent_detector.models import Asset, Inventory


def test_inventory_cli_emits_v2_and_legacy_stays_available(capsys, monkeypatch):
    monkeypatch.delenv("SHADOW_AGENT_API_URL", raising=False)
    installation = Asset("cline", "Cline", "ide_extension", "/tmp/plugin", "alice", "extensions", "editor_extension")
    with patch("shadow_agent_detector.main.scan_snapshot", return_value=([], True)), patch(
        "shadow_agent_detector.main.discover_installations", return_value=Inventory(assets=[installation])
    ), patch.object(sys, "argv", ["shadow-agent-detector", "--once", "--inventory", "--no-system", "--format", "json"]):
        main()
    output = json.loads(capsys.readouterr().out)
    assert output["agents"] == []
    asset = output["inventory"]["assets"][0]
    assert output["inventory"]["schema_version"] == 2
    assert asset["installed"] is True and asset["running"] is None
    assert asset["authorization"] == "unsanctioned"


def test_slow_installation_scan_does_not_block_runtime_loop(monkeypatch):
    monkeypatch.delenv("SHADOW_AGENT_API_URL", raising=False)
    entered, release = threading.Event(), threading.Event()
    def slow_scan(**_):
        entered.set()
        release.wait(3)
        return Inventory()
    calls = []
    def scan(**_):
        calls.append(1)
        assert entered.wait(1)
        return [], True
    def sleep(_):
        if len(calls) >= 2:
            release.set()
            raise KeyboardInterrupt
    try:
        with patch("shadow_agent_detector.main.scan_snapshot", side_effect=scan), patch(
            "shadow_agent_detector.main.discover_installations", side_effect=slow_scan
        ), patch("shadow_agent_detector.main.time.sleep", side_effect=sleep), patch.object(
            sys, "argv", ["shadow-agent-detector", "--inventory", "--no-system"]
        ):
            main()
        assert len(calls) >= 2
    finally:
        release.set()
