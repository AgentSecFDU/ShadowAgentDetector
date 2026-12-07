"""桌面客户端 offscreen 冒烟测试；未安装 PySide6 时自动跳过。"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtWidgets import QApplication
    HAS_PYSIDE6 = True
except ImportError:
    HAS_PYSIDE6 = False


def _sample_result() -> dict:
    return {
        "reliable": True,
        "scanned_at": "2026-12-07T08:00:00+00:00",
        "scan_seconds": 0.15,
        "agents": [
            {
                "agent_id": "cursor",
                "agent_name": "Cursor",
                "pid": 1234,
                "pids": [1234, 1235],
                "authorization": "unsanctioned",
                "platform_context": "host",
                "confidence": "high",
                "score": 70,
                "evidence": [{"type": "installed_asset_path", "value": "asset-1"}],
                "observations": [
                    {"pid": 1234, "exe": "/Applications/Cursor.app/Contents/MacOS/Cursor",
                     "script_path": "", "owner": "alice"},
                ],
            }
        ],
        "inventory": {
            "schema_version": 2,
            "assets": [
                {
                    "asset_id": "asset-1",
                    "product_id": "cursor",
                    "product_name": "Cursor",
                    "asset_type": "ai_ide",
                    "install_path": "/Applications/Cursor.app",
                    "owner": "system",
                    "scope": "applications:system",
                    "install_method": "macos_bundle",
                    "version": "1.2.3",
                    "host_editor": None,
                    "extension_id": None,
                    "installed": True,
                    "running": True,
                    "enabled": None,
                    "pids": [1234, 1235],
                    "authorization": "unsanctioned",
                    "confidence": "high",
                    "evidence": [{"type": "bundle_id", "identity": "com.todesktop.230313mzl4w4u92"}],
                    "related_paths": [],
                    "stale": False,
                    "platform_context": "host",
                },
                {
                    "asset_id": "asset-2",
                    "product_id": "claude-code",
                    "product_name": "Claude Code",
                    "asset_type": "ide_extension",
                    "install_path": "/Users/alice/.vscode/extensions/anthropic.claude-code-2.0.0",
                    "owner": "alice",
                    "scope": "extensions:alice:vscode",
                    "install_method": "editor_extension",
                    "version": "2.0.0",
                    "host_editor": "vscode",
                    "extension_id": "anthropic.claude-code",
                    "installed": True,
                    "running": None,
                    "enabled": None,
                    "pids": [],
                    "authorization": "approved",
                    "confidence": "medium",
                    "evidence": [{"type": "extension_manifest", "identity": "anthropic.claude-code"}],
                    "related_paths": [],
                    "stale": False,
                    "platform_context": "host",
                },
            ],
            "coverage": {
                "applications:system": {"status": "ok", "reasons": []},
                "extensions:alice:vscode": {"status": "partial", "reasons": ["directory_unreadable"]},
            },
            "review_queue": [
                {
                    "kind": "agent_configuration",
                    "reason": "configuration_only",
                    "path": "/Users/alice/.config/mcp.json",
                    "owner": "alice",
                    "suspected_product_id": "vscode",
                    "evidence": [
                        {"type": "mcp_server_declared", "identity": "demo", "transport": "http",
                         "origin": "https://mcp.example.com", "credential_variables": ["API_KEY"]},
                    ],
                }
            ],
            "complete": False,
            "duration_seconds": 0.12,
        },
    }


@unittest.skipUnless(HAS_PYSIDE6, "PySide6 未安装，跳过桌面界面测试")
class DesktopSmokeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def _window(self):
        from shadow_agent_detector.desktop.main_window import MainWindow
        return MainWindow(notifications=False)

    def test_apply_result_populates_all_views(self):
        window = self._window()
        result = _sample_result()
        events = window.tracker.update(result)
        window.apply_result(result, events)

        self.assertEqual(window.asset_model.rowCount(), 2)
        self.assertEqual(window.asset_proxy.rowCount(), 2)
        self.assertEqual(window.agent_model.rowCount(), 1)
        self.assertEqual(window.review_model.rowCount(), 1)
        self.assertEqual(window.coverage_model.rowCount(), 2)
        self.assertEqual(window.attention_model.rowCount(), 1)
        self.assertGreaterEqual(window.event_model.rowCount(), 2)
        self.assertEqual(window.cards["assets"].value.text(), "2")
        self.assertEqual(window.cards["risky"].value.text(), "1")
        self.assertIn("待审  (1)", window.sidebar.item(3).text())
        window.close()

    def test_asset_filters_and_detail_html(self):
        window = self._window()
        window.apply_result(_sample_result(), [])

        window.search.setText("claude")
        self.assertEqual(window.asset_proxy.rowCount(), 1)
        window.search.setText("")

        window.asset_proxy.set_filters(authorization="unsanctioned")
        self.assertEqual(window.asset_proxy.rowCount(), 1)
        window.asset_proxy.set_filters(authorization="", running="running")
        self.assertEqual(window.asset_proxy.rowCount(), 1)
        window.asset_proxy.set_filters(running="", asset_type="cli")
        self.assertEqual(window.asset_proxy.rowCount(), 0)
        window.asset_proxy.set_filters(asset_type="")

        # 选中第一行应渲染详情 HTML
        index = window.asset_proxy.index(0, 0)
        window.asset_view.setCurrentIndex(index)
        self.assertIn("Cursor", window.asset_detail.toPlainText())
        window.close()

    def test_load_file_imports_json(self):
        window = self._window()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scan.json"
            path.write_text(json.dumps(_sample_result()), encoding="utf-8")
            window.load_file(str(path))
        self.assertEqual(window.asset_model.rowCount(), 2)
        self.assertEqual(window.events[0]["event_type"], "scan_imported")
        window.close()

    def test_cli_parser_defaults(self):
        from shadow_agent_detector.desktop.app import build_parser
        args = build_parser().parse_args(["--load", "a.json", "--no-system", "--no-agent-config"])
        self.assertEqual(args.load, "a.json")
        self.assertTrue(args.no_system)
        self.assertTrue(args.no_agent_config)

    def test_close_while_scan_running_does_not_hang_or_crash(self):
        import threading
        from unittest.mock import patch

        release = threading.Event()

        def slow_scan(_options):
            release.wait(5)
            return _sample_result()

        window = self._window()
        window.auto_timer.start(1000)
        try:
            with patch("shadow_agent_detector.desktop.worker.run_scan", side_effect=slow_scan):
                window.start_scan()
                self.assertTrue(window.worker.isRunning())
                window.quit_app()
                self.assertTrue(window._closing)
                self.assertFalse(window.auto_timer.isActive())
        finally:
            release.set()
            if window.worker is not None:
                window.worker.wait(1000)
