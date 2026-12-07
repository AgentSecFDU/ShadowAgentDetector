import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from shadow_agent_detector import service
from shadow_agent_detector.models import Asset, Inventory


def _inventory():
    asset = Asset("cursor", "Cursor", "ai_ide", "/Applications/Cursor.app", "system",
                  "applications:system", "macos_bundle", version="1.0")
    return Inventory(assets=[asset], coverage={"applications:system": {"status": "ok", "reasons": []}})


def _agent():
    return {"agent_id": "cursor", "agent_name": "Cursor", "pid": 10, "pids": [10],
            "platform_context": "host", "confidence": "high", "score": 70, "evidence": [],
            "observations": [{"pid": 10, "exe": "/Applications/Cursor.app/Contents/MacOS/Cursor",
                              "script_path": "", "owner": "alice"}]}


class RunScanTest(unittest.TestCase):
    def test_output_matches_cli_schema_and_correlates_runtime(self):
        with patch.object(service, "discover_installations", return_value=_inventory()), \
                patch.object(service, "scan_snapshot", return_value=([_agent()], True)):
            result = service.run_scan(service.ScanOptions())
        self.assertTrue(result["reliable"])
        self.assertEqual(result["inventory"]["schema_version"], 2)
        asset = result["inventory"]["assets"][0]
        self.assertTrue(asset["running"])
        self.assertEqual(asset["authorization"], "unsanctioned")
        self.assertEqual(result["agents"][0]["authorization"], "unsanctioned")

    def test_policy_file_is_applied(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({"approved": ["cursor"]}))
            with patch.object(service, "discover_installations", return_value=_inventory()), \
                    patch.object(service, "scan_snapshot", return_value=([_agent()], True)):
                result = service.run_scan(service.ScanOptions(policy_path=str(path)))
        self.assertEqual(result["inventory"]["assets"][0]["authorization"], "approved")

    def test_save_and_load_roundtrip_and_legacy_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scan.json"
            service.save_result({"reliable": True, "agents": [], "inventory": {"assets": []}}, path)
            self.assertEqual(service.load_result(path)["inventory"], {"assets": []})
            path.write_text(json.dumps({"agents": []}))
            self.assertEqual(service.load_result(path)["inventory"]["assets"], [])
            path.write_text("[]")
            with self.assertRaises(ValueError):
                service.load_result(path)


class SummaryAndTrackerTest(unittest.TestCase):
    def _result(self, **asset_fields):
        asset = {"asset_id": "a1", "product_id": "cursor", "product_name": "Cursor", "asset_type": "ai_ide",
                 "install_path": "/Applications/Cursor.app", "scope": "applications:system",
                 "authorization": "unsanctioned", "installed": True, "running": True, "version": "1.0",
                 **asset_fields}
        return {"reliable": True, "agents": [_agent()],
                "inventory": {"assets": [asset], "review_queue": [{"reason": "filename_only"}],
                              "coverage": {"applications:system": {"status": "ok", "reasons": []}}}}

    def test_summarize_counts(self):
        summary = service.summarize(self._result())
        self.assertEqual((summary["assets"], summary["running"], summary["risky"], summary["review"]), (1, 1, 1, 1))
        self.assertEqual(summary["by_type"], {"ai_ide": 1})
        self.assertEqual(len(summary["attention"]), 1)

    def test_tracker_events(self):
        tracker = service.ScanTracker()
        kinds = [e["event_type"] for e in tracker.update(self._result())]
        self.assertEqual(sorted(kinds), ["agent_started", "asset_discovered"])
        self.assertEqual(tracker.update(self._result()), [])
        changed = tracker.update(self._result(version="2.0"))
        self.assertEqual([e["event_type"] for e in changed], ["asset_changed"])
        self.assertIn("1.0 → 2.0", changed[0]["detail"])
        empty = {"reliable": True, "agents": [],
                 "inventory": {"assets": [], "coverage": {"applications:system": {"status": "ok"}}}}
        self.assertEqual(sorted(e["event_type"] for e in tracker.update(empty)), ["agent_stopped", "asset_removed"])

    def test_tracker_keeps_assets_when_source_incomplete(self):
        tracker = service.ScanTracker()
        tracker.update(self._result())
        partial = {"reliable": True, "agents": [_agent()],
                   "inventory": {"assets": [], "coverage": {"applications:system": {"status": "partial"}}}}
        self.assertEqual(tracker.update(partial), [])
        self.assertTrue(tracker.assets["a1"]["stale"])
