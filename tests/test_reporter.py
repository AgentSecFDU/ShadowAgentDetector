import json
import tempfile
import unittest
from pathlib import Path

from shadow_agent_detector.reporter import Reporter


class ReporterTest(unittest.TestCase):
    def test_failed_delivery_is_persisted_for_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            reporter = Reporter("http://127.0.0.1:1/events", state_dir=directory)
            reporter.publish(reporter.event("agent_started", {"agent_id": "openai-codex"}))
            rows = [json.loads(line) for line in Path(directory, "events.jsonl").read_text().splitlines()]
            self.assertEqual(rows[0]["event_type"], "agent_started")

    def test_no_backend_does_not_create_a_queue(self):
        with tempfile.TemporaryDirectory() as directory:
            reporter = Reporter(state_dir=directory)
            reporter.publish(reporter.event("agent_started", {"agent_id": "openai-codex"}))
            self.assertFalse(Path(directory, "events.jsonl").exists())
