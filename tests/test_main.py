import sys
import unittest
from unittest.mock import patch

from shadow_agent_detector.main import main, run_once


class _Reporter:
    def event(self, event_type, agent):
        return {"event_type": event_type, "agent": agent}

    def publish(self, event):
        pass


class _ConfiguredReporter(_Reporter):
    url = "http://example.test"
    published = []

    def __init__(self, *_):
        pass

    def publish(self, event):
        self.published.append(event)


class MainTest(unittest.TestCase):
    def test_once_publishes_a_snapshot_when_api_is_configured(self):
        agent = {"agent_id": "openai-codex", "platform_context": "host"}
        _ConfiguredReporter.published = []
        with patch("shadow_agent_detector.main.Reporter", _ConfiguredReporter), patch(
            "shadow_agent_detector.main.scan_snapshot", return_value=([agent], True)
        ), patch.object(sys, "argv", ["shadow-agent-detector", "--once"]):
            main()
        self.assertEqual(_ConfiguredReporter.published[0]["event_type"], "agent_snapshot")

    def test_started_event_is_emitted_to_local_stdout_hook(self):
        emitted = []
        agent = {"agent_id": "openai-codex", "platform_context": "host", "instance_id": "1"}
        with patch("shadow_agent_detector.main.scan_snapshot", return_value=([agent], True)):
            run_once({}, _Reporter(), emitted.append)
        self.assertEqual(emitted, [{"event_type": "agent_started", "agent": agent}])

    def test_pid_membership_change_emits_updated_event(self):
        emitted = []
        old = {"agent_id": "openai-codex", "platform_context": "host", "instance_id": "1", "pid": 1, "pids": [1]}
        new = {"agent_id": "openai-codex", "platform_context": "host", "instance_id": "1", "pid": 2, "pids": [2]}
        with patch("shadow_agent_detector.main.scan_snapshot", return_value=([new], True)):
            run_once({("openai-codex", "host"): old}, _Reporter(), emitted.append)
        self.assertEqual(emitted[0]["event_type"], "agent_updated")
        self.assertEqual(emitted[0]["previous_pids"], [1])
