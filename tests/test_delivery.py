import json
import threading
from unittest.mock import patch

from shadow_agent_detector.reporter import Reporter


def test_background_submission_cannot_block_detector_publish(tmp_path):
    entered, release = threading.Event(), threading.Event()
    reporter = Reporter("http://example.invalid", state_dir=str(tmp_path), background=True)
    def blocked(_):
        entered.set()
        release.wait(3)
        return False
    try:
        with patch.object(reporter, "submit", side_effect=blocked):
            reporter.publish(reporter.event("agent_started", {"agent_id": "cline"}))
            assert entered.wait(1)
            # The network worker is still blocked; publishing a second event must return.
            reporter.publish(reporter.event("agent_stopped", {"agent_id": "cline"}))
            assert len(reporter.queue.read_text().splitlines()) == 2
            release.set()
    finally:
        release.set()
        reporter.close()


def test_ack_does_not_erase_events_appended_during_network_delivery(tmp_path):
    reporter = Reporter("http://example.invalid", state_dir=str(tmp_path))
    first = reporter.event("agent_started", {"agent_id": "cline"})
    second = reporter.event("agent_stopped", {"agent_id": "cline"})
    with patch.object(reporter, "submit", return_value=False):
        reporter.publish(first)
    def deliver(_):
        with patch.object(reporter, "submit", return_value=False):
            reporter.publish(second)
        return True
    with patch.object(reporter, "submit", side_effect=deliver):
        reporter.flush()
    assert [json.loads(line)["event_id"] for line in reporter.queue.read_text().splitlines()] == [second["event_id"]]


def test_outage_stops_retry_batch_after_first_timeout(tmp_path):
    reporter = Reporter("http://example.invalid", state_dir=str(tmp_path))
    with patch.object(reporter, "submit", return_value=False):
        for _ in range(3):
            reporter.publish(reporter.event("agent_started", {"agent_id": "cline"}))
    with patch.object(reporter, "submit", return_value=False) as submit:
        reporter.flush()
        assert submit.call_count == 1
    assert len(reporter.queue.read_text().splitlines()) == 3


def test_version_two_events_keep_asset_separate_from_legacy_agent():
    reporter = Reporter()
    event = reporter.inventory_event("asset_discovered", {"asset": {"asset_id": "test"}})
    assert event["schema_version"] == 2 and "agent" not in event and event["asset"]["asset_id"] == "test"
