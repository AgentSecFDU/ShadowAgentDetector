import json

import pytest

from shadow_agent_detector.policy import Policy


def test_default_policy_preserves_allowlist():
    assert Policy().classify({"product_id": "claude-code"}) == "approved"
    assert Policy().classify({"product_id": "openai-codex"}) == "unsanctioned"


def test_no_policy_rules_does_not_imply_approval(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text("{}")
    assert Policy.load(str(path)).classify({"product_id": "cline"}) == "unknown"


def test_deny_beats_allow_and_checks_plugin_version(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"approved": ["cline"], "rules": [{"action": "deny", "product_id": "cline",
                                                                  "versions": ["1.0"], "host_editor": "vscode"}]}))
    policy = Policy.load(str(path))
    assert policy.classify({"product_id": "cline", "version": "1.0", "host_editor": "vscode"}) == "forbidden"
    assert policy.classify({"product_id": "cline", "version": "2.0", "host_editor": "vscode"}) == "approved"
    assert policy.classify({"product_id": "cline", "host_editor": "vscode"}) == "unknown"


@pytest.mark.parametrize("data", [{"approved": "cline"}, {"rules": [{"action": "allow"}]},
                                   {"rules": [{"action": "allow", "product_id": "cline", "versions": "1.0"}]},
                                   {"approvd": ["cline"]}, []])
def test_invalid_policy_fails_instead_of_silently_allowing(tmp_path, data):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        Policy.load(str(path))
