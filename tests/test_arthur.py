import copy
import importlib.util
import json
import plistlib
from pathlib import Path
from unittest.mock import patch

import pytest

from shadow_agent_detector.catalog import load_catalog, lookup
from shadow_agent_detector.collectors.applications import collect_macos, windows_app_record
from shadow_agent_detector.collectors.browser_extensions import collect_browser_extensions
from shadow_agent_detector.collectors.common import Reader
from shadow_agent_detector.collectors.extensions import collect_extensions
from shadow_agent_detector.collectors.known_paths import collect_known_paths
from shadow_agent_detector.collectors.packages import collect_npm
from shadow_agent_detector.inventory import InventoryState, correlate_runtime
from shadow_agent_detector.models import Inventory
from shadow_agent_detector.path_rules import matches_path
from shadow_agent_detector.scanner import Process, match_processes


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))


def test_rename_of_chatgpt_bundle_is_recognized_and_provenance_retained(tmp_path):
    app = tmp_path / "ChatGPT.app/Contents"
    app.mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.openai.codex", "CFBundleShortVersionString": "2.0"}))
    result = Inventory()
    collect_macos(Reader(result), result, tmp_path, "alice")
    assert len(result.assets) == 1 and result.assets[0].product_id == "chatgpt-desktop"
    proof = result.assets[0].evidence[0]["catalog_provenance"][0]
    assert proof["route"] == "bundle_ids" and proof["proof"][0]["run"]


def test_kiro_crew_bundle_is_separate_from_kiro_ide_and_cli(tmp_path):
    app = tmp_path / "Renamed Crew.app/Contents"
    app.mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.amazon.kiro.crew", "CFBundleShortVersionString": "0.14.0",
    }))
    result = Inventory()
    collect_macos(Reader(result), result, tmp_path, "alice")
    assert [(asset.product_id, asset.version) for asset in result.assets] == [("kiro-crew", "0.14.0")]
    assert lookup("bundle_ids", "com.amazon.kiro.crew")["id"] == "kiro-crew"
    assert lookup("bundle_ids", "dev.kiro.desktop")["id"] == "kiro"
    assert lookup("bundle_ids", "com.amazon.codewhisperer")["id"] == "kiro-cli"


def test_kiro_crew_app_runtime_is_detected_without_matching_kiro_ide(tmp_path):
    app = tmp_path / "KiroCrew.app/Contents"
    app.mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.amazon.kiro.crew"}))
    inventory = Inventory()
    collect_macos(Reader(inventory), inventory, tmp_path, "alice")
    processes = [
        Process(101, 1, "KiroCrew", "", str(app / "MacOS/KiroCrew"), owner="alice"),
        Process(102, 101, "python3.12", "python3.12 -m kiro_crew", str(app / "Resources/backend-dist/python3.12"), owner="alice"),
        Process(103, 1, "python3", "python3 worker.py --output /tmp/kirocrew-report", "/usr/bin/python3", owner="alice"),
    ]
    detections = match_processes(processes, known_assets=[asset.to_dict() for asset in inventory.assets])
    assert [item["agent_id"] for item in detections] == ["kiro-crew"]
    correlated = correlate_runtime(inventory, detections, reliable=True)
    assert len(correlated.assets) == 1
    assert correlated.assets[0].product_id == "kiro-crew"
    assert correlated.assets[0].running is True
    assert correlated.assets[0].pids == [101, 102]
    assert correlated.assets[0].authorization == "unsanctioned"


@pytest.mark.parametrize("identity,product", [("anthropic.claude-code", "claude-code"),
                                              ("openai.chatgpt", "openai-codex"),
                                              ("google.geminicodeassist", "gemini-code-assist"),
                                              ("amazonwebservices.amazon-q-vscode", "amazon-q")])
def test_new_vscode_identifiers_become_installed_assets(tmp_path, identity, product):
    publisher, name = identity.split(".", 1)
    write(tmp_path / "renamed/package.json", {"publisher": publisher, "name": name, "version": "1.0"})
    result = Inventory()
    collect_extensions(Reader(result), result, tmp_path.parent, "alice", [("vscode", tmp_path)])
    assert len(result.assets) == 1 and result.assets[0].product_id == product
    assert result.assets[0].asset_type == "ide_extension" and result.assets[0].enabled is None
    assert not result.review_queue


def test_copilot_and_kilo_existing_ids_are_not_renamed_by_import():
    assert lookup("packages", "npm:@github/copilot")["id"] == "github-copilot"
    assert lookup("packages", "npm:@kilocode/cli")["id"] == "kilo-cli"
    assert lookup("extension_ids", "kilocode.kilo-code")["id"] == "kilo-code"
    assert lookup("packages", "npm:@openai/codex")["id"] == "openai-codex"


def test_identical_npm_alias_does_not_point_at_the_wrong_claude_product():
    assert lookup("packages", "brew:claude", "Darwin")["id"] == "claude-desktop"
    assert lookup("packages", "npm:@anthropic-ai/claude-code")["id"] == "claude-code"


def test_windows_family_and_uninstall_key_do_not_depend_on_display_name():
    result = Inventory()
    reader = Reader(result)
    windows_app_record(reader, result, {"DisplayName": "Localized Claude", "PackageFamilyName": "Claude_pzs8sxrjxfjjc",
                                       "InstallLocation": "C:\\Apps\\Claude"}, "appx", "alice")
    windows_app_record(reader, result, {"DisplayName": "Custom Cursor Name", "RegistryKey":
                                       r"HKCU\Uninstall\{DADADADA-ADAD-ADAD-ADAD-ADADADADADAD}}_is1"}, "registry", "alice")
    assert {a.product_id for a in result.assets} == {"claude-desktop", "cursor"}


def test_conflicting_windows_registry_identities_are_reviewed_not_silently_selected():
    result = Inventory()
    windows_app_record(Reader(result), result, {"DisplayName": "Cursor", "PackageFamilyName": "Claude_pzs8sxrjxfjjc"}, "registry", "alice")
    assert not result.assets
    assert result.coverage["registry"]["status"] == "partial"
    assert result.review_queue[0]["reason"] == "application_identity_conflict"


def test_path_match_has_segment_boundaries_and_windows_home_support():
    assert matches_path("~/.local/bin/claude", "/home/alice/.local/bin/claude", "/home/alice")
    assert not matches_path("~/.local/bin/claude", "/home/alice/.local/bin/claude-monitor", "/home/alice")
    assert not matches_path("~/.local/bin/claude", "/home/alice/.local/bin/claude.exe", "/home/alice")
    assert matches_path("~/.local/bin/claude.exe", r"C:\Users\alice\.local\bin\claude.exe", r"C:\Users\alice")
    assert not matches_path("~/.claude", "/home/alice/.claude/cache", "/home/alice", directory_only=True)


def test_state_directory_is_not_an_installation_or_running_agent(tmp_path):
    (tmp_path / ".claude").mkdir()
    result = Inventory()
    collect_known_paths(Reader(result), result, tmp_path, "alice", "Linux")
    assert not result.assets
    assert any(r.get("suspected_product_id") == "claude-code" for r in result.review_queue)


def test_known_binary_path_must_exist_and_be_executable(tmp_path):
    path = tmp_path / ".local/bin/prime-agent"
    path.parent.mkdir(parents=True)
    path.write_text("never execute")
    result = Inventory()
    collect_known_paths(Reader(result), result, tmp_path, "alice", "Linux")
    assert not result.assets
    path.chmod(0o755)
    collect_known_paths(Reader(result), result, tmp_path, "alice", "Linux")
    assert [a.product_id for a in result.assets] == ["prime-agent"]
    assert result.assets[0].running is None and result.assets[0].confidence == "medium"


def test_browser_agents_are_separate_by_profile_and_never_assumed_running(tmp_path):
    ident = "fcoeoabgfenejglbffodgkkbkcdhcgfn"
    for profile in ("Default", "Work Profile"):
        write(tmp_path / profile / "Extensions" / ident / "1.0_0/manifest.json", {"manifest_version": 3, "version": "1.0"})
    write(tmp_path / "Default/Extensions" / ("a" * 32) / "1.0_0/manifest.json", {"manifest_version": 3, "version": "1.0"})
    result = Inventory()
    collect_browser_extensions(Reader(result), result, tmp_path, "alice", "Darwin", [("chrome", tmp_path)])
    assert len(result.assets) == 2 and len({a.asset_id for a in result.assets}) == 2
    assert {a.host_editor for a in result.assets} == {"chrome/Default", "chrome/Work Profile"}
    result = correlate_runtime(result, [], reliable=True)
    assert all(a.running is None and a.enabled is None for a in result.assets)


def test_unreadable_browser_extension_does_not_generate_false_uninstall(tmp_path):
    path = tmp_path / "Default/Extensions/fcoeoabgfenejglbffodgkkbkcdhcgfn/1.0_0/manifest.json"
    write(path, {"manifest_version": 3, "version": "1.0"})
    state = InventoryState()
    def scan():
        result = Inventory()
        collect_browser_extensions(Reader(result), result, tmp_path, "alice", "Darwin", [("chrome", tmp_path)])
        return result
    state.update(scan())
    path.write_text("invalid")
    result, events = state.update(scan())
    assert result.assets[0].stale and not any(kind == "asset_removed" for kind, _ in events)


def test_platform_specific_identifier_cannot_claim_another_platform():
    assert lookup("bundle_ids", "com.openai.codex", "Linux") is None
    assert lookup("windows_package_ids", "Claude_pzs8sxrjxfjjc", "Darwin") is None
    assert lookup("bundle_ids", "com.openai.codex", "Darwin")["id"] == "chatgpt-desktop"


def test_ordinary_ports_and_model_runners_were_not_imported_as_agents():
    entries = load_catalog()
    assert not {"ollama", "lm-studio", "docker", "mcp-sdk", "litellm"} & {e["id"] for e in entries}
    assert all(r["route"] != "ports" for e in entries for r in e.get("arthur_identifiers", []))


def test_package_route_can_be_cli_even_when_product_also_ships_a_plugin(tmp_path):
    write(tmp_path / "cline/package.json", {"name": "cline", "version": "1.0"})
    result = Inventory()
    collect_npm(Reader(result), result, tmp_path, "alice")
    assert result.assets[0].asset_type == "cli"


def test_direct_process_paths_identify_without_weak_substring_matching():
    process = Process(101, 1, "mystery", "", "/home/alice/.local/share/claude/versions/2.1.0", owner="alice")
    with patch("shadow_agent_detector.scanner.applicable", return_value=True):
        result = match_processes([process])
    assert result[0]["agent_id"] == "claude-code"
    assert result[0]["evidence"][0]["type"] == "catalog_process_path"


def test_embedded_codex_remains_a_cli_when_outer_chatgpt_app_is_installed():
    known = [{"asset_id": "chatgpt", "product_id": "chatgpt-desktop", "asset_type": "desktop",
              "owner": "system", "install_path": "/Applications/ChatGPT.app"}]
    processes = [Process(101, 1, "Codex", "", "/Applications/ChatGPT.app/Contents/MacOS/Codex"),
                 Process(102, 101, "codex", "codex app-server",
                         "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex")]
    result = match_processes(processes, known_assets=known)
    assert {r["agent_id"] for r in result} == {"openai-codex", "chatgpt-desktop"}


def load_importer():
    path = Path(__file__).resolve().parents[1] / "tools/import_arthur_catalog.py"
    spec = importlib.util.spec_from_file_location("import_arthur_catalog", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def document():
    return {"format": "ai-detection-spec/0.2", "source": {"commit": "a" * 40},
            "routes": {"npm": {"match": "exact", "platform": "all"}, "ports": {"retired": True}},
            "agents": [{"id": "custom", "name": "Custom", "classification": "Coding agent", "platforms": ["darwin", "linux", "windows"],
                        "identifiers": [{"route": "npm", "value": "@corp/agent", "status": "current",
                                         "proof": [{"scenario": "fixture", "run": "123"}]}]}]}


def test_import_is_repeatable_and_retains_pinned_proof():
    module = load_importer()
    first, _ = module.adapt(document(), [])
    second, _ = module.adapt(document(), first)
    assert first == second
    assert first[0]["arthur_identifiers"][0]["proof"][0]["run"] == "123"


def test_import_preserves_locally_verified_crew_identity():
    module = load_importer()
    crew = lookup("bundle_ids", "com.amazon.kiro.crew")
    updated, stats = module.adapt(document(), [crew])
    assert next(entry for entry in updated if entry["id"] == "kiro-crew") == crew
    assert stats["local_additions"] == 1


def test_import_refuses_unknown_format_and_unproved_current_identifier():
    module = load_importer()
    bad = copy.deepcopy(document())
    bad["format"] = "ai-detection-spec/900"
    with pytest.raises(ValueError):
        module.adapt(bad, [])
    bad = copy.deepcopy(document())
    bad["agents"][0]["identifiers"][0]["proof"] = []
    with pytest.raises(ValueError):
        module.adapt(bad, [])
