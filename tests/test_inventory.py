import json
import plistlib

from shadow_agent_detector.collectors.applications import collect_macos, windows_app_record, collect_linux_packages
from shadow_agent_detector.collectors.common import Reader
from shadow_agent_detector.collectors.extensions import collect_extensions
from shadow_agent_detector.collectors.packages import collect_npm, collect_bin, collect_python
from shadow_agent_detector.inventory import InventoryState, correlate_runtime, discover_installations, merge_assets
from shadow_agent_detector.models import Inventory
from shadow_agent_detector.scanner import Process, match_processes


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))
    return path


def extension(root, folder="renamed-folder", ident="saoudrizwan.claude-dev", version="3.0.0"):
    publisher, name = ident.split(".", 1)
    write(root / folder / "package.json", {"publisher": publisher, "name": name, "version": version})


def scan_extensions(root, editor="vscode"):
    result = Inventory()
    collect_extensions(Reader(result), result, root.parent, "alice", [(editor, root)])
    return result


def test_extension_is_found_while_editor_is_closed_and_folder_renamed(tmp_path):
    extension(tmp_path)
    result = scan_extensions(tmp_path)
    asset = result.assets[0]
    assert asset.product_id == "cline"
    assert asset.version == "3.0.0"
    assert asset.installed is True and asset.running is None and asset.enabled is None


def test_plugin_manifest_is_not_an_ai_execution_signal(tmp_path):
    extension(tmp_path)
    result = correlate_runtime(scan_extensions(tmp_path), [], reliable=True)
    assert result.assets[0].running is None


def test_same_extension_under_different_editor_and_owner_is_separate(tmp_path):
    extension(tmp_path)
    a = scan_extensions(tmp_path, "vscode").assets[0]
    b = scan_extensions(tmp_path, "cursor").assets[0]
    assert a.asset_id != b.asset_id
    b.host_editor = "vscode"
    b.owner = "bob"
    assert a.asset_id != b.asset_id


def test_negative_extension_and_forged_folder_name_are_not_catalogued(tmp_path):
    extension(tmp_path, folder="saoudrizwan.claude-dev-3.0.0", ident="esbenp.prettier-vscode")
    assert scan_extensions(tmp_path).assets == []


def test_obsolete_extension_is_skipped_but_disabled_is_still_inventory(tmp_path):
    extension(tmp_path, folder="old")
    extension(tmp_path, folder="current", version="3.1.0")
    write(tmp_path / ".obsolete", {"old": True})
    # Disablement data elsewhere must not erase installed software.
    write(tmp_path / "disabled.json", ["saoudrizwan.claude-dev"])
    assert [a.version for a in scan_extensions(tmp_path).assets] == ["3.1.0"]


def test_corrupt_manifest_degrades_coverage_instead_of_becoming_uninstalled(tmp_path):
    extension(tmp_path)
    state = InventoryState()
    state.update(scan_extensions(tmp_path))
    (tmp_path / "renamed-folder/package.json").write_text("broken")
    result, events = state.update(scan_extensions(tmp_path))
    assert len(result.assets) == 1 and result.assets[0].stale
    assert "asset_removed" not in [kind for kind, _ in events]


def test_removal_requires_successful_scan_of_the_original_surface(tmp_path):
    extension(tmp_path)
    state = InventoryState()
    state.update(scan_extensions(tmp_path))
    result, events = state.update(Inventory())
    assert len(result.assets) == 1
    assert all(e[0] != "asset_removed" for e in events)
    import shutil
    shutil.rmtree(tmp_path / "renamed-folder")
    result, events = state.update(scan_extensions(tmp_path))
    assert result.assets == []
    assert [e[0] for e in events] == ["asset_removed"]


def test_version_update_has_stable_asset_id(tmp_path):
    extension(tmp_path, version="3.0.0")
    before = scan_extensions(tmp_path).assets[0]
    extension(tmp_path, version="3.1.0")
    after = scan_extensions(tmp_path).assets[0]
    assert before.asset_id == after.asset_id and before.version != after.version


def test_coexisting_plugin_versions_are_not_resolved_by_directory_order(tmp_path):
    extension(tmp_path, folder="a", version="9.0.0")
    extension(tmp_path, folder="b", version="10.0.0")
    assets = merge_assets(scan_extensions(tmp_path).assets)
    assert len(assets) == 1 and assets[0].version is None
    assert len(assets[0].related_paths) == 1


def test_unknown_extension_ai_category_is_review_only(tmp_path):
    write(tmp_path / "custom/package.json", {"publisher": "corp", "name": "assistant", "categories": ["AI"]})
    result = scan_extensions(tmp_path)
    assert not result.assets and result.review_queue[0]["identity"] == "corp.assistant"


def test_npm_and_renamed_symlink_launcher_are_one_install(tmp_path):
    package = tmp_path / "node_modules/@openai/codex"
    write(package / "package.json", {"name": "@openai/codex", "version": "1.0.0"})
    binary = package / "bin/codex.js"
    binary.parent.mkdir()
    binary.write_text("throw new Error('this must never run')")
    root = tmp_path / "bin"
    root.mkdir()
    (root / "codex").symlink_to(binary)
    result = Inventory()
    reader = Reader(result)
    collect_npm(reader, result, tmp_path / "node_modules", "alice")
    collect_bin(reader, result, root, "alice")
    assert len(merge_assets(result.assets)) == 1
    assert result.assets[0].product_id == "openai-codex"


def test_native_claude_installer_does_not_execute_the_binary(tmp_path):
    target = tmp_path / ".local/share/claude/versions/2.1.100"
    target.parent.mkdir(parents=True)
    target.write_text("#!/bin/sh\nexit 99\n")
    binary_root = tmp_path / "bin"
    binary_root.mkdir()
    (binary_root / "claude").symlink_to(target)
    result = Inventory()
    collect_bin(Reader(result), result, binary_root, "alice")
    assert result.assets[0].version == "2.1.100"


def test_filename_without_package_proof_is_not_installed_agent(tmp_path):
    (tmp_path / "claude").write_text("ordinary notes")
    result = Inventory()
    collect_bin(Reader(result), result, tmp_path, "alice")
    assert result.assets == [] and result.review_queue[0]["reason"] == "filename_only"


def test_python_distribution_is_recognized_without_importing_it(tmp_path):
    info = tmp_path / "aider_chat-1.0.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Name: aider-chat\nVersion: 1.0.0\n")
    result = Inventory()
    collect_python(Reader(result), result, tmp_path, "alice")
    assert result.assets[0].product_id == "aider" and result.assets[0].version == "1.0.0"


def test_macos_bundle_identity_works_with_renamed_app(tmp_path):
    app = tmp_path / "Notes.app/Contents"
    app.mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.anthropic.claudefordesktop",
                                                     "CFBundleShortVersionString": "1.2.3"}))
    result = Inventory()
    collect_macos(Reader(result), result, tmp_path, "alice")
    assert result.assets[0].product_id == "claude-desktop"


def test_malformed_xml_plist_does_not_abort_other_application_discovery(tmp_path):
    app = tmp_path / "Broken.app/Contents"
    app.mkdir(parents=True)
    (app / "Info.plist").write_bytes(b'<?xml version="1.0"?><plist><dict>\x00</dict>')
    result = Inventory()
    collect_macos(Reader(result), result, tmp_path, "alice")
    assert not result.complete and not result.assets


def test_windows_registry_record_uses_exact_product_identity():
    result = Inventory()
    reader = Reader(result)
    windows_app_record(reader, result, {"DisplayName": "Cursor", "InstallLocation": "C:\\Apps\\Cursor",
                                         "DisplayVersion": "1.0"}, "registry", "alice")
    windows_app_record(reader, result, {"DisplayName": "My Cursor Tutorial"}, "registry", "alice")
    assert len(result.assets) == 1 and result.assets[0].asset_type == "ai_ide"


def test_uninstalled_dpkg_residue_does_not_become_asset(tmp_path):
    path = tmp_path / "status"
    path.write_text("Package: cursor\nStatus: deinstall ok config-files\nVersion: 1.0\n\n")
    result = Inventory()
    collect_linux_packages(Reader(result), result, path)
    assert not result.assets


def test_installed_dpkg_application_is_found_without_desktop_launcher(tmp_path):
    path = tmp_path / "status"
    path.write_text("Package: cursor\nStatus: install ok installed\nVersion: 2.0\n\n")
    result = Inventory()
    collect_linux_packages(Reader(result), result, path)
    assert len(result.assets) == 1 and result.assets[0].product_id == "cursor"
    assert result.assets[0].version == "2.0"


def test_appx_name_can_identify_chatgpt_without_display_name():
    result = Inventory()
    windows_app_record(Reader(result), result, {"Name": "OpenAI.ChatGPT-Desktop", "Version": "1.2",
                                               "InstallLocation": "C:\\WindowsApps\\ChatGPT"}, "appx", "alice")
    assert result.assets[0].product_id == "chatgpt-desktop"


def test_resource_limit_is_visible_and_prevents_false_removal(tmp_path):
    extension(tmp_path)
    result = Inventory()
    collect_extensions(Reader(result, max_entries=0), result, tmp_path, "alice", [("vscode", tmp_path)])
    assert not result.complete


def test_runtime_is_associated_with_exact_editor_installation(tmp_path):
    root_a, root_b = tmp_path / "vscode/extensions", tmp_path / "cursor/extensions"
    extension(root_a)
    extension(root_b)
    inventory = Inventory(assets=scan_extensions(root_a).assets + scan_extensions(root_b, "cursor").assets)
    process = Process(101, 1, "node", f"node {root_a}/renamed-folder/dist/main.js", "/usr/bin/node", owner="alice")
    # A renamed directory is inventory identity only; direct generic process path has no catalog marker.
    result = correlate_runtime(inventory, [{"agent_id": "cline", "evidence": [], "confidence": "high",
                                          "pid": 101, "observations": [{"pid": 101, "exe": process.exe,
                                          "script_path": str(root_a / "renamed-folder/dist/main.js"), "owner": "alice"}]}], reliable=True)
    assert {a.host_editor: a.running for a in result.assets} == {"vscode": True, "cursor": None}


def test_unavailable_runtime_is_unknown_and_not_stopped(tmp_path):
    extension(tmp_path)
    result = correlate_runtime(scan_extensions(tmp_path), [], reliable=False)
    assert result.assets[0].running is None and not result.complete


def test_custom_homes_are_actually_used_instead_of_scanner_home(tmp_path):
    home = tmp_path / "bob"
    extension(home / ".vscode/extensions")
    result = discover_installations(homes=[home], include_system=False, system="Linux")
    assert len(result.assets) == 1 and result.assets[0].owner == "bob"


def test_plain_vscode_host_is_not_an_ai_product():
    assert match_processes([Process(101, 1, "Code", "Code", "/usr/bin/code")], extensions=set()) == []


def test_installed_identity_correlates_renamed_plugin_backend_end_to_end(tmp_path):
    extension(tmp_path)
    installed = scan_extensions(tmp_path)
    backend = tmp_path / "renamed-folder/server.js"
    backend.write_text("not executed")
    processes = [Process(101, 1, "node", f"node {backend}", "/usr/bin/node", owner="alice")]
    detections = match_processes(processes, known_assets=[a.to_dict() for a in installed.assets])
    result = correlate_runtime(installed, detections, reliable=True)
    assert len(result.assets) == 1 and result.assets[0].running is True


def test_python_entrypoint_binds_only_its_distribution_not_shared_interpreter(tmp_path):
    site = tmp_path / "venv/lib/python3.12/site-packages"
    info = site / "aider_chat-1.0.0.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text("Name: aider-chat\nVersion: 1.0.0\n")
    (info / "entry_points.txt").write_text("[console_scripts]\naider = aider.main:main\n")
    launcher = tmp_path / "venv/bin/aider"
    launcher.parent.mkdir()
    launcher.write_text("#!/usr/bin/python\n")
    inventory = Inventory()
    collect_python(Reader(inventory), inventory, site, "alice")
    known = [a.to_dict() for a in inventory.assets]
    actual = Process(101, 1, "python", f"python {launcher}", "/usr/bin/python", owner="alice")
    ordinary = Process(102, 1, "python", "python /tmp/work.py", "/usr/bin/python", owner="alice")
    detections = match_processes([actual, ordinary], known_assets=known)
    assert len(detections) == 1 and detections[0]["pid"] == 101
    assert inventory.assets[0].evidence[0]["identity"] == "pypi:aider-chat"
    assert correlate_runtime(inventory, detections, reliable=True).assets[0].running is True


def test_brew_receipt_provides_install_identity_and_stable_upgrade_id(tmp_path):
    from shadow_agent_detector.collectors.packages import collect_brew
    write(tmp_path / "crush/1.0/INSTALL_RECEIPT.json", {"source": {}})
    result = Inventory()
    collect_brew(Reader(result), result, tmp_path)
    assert result.assets[0].product_id == "crush" and result.assets[0].version == "1.0"


def test_symlinked_manifest_is_not_silently_followed(tmp_path):
    target = write(tmp_path / "target.json", {"publisher": "saoudrizwan", "name": "claude-dev"})
    plugin = tmp_path / "ext"
    plugin.mkdir()
    (plugin / "package.json").symlink_to(target)
    result = scan_extensions(tmp_path)
    assert not result.assets and not result.complete
