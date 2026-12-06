import unittest
from unittest.mock import patch

from shadow_agent_detector.scanner import Process, collect_remote_endpoints, match_processes, scan_snapshot


class ScannerTest(unittest.TestCase):
    def test_node_host_is_identified_from_package_path_not_process_name(self):
        result = match_processes([
            Process(101, 1, "node", "node /opt/node_modules/@openai/codex/bin/codex.js", "/usr/bin/node"),
            Process(102, 1, "python", "python worker.py", "/usr/bin/python"),
        ])
        self.assertEqual(
            [(item["agent_id"], item["confidence"]) for item in result],
            [("openai-codex", "high")],
        )
        self.assertEqual(result[0]["classification"], "non_allowlisted")

    def test_allowlisted_agent_is_labeled(self):
        result = match_processes([Process(101, 1, "opencode", "opencode", "/usr/local/bin/opencode")])
        self.assertEqual(result[0]["classification"], "allowlisted")
        self.assertEqual(result[0]["confidence"], "high")

    def test_installed_config_without_a_running_agent_is_not_reported(self):
        with patch("pathlib.Path.exists", return_value=True):
            result = match_processes([Process(101, 1, "python", "python app.py", "/usr/bin/python")])
        self.assertEqual(result, [])

    def test_ordinary_python_is_not_mislabeled(self):
        self.assertEqual(match_processes([Process(101, 1, "python", "python app.py", "/usr/bin/python")]), [])

    def test_bare_claude_code_text_does_not_identify_claude_code(self):
        result = match_processes([Process(101, 1, "node", "node /tmp/claude-code-demo.js", "/usr/bin/node")])
        self.assertEqual(result, [])

    def test_helper_processes_are_collapsed_to_one_agent(self):
        result = match_processes([
            Process(101, 1, "codex", "codex", "/usr/local/bin/codex"),
            Process(102, 101, "node", "node /opt/node_modules/@openai/codex/bin/codex.js", "/usr/bin/node"),
        ])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["pids"], [101])
        self.assertEqual(result[0]["pid"], 101)

    def test_separate_codex_process_trees_are_one_agent_row(self):
        result = match_processes([
            Process(101, 1, "codex", "codex", "/usr/local/bin/codex"),
            Process(102, 1, "codex", "codex", "/Applications/ChatGPT.app/Contents/Resources/codex"),
        ])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["pids"], [101, 102])
        self.assertEqual(result[0]["instance_count"], 2)

    def test_codex_config_path_in_an_unrelated_process_is_not_codex(self):
        result = match_processes([
            Process(101, 1, "helper", "helper ~/.codex/plugins/cache", "/usr/bin/helper"),
        ])
        self.assertEqual(result, [])

    def test_running_ide_is_not_proof_that_installed_extension_is_running(self):
        result = match_processes(
            [Process(101, 1, "Code Helper (Plugin)", "--extensionHost", "/Applications/Visual Studio Code.app")],
            extensions={"saoudrizwan.claude-dev-3.0.0"},
        )
        self.assertEqual(result, [])

    def test_running_editor_does_not_activate_all_installed_plugins(self):
        result = match_processes(
            [Process(101, 1, "Cursor", "", "/Applications/Cursor.app")],
            extensions={"kilocode.kilo-code-1.2.3"},
        )
        self.assertEqual(
            [(item["agent_id"], item["confidence"]) for item in result],
            [("cursor", "high")],
        )

    def test_extension_folder_requires_the_official_id_boundary(self):
        result = match_processes(
            [Process(101, 1, "Code", "", "/Applications/Visual Studio Code.app")],
            extensions={"unrelated-cline-helper"},
        )
        self.assertEqual(result, [])

    def test_unavailable_socket_visibility_does_not_break_detection(self):
        with patch("psutil.net_connections", side_effect=__import__("psutil").AccessDenied(1)):
            self.assertEqual(collect_remote_endpoints(), {})

    def test_unavailable_process_visibility_is_not_an_empty_fleet(self):
        with patch("shadow_agent_detector.scanner.collect_processes", side_effect=PermissionError()):
            self.assertEqual(scan_snapshot(), ([], False))

    def test_default_snapshot_does_not_block_on_network_enumeration(self):
        with patch("shadow_agent_detector.scanner.collect_processes", return_value=[]), patch(
            "shadow_agent_detector.scanner.collect_remote_endpoints"
        ) as network:
            self.assertEqual(scan_snapshot(), ([], True))
        network.assert_not_called()

    def test_macos_ps_collector_keeps_the_full_codex_command(self):
        output = "  12  1 /Applications/ChatGPT.app/Contents/Resources/codex app-server\n"
        completed = __import__("subprocess").CompletedProcess(["ps"], 0, output, "")
        with patch("shadow_agent_detector.scanner.subprocess.run", return_value=completed), patch(
            "shadow_agent_detector.scanner._macos_executable_path", return_value=""
        ):
            processes = __import__("shadow_agent_detector.scanner", fromlist=["x"])._collect_macos_processes()
        self.assertEqual(processes[0].name, "codex")
        self.assertIn("/Applications/ChatGPT.app/Contents/Resources/codex", processes[0].cmdline)

    def test_macos_helper_is_not_named_codex_from_its_directory(self):
        output = "  12  1 /Applications/ChatGPT.app/Contents/Frameworks/Codex.framework/Helpers/browser_crashpad_handler\n"
        completed = __import__("subprocess").CompletedProcess(["ps"], 0, output, "")
        with patch("shadow_agent_detector.scanner.subprocess.run", return_value=completed), patch(
            "shadow_agent_detector.scanner._macos_executable_path", return_value=""
        ):
            processes = __import__("shadow_agent_detector.scanner", fromlist=["x"])._collect_macos_processes()
        self.assertEqual(processes[0].name, "browser_crashpad_handler")

    def test_macos_framework_crash_handler_with_spaces_is_not_codex(self):
        output = (
            "  12  1 /Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/"
            "Helpers/browser_crashpad_handler --monitor-self\n"
        )
        completed = __import__("subprocess").CompletedProcess(["ps"], 0, output, "")
        with patch("shadow_agent_detector.scanner.subprocess.run", return_value=completed), patch(
            "shadow_agent_detector.scanner._macos_executable_path", return_value=""
        ):
            processes = __import__("shadow_agent_detector.scanner", fromlist=["x"])._collect_macos_processes()
        self.assertEqual(processes[0].name, "browser_crashpad_handler")

    def test_macos_electron_helper_with_spaces_keeps_its_full_name(self):
        output = (
            "  12  1 /Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/"
            "Helpers/Codex (Renderer).app/Contents/MacOS/Codex (Renderer) --type=renderer\n"
        )
        completed = __import__("subprocess").CompletedProcess(["ps"], 0, output, "")
        with patch("shadow_agent_detector.scanner.subprocess.run", return_value=completed), patch(
            "shadow_agent_detector.scanner._macos_executable_path", return_value=""
        ):
            processes = __import__("shadow_agent_detector.scanner", fromlist=["x"])._collect_macos_processes()
        self.assertEqual(processes[0].name, "Codex (Renderer)")

    def test_macos_real_executable_defeats_argv_name_spoofing(self):
        output = "  12  1 claude app-server\n"
        completed = __import__("subprocess").CompletedProcess(["ps"], 0, output, "")
        codex = "/opt/node_modules/@openai/codex/vendor/bin/codex"
        with patch("shadow_agent_detector.scanner.subprocess.run", return_value=completed), patch(
            "shadow_agent_detector.scanner._macos_executable_path", return_value=codex
        ):
            process = __import__("shadow_agent_detector.scanner", fromlist=["x"])._collect_macos_processes()[0]
        self.assertEqual(process.name, "codex")
        self.assertEqual(match_processes([process])[0]["agent_id"], "openai-codex")

    def test_unrelated_argument_does_not_become_allowlisted_agent(self):
        result = match_processes([Process(101, 1, "python", "python worker.py --output /tmp/openclaw-report", "/usr/bin/python")])
        self.assertEqual(result, [])

    def test_real_executable_wins_over_conflicting_process_name(self):
        result = match_processes([Process(101, 1, "claude", "claude app-server", "/opt/node_modules/@openai/codex/vendor/bin/codex")])
        self.assertEqual([r["agent_id"] for r in result], ["openai-codex"])

    def test_extension_specific_backend_is_runtime_evidence(self):
        result = match_processes([Process(101, 1, "node", "node /home/alice/.vscode/extensions/saoudrizwan.claude-dev-3.0/dist/server.js", "/usr/bin/node")])
        self.assertEqual([r["agent_id"] for r in result], ["cline"])

    def test_wsl_and_host_pid_namespaces_do_not_merge(self):
        result = match_processes([Process(101, 1, "codex", "codex", "/usr/bin/codex"),
                                  Process(101, 1, "claude", "claude", context="wsl")])
        self.assertEqual({(r["agent_id"], r["platform_context"]) for r in result},
                         {("openai-codex", "host"), ("claude-code", "wsl")})

    def test_three_nested_helpers_still_have_one_runtime_root(self):
        result = match_processes([Process(101, 1, "codex", "codex", "/usr/bin/codex"),
                                  Process(102, 101, "codex", "codex", "/usr/bin/codex"),
                                  Process(103, 102, "codex", "codex", "/usr/bin/codex")])
        self.assertEqual(result[0]["pids"], [101])
        self.assertEqual({o["pid"] for o in result[0]["observations"]}, {101, 102, 103})
