"""Kiro Crew is an independent product, not the Kiro IDE or Kiro CLI."""
import pytest

from shadow_agent_detector.scanner import Process, match_processes


@pytest.mark.parametrize("relative_path", [
    "Contents/MacOS/KiroCrew",
    "Contents/Resources/backend-dist/kirocrew-backend-arm64/bin/python3.12",
    "Contents/Resources/backend-dist/kas/node/bin/node",
    "Contents/Frameworks/KiroCrew Helper (Renderer).app/Contents/MacOS/KiroCrew Helper (Renderer)",
])
def test_crew_runtime_paths_work_without_installation_inventory(relative_path):
    executable = "/Applications/KiroCrew.app/" + relative_path
    result = match_processes([Process(101, 1, executable.rsplit("/", 1)[-1], exe=executable)])
    assert [item["agent_id"] for item in result] == ["kiro-crew"]


@pytest.mark.parametrize("executable,command", [
    ("/usr/bin/python3", "python3 worker.py --output /tmp/kirocrew-report"),
    ("/usr/bin/python3", "python3 worker.py --config /Users/alice/.kiro/crew/state.json"),
    ("/Applications/KiroCrew.app.backup/bin/python3", ""),
    ("/usr/local/bin/crew", "crew"),
])
def test_unrelated_names_arguments_and_path_prefixes_are_not_crew(executable, command):
    process = Process(101, 1, executable.rsplit("/", 1)[-1], command, executable)
    assert match_processes([process]) == []


def test_crew_and_ide_can_run_together():
    result = match_processes([
        Process(101, 1, "Kiro", exe="/Applications/Kiro.app/Contents/MacOS/Kiro"),
        Process(102, 1, "KiroCrew", exe="/Applications/KiroCrew.app/Contents/MacOS/KiroCrew"),
        Process(103, 102, "python3.12", exe="/Applications/KiroCrew.app/Contents/Resources/backend-dist/bin/python3.12"),
    ])
    assert {item["agent_id"] for item in result} == {"kiro", "kiro-crew"}
    crew = next(item for item in result if item["agent_id"] == "kiro-crew")
    assert crew["pids"] == [102]
    assert {item["pid"] for item in crew["observations"]} == {102, 103}
