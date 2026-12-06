import json
import sys

from shadow_agent_detector.main import main
from shadow_agent_detector.network import NetworkScan, TcpSocket, _parse_lsof, correlate_tcp
from shadow_agent_detector.scanner import Process, match_processes, scan_network_snapshot


def test_lsof_keeps_address_family_and_only_reports_established_connections():
    assert _parse_lsof("p42\nf8\ntIPv6\nn*:11434\nTST=LISTEN\nf9\ntIPv6\n"
                       "n[::1]:11434->[::1]:53123\nTST=ESTABLISHED\nf10\ntIPv4\n"
                       "n127.0.0.1:53124->127.0.0.1:11434\nTST=SYN_SENT\n") == [
        TcpSocket(42, "LISTEN", "::", 11434),
        TcpSocket(42, "ESTABLISHED", "::1", 11434, "::1", 53123),
    ]


def test_local_traffic_uses_matching_listener_and_client_process():
    processes = [
        Process(10, 1, "codex", exe="/opt/bin/codex"),
        Process(20, 1, "ollama", exe="/opt/bin/ollama"),
        Process(30, 1, "web", exe="/opt/bin/web"),
    ]
    rows = [TcpSocket(20, "LISTEN", "0.0.0.0", 14444), TcpSocket(30, "LISTEN", "::1", 14444),
            TcpSocket(10, "ESTABLISHED", "127.0.0.1", 51234, "127.0.0.1", 14444),
            TcpSocket(20, "ESTABLISHED", "127.0.0.1", 14444, "127.0.0.1", 51234)]
    result = correlate_tcp(rows, processes, match_processes(processes), {})
    (connection,) = [item for item in result if item["type"] == "local_model_connection"]
    assert (connection["pid"], connection["server_pid"], connection["service"]) == (10, 20, "Ollama")
    assert connection["product_id"] == "openai-codex" and not connection["review"]


def test_opposite_loopback_address_and_ambiguous_listener_cannot_identify_local_service():
    processes = [Process(20, 1, "ollama", exe="/opt/bin/ollama")]
    client = TcpSocket(10, "ESTABLISHED", "127.0.0.1", 51234, "127.0.0.1", 11434)
    for listeners in ([TcpSocket(20, "LISTEN", "127.0.0.2", 11434)],
                      [TcpSocket(pid, "LISTEN", "127.0.0.1", 11434) for pid in (20, 30)]):
        assert not any(item["type"] == "local_model_connection"
                       for item in correlate_tcp([*listeners, client], processes, [], {}))


def test_unknown_provider_client_and_unknown_listener_stay_under_review(monkeypatch):
    processes = [Process(10, 1, "python", exe="/usr/bin/python"), Process(20, 1, "httpd", exe="/opt/bin/httpd")]
    rows = [TcpSocket(10, "ESTABLISHED", "10.0.0.7", 51235, "162.159.140.245", 443),
            TcpSocket(20, "LISTEN", "127.0.0.1", 11434),
            TcpSocket(10, "ESTABLISHED", "127.0.0.1", 51236, "127.0.0.1", 11434)]
    monkeypatch.setattr("shadow_agent_detector.scanner.collect_processes", lambda: processes)
    monkeypatch.setattr("shadow_agent_detector.network.collect_tcp", lambda: (rows, []))
    monkeypatch.setattr("shadow_agent_detector.network._resolve_providers",
                        lambda: ({"162.159.140.245": ("api.openai.com",)}, True))
    agents, reliable, report = scan_network_snapshot(NetworkScan(resolve_names=True))
    assert reliable and agents == []
    items = {item["type"]: item for item in report["observations"]}
    assert items["model_listener"]["service"] is None
    assert items["local_model_connection"]["service"] is None
    assert items["model_provider_connection"]["service"] == "OpenAI"
    assert all(item["review"] and item["product_id"] is None for item in items.values())


def test_cli_matches_network_evidence_to_installed_agent_without_dns(monkeypatch, capsys):
    from shadow_agent_detector.models import Asset, Inventory

    asset = Asset("openai-codex", "OpenAI Codex", "cli", "/opt/bin/codex", "system", "packages", "fixture")
    processes = [Process(10, 1, "codex", exe=asset.install_path), Process(20, 1, "ollama", exe="/opt/bin/ollama")]
    rows = [TcpSocket(20, "LISTEN", "127.0.0.1", 11434),
            TcpSocket(10, "ESTABLISHED", "127.0.0.1", 51234, "127.0.0.1", 11434)]
    monkeypatch.delenv("SHADOW_AGENT_API_URL", raising=False)
    monkeypatch.setattr(sys, "argv", ["shadow-agent-detector", "--once", "--network", "--inventory", "--json"])
    monkeypatch.setattr("shadow_agent_detector.main.discover_installations", lambda **_: Inventory([asset]))
    monkeypatch.setattr("shadow_agent_detector.scanner.collect_processes", lambda: processes)
    monkeypatch.setattr("shadow_agent_detector.network.collect_tcp", lambda: (rows, ["socket_visibility_limited"]))
    def unexpected_dns():
        raise AssertionError("DNS must stay off without --resolve-providers")
    monkeypatch.setattr("shadow_agent_detector.network._resolve_providers", unexpected_dns)
    main()
    result = json.loads(capsys.readouterr().out)
    network = result["network"]
    assert network["coverage"]["provider_resolution"] == "disabled"
    assert result["inventory"]["coverage"]["network"]["status"] == "partial"
    (found,) = result["inventory"]["assets"]
    assert any(item.get("network", {}).get("server_pid") == 20 for item in found["evidence"])
    assert found["authorization"] == "unsanctioned"
