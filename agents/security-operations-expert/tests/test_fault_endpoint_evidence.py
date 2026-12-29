import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys

import pytest


SCRIPT = (Path(__file__).parents[1] / "dsh/workspace/.agents/skills/fault-analysis"
          / "scripts/endpoint-evidence.py")


def run_check(*args):
    result = subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                            capture_output=True, text=True, check=True, timeout=6)
    return json.loads(result.stdout)


def test_source_result_distinguishes_connect_from_refusal():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        args = ("source-tcp", "127.0.0.1", "127.0.0.1", server.getsockname()[1])
        assert run_check(*args)["state"] == "refused"
        server.listen()
        result = run_check(*args)
    assert result["state"] == "connected"
    assert result["source_ip"] == "127.0.0.1"
    assert result["target_ip"] == "127.0.0.1"
    assert 1 <= result["source_port"] <= 65535
    assert result["started_at"] <= result["observed_at"]


def test_source_never_switches_to_an_available_address():
    result = run_check("source-tcp", "192.0.2.31", "127.0.0.1", 1)
    assert result["state"] == "source_unavailable"
    assert "source_port" not in result


def test_source_rejects_unspecified_destination_before_running():
    result = subprocess.run([sys.executable, str(SCRIPT), "source-tcp", "127.0.0.1", "0.0.0.0", "443"],
                            capture_output=True, text=True, timeout=6)
    assert result.returncode == 2
    assert result.stdout == ""


@pytest.mark.skipif(not shutil.which("ss") or not shutil.which("ip"), reason="requires iproute2")
def test_listener_distinguishes_absence_wrong_host_and_listening():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        assert run_check("target-listener", "127.0.0.1", port)["state"] == "no_listener"
        server.listen()
        result = run_check("target-listener", "127.0.0.1", port)
        assert result["state"] == "listening"
        assert result["bindings"] == ["127.0.0.1"]
        assert run_check("target-listener", "192.0.2.31", port)["state"] == "target_unavailable"


@pytest.mark.skipif(not shutil.which("ss") or not shutil.which("ip"), reason="requires iproute2")
def test_other_address_and_possible_dual_stack_stay_distinct():
    with socket.socket() as ipv4:
        ipv4.bind(("127.0.0.2", 0))
        ipv4.listen()
        assert run_check("target-listener", "127.0.0.1", ipv4.getsockname()[1])["state"] == "bound_elsewhere"
    if not socket.has_ipv6:
        pytest.skip("requires IPv6 sockets")
    with socket.socket(socket.AF_INET6) as wildcard:
        wildcard.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        wildcard.bind(("::", 0))
        wildcard.listen()
        port = wildcard.getsockname()[1]
        assert run_check("target-listener", "127.0.0.1", port)["state"] == "binding_unknown"


def test_failed_host_query_is_not_reported_as_no_listener(monkeypatch):
    monkeypatch.setenv("PATH", "")
    result = run_check("target-listener", "127.0.0.1", 443)
    assert result["state"] == "query_failed"
    assert result["stage"] == "ip"
