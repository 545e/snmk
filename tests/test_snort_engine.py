"""
Tests for the real Snort 3 integration: JSON alert parsing, normalization,
honest unavailable state, and API surface.
"""

import json
import sys

import pytest
from fastapi.testclient import TestClient

from core.snort_engine import SnortEngine
from web.server import app

client = TestClient(app)

ALERT_LINES = "\n".join([
    "o-- Snort 3.1.0 --o",  # non-JSON banner line must be ignored
    json.dumps({
        "timestamp": "2026-12-09T10:00:00Z",
        "proto": "TCP", "src_addr": "10.0.0.5", "src_port": 50123,
        "dst_addr": "10.0.0.10", "dst_port": 22,
        "gid": 1, "sid": 1000001, "rev": 2, "priority": 1,
        "msg": "ET SCAN SSH brute force attempt", "class": "Attempted Information Leak",
        "action": "allow",
    }),
    json.dumps({
        "timestamp": 1765000000,
        "proto": "UDP", "src_addr": "10.0.0.7", "src_port": 5353,
        "dst_addr": "10.0.0.10", "dst_port": 53,
        "gid": 1, "sid": 1000002, "rev": 1, "priority": 3,
        "msg": "DNS query anomaly", "class": "Potentially Bad Traffic",
    }),
    "not json at all",
])


def test_parse_alert_json_normalizes_fields():
    alerts = SnortEngine.parse_alert_json(ALERT_LINES)
    assert len(alerts) == 2
    first = alerts[0]
    assert first["src_ip"] == "10.0.0.5"
    assert first["dst_port"] == 22
    assert first["rule_id"] == "1:1000001:2"
    assert first["severity"] == "HIGH"
    assert first["protocol"] == "TCP"
    assert alerts[1]["severity"] == "LOW"
    assert alerts[1]["timestamp"].startswith("2025-")


def test_summarize_counts_real_alerts():
    summary = SnortEngine.summarize(SnortEngine.parse_alert_json(ALERT_LINES))
    assert summary["total_alerts"] == 2
    assert summary["protocol_distribution"] == {"TCP": 1, "UDP": 1}
    assert summary["top_destination_addresses"][0] == {"value": "10.0.0.10", "count": 2}
    assert summary["by_severity"] == {"HIGH": 1, "LOW": 1}


def test_to_findings_uses_common_model():
    findings = SnortEngine.to_findings(SnortEngine.parse_alert_json(ALERT_LINES), "scan_test")
    assert len(findings) == 2
    assert findings[0].scan_id == "scan_test"
    assert findings[0].detection_method == "SNORT_IDS"
    assert "1000001" in findings[0].description


def test_detect_is_honest_about_missing_binary(monkeypatch):
    monkeypatch.setattr(SnortEngine, "find_binary", staticmethod(lambda: None))
    state = SnortEngine.detect()
    assert state["installed"] is False
    assert state["status"] == "NOT_INSTALLED"


def test_analyze_pcap_runs_process_and_parses_output(tmp_path, monkeypatch):
    import asyncio

    monkeypatch.setenv("SNORT_ALLOWED_ROOTS", str(tmp_path))
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1fake pcap")
    config = tmp_path / "snort.lua"
    config.write_text("-- minimal config\n")

    script = "print(" + repr(ALERT_LINES) + ")"
    monkeypatch.setattr(SnortEngine, "find_binary", staticmethod(lambda: "snort"))
    monkeypatch.setattr(SnortEngine, "find_config", staticmethod(lambda explicit=None: str(config)))
    monkeypatch.setattr(
        SnortEngine, "_build_command",
        staticmethod(lambda binary, cfg, path: [sys.executable, "-c", script]),
    )

    result = asyncio.run(SnortEngine.analyze_pcap(str(pcap)))
    assert result["status"] == "COMPLETED"
    assert result["summary"]["total_alerts"] == 2
    assert result["config_path"] == str(config)


def test_analyze_pcap_rejects_invalid_input(tmp_path, monkeypatch):
    import asyncio

    monkeypatch.setenv("SNORT_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.setattr(SnortEngine, "find_binary", staticmethod(lambda: "snort"))
    with pytest.raises(ValueError):
        asyncio.run(SnortEngine.analyze_pcap(str(tmp_path / "missing.pcap")))
    not_pcap = tmp_path / "notes.txt"
    not_pcap.write_text("hello")
    with pytest.raises(ValueError):
        asyncio.run(SnortEngine.analyze_pcap(str(not_pcap)))


def test_analyze_pcap_rejects_paths_outside_allowed_roots(tmp_path, monkeypatch):
    import asyncio

    monkeypatch.setattr(SnortEngine, "find_binary", staticmethod(lambda: "snort"))
    monkeypatch.setenv("SNORT_ALLOWED_ROOTS", str(tmp_path / "allowed"))
    outside = tmp_path / "outside.pcap"
    outside.write_bytes(b"x")
    with pytest.raises(ValueError, match="outside the allowed Snort roots"):
        asyncio.run(SnortEngine.analyze_pcap(str(outside)))


def test_find_config_is_confined(tmp_path, monkeypatch):
    import os

    config = tmp_path / "snort.lua"
    config.write_text("-- minimal\n", encoding="utf-8")
    monkeypatch.setenv("SNORT_ALLOWED_ROOTS", str(tmp_path))
    assert SnortEngine.find_config(str(config)) == os.path.realpath(str(config))
    monkeypatch.setenv("SNORT_ALLOWED_ROOTS", str(tmp_path / "elsewhere"))
    assert SnortEngine.find_config(str(config)) is None


def test_api_status_and_analyze_unavailable(monkeypatch, tmp_path):
    monkeypatch.setattr(SnortEngine, "find_binary", staticmethod(lambda: None))
    status = client.get("/api/snort/status")
    assert status.status_code == 200
    assert status.json()["installed"] is False

    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"pcap")
    analyzed = client.post("/api/snort/analyze", json={"pcap_path": str(pcap)})
    assert analyzed.status_code == 200
    assert analyzed.json()["status"] == "UNAVAILABLE"
    assert analyzed.json()["alerts"] == []
