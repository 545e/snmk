"""Tests for the Infrastructure Security inventory, exposure checks and drift."""

import asyncio

from fastapi.testclient import TestClient

from core.infrastructure_security import (
    capture_infrastructure_snapshot,
    collect_infrastructure_inventory,
    compute_drift,
)
from web.server import app


def _collect(**overrides):
    defaults = dict(
        system_info=lambda: {
            "hostname": "test-host", "os": "Windows", "disk_percent": 40.0, "memory_percent": 30.0,
        },
        interfaces=lambda: {"Ethernet": ["192.168.1.10"]},
        listening_ports=lambda: [
            {"address": "0.0.0.0", "port": 445, "pid": 4},
            {"address": "127.0.0.1", "port": 8000, "pid": 123},
            {"address": "0.0.0.0", "port": 9999, "pid": 55},
        ],
        firewall_state=lambda: "ON",
    )
    defaults.update(overrides)
    return asyncio.run(collect_infrastructure_inventory(**defaults))


def _finding_ids(result):
    return {f["id"] for f in result["findings"]}


def test_risky_port_exposed_is_high_severity():
    result = _collect()
    smb = next(f for f in result["findings"] if f["id"] == "INFRA-PORT-445")
    assert smb["severity"] == "HIGH"
    assert "all interfaces" in smb["title"]


def test_dual_stack_listeners_do_not_duplicate_findings():
    result = _collect(listening_ports=lambda: [
        {"address": "0.0.0.0", "port": 445, "pid": 4},
        {"address": "::", "port": 445, "pid": 4},
    ])
    ids = [f["id"] for f in result["findings"]]
    assert ids.count("INFRA-PORT-445") == 1


def test_loopback_listener_is_not_exposed():
    result = _collect()
    assert "INFRA-EXPOSED-8000" not in _finding_ids(result)


def test_wildcard_bind_is_reported():
    result = _collect()
    exposed = next(f for f in result["findings"] if f["id"] == "INFRA-EXPOSED-9999")
    assert exposed["severity"] == "LOW"


def test_firewall_off_is_high():
    result = _collect(firewall_state=lambda: "OFF")
    assert "INFRA-FIREWALL-OFF" in _finding_ids(result)


def test_capacity_pressure_is_flagged():
    result = _collect(system_info=lambda: {"disk_percent": 95.0, "memory_percent": 30.0})
    assert "INFRA-DISK" in _finding_ids(result)


def test_collector_failure_is_reported_not_hidden():
    def exploding():
        raise RuntimeError("psutil unavailable")

    result = _collect(listening_ports=exploding)
    assert result["listening_ports"] == []
    assert any("psutil unavailable" in err for err in result["summary"]["errors"])


def test_drift_detects_new_and_removed_ports():
    previous = {"listening_ports": [{"port": 80}], "interfaces": {"eth0": ["10.0.0.5"]}}
    current = {"listening_ports": [{"port": 80}, {"port": 443}], "interfaces": {"eth0": ["10.0.0.5", "10.0.0.6"]}}
    drift = compute_drift(previous, current)
    assert drift["new_ports"] == [443]
    assert drift["removed_ports"] == []
    assert drift["new_addresses"] == ["10.0.0.6"]
    assert drift["baseline_available"] is True


def test_drift_without_baseline():
    drift = compute_drift(None, {"listening_ports": [{"port": 22}], "interfaces": {}})
    assert drift["baseline_available"] is False
    assert drift["new_ports"] == [22]


class _MemoryStore:
    def __init__(self):
        self.rows = {}

    def get_results(self, scan_id):
        return [{"result_type": k, "result_data": v} for k, v in self.rows.get(scan_id, {}).items()]

    def record_result(self, scan_id, result_type, data):
        import json

        self.rows.setdefault(scan_id, {})[result_type] = json.dumps(data)


def test_snapshot_persists_and_drifts():
    store = _MemoryStore()

    async def first():
        return await capture_infrastructure_snapshot(
            store=store,
            system_info=lambda: {"hostname": "h"},
            interfaces=lambda: {"eth0": ["10.0.0.5"]},
            listening_ports=lambda: [{"address": "127.0.0.1", "port": 80, "pid": 1}],
            firewall_state=lambda: "ON",
        )

    async def second():
        return await capture_infrastructure_snapshot(
            store=store,
            system_info=lambda: {"hostname": "h"},
            interfaces=lambda: {"eth0": ["10.0.0.5"]},
            listening_ports=lambda: [
                {"address": "127.0.0.1", "port": 80, "pid": 1},
                {"address": "127.0.0.1", "port": 8080, "pid": 2},
            ],
            firewall_state=lambda: "ON",
        )

    first_result = asyncio.run(first())
    assert first_result["drift"]["baseline_available"] is False
    second_result = asyncio.run(second())
    assert second_result["drift"]["baseline_available"] is True
    assert second_result["drift"]["new_ports"] == [8080]


def test_api_endpoints_respond():
    client = TestClient(app)
    inventory = client.get("/api/infrastructure/inventory")
    assert inventory.status_code == 200
    assert "host" in inventory.json()
    assert "findings" in inventory.json()
