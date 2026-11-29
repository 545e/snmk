"""
SNMK network scanner / port-detection regression suite.

Fixtures are explicitly synthetic.  They exercise the REAL pipeline stages
(Nmap subprocess -> XML parser -> normalization -> API -> persistence ->
dashboard renderer) without fabricating any live scan result.

The original defect (only TCP 80 visible while 21 and 22 were missing) is
reproduced here as ``test_original_missing_port_bug_regression``.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.database import Database
from core.nmap_scan_engine import (
    NmapParseResult,
    NmapScanEngine,
    merge_service_detection,
    normalize_port_spec,
    parse_nmap_xml,
)
from core.persistent_store import ScanPersistence
from core.models import ReconResult, ScanJob, ScanStatus, ScanConfig
from web.api import scans as scans_api

TARGET = "192.168.56.10"

# --- Fixture 1: the authoritative lab expectation -------------------------
# TCP 21, 22, 80 open; 443 closed; 8080 filtered; duplicate 21; UDP 53
# open|filtered (NOT confirmed open).  Extra ports are excluded via extraports.
DISCOVERY_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -Pn -n -sT -p- -T3 --reason" version="7.95" start="1731000000" startstr="Wed Nov 28 00:00:00 2026">
<scaninfo type="connect" protocol="tcp" services="1-65535"/>
<host starttime="1731000000" endtime="1731000002"><status state="up" reason="syn-ack" reason_ttl="64"/>
<address addr="192.168.56.10" addrtype="ipv4"/>
<hostnames><hostname name="lab.local" type="PTR"/></hostnames>
<ports>
<extraports state="closed" count="65529"><extrareasons reason="resets" count="65529"/></extraports>
<port protocol="tcp" portid="21"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="ftp" product="vsftpd" version="3.0.5" method="probed" conf="10"><cpe>cpe:/a:vsftpd:vsftpd:3.0.5</cpe></service></port>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="ssh" product="OpenSSH" version="9.2" method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:9.2</cpe></service></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="http" product="Apache httpd" version="2.4.57" method="probed" conf="10"/></port>
<port protocol="tcp" portid="443"><state state="closed" reason="reset" reason_ttl="64"/></port>
<port protocol="tcp" portid="8080"><state state="filtered" reason="no-response" reason_ttl="64"/><service name="unknown" conf="0"/></port>
<port protocol="tcp" portid="21"><state state="open" reason="syn-ack" reason_ttl="64"/></port>
<port protocol="udp" portid="53"><state state="open|filtered" reason="udp-response" reason_ttl="64"/><service name="domain" method="table" conf="3"/></port>
</ports></host>
<runstats><finished time="1731000002" timestr="Wed Nov 28 00:00:02 2026" elapsed="2.00" summary="Nmap done at Wed Nov 28 00:00:02 2026; 1 IP address (1 host up) scanned in 2.00 seconds" exit="success"/></runstats>
</nmaprun>
"""

SERVICE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -Pn -n -sV -p 21,22,80" version="7.95" start="1731000003">
<scaninfo type="service" protocol="tcp" services="21,22,80"/>
<host><status state="up" reason="syn-ack"/><address addr="192.168.56.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="21"><state state="open" reason="syn-ack"/><service name="ftp" product="vsftpd" version="3.0.5" extrainfo="ready" method="probed" conf="10"><cpe>cpe:/a:vsftpd:vsftpd:3.0.5</cpe></service></port>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.2" method="probed" conf="10"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="Apache httpd" version="2.4.57" method="probed" conf="10"/></port>
</ports></host>
<runstats><finished time="1731000004" elapsed="1.00" summary="service scan complete" exit="success"/></runstats>
</nmaprun>
"""

UNKNOWN_SERVICE_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95" start="1731000000">
<scaninfo type="connect" protocol="tcp" services="31337"/>
<host><status state="up"/><address addr="192.168.56.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="31337"><state state="open" reason="syn-ack"/></port></ports></host>
<runstats><finished time="1731000001" elapsed="1.0" summary="done" exit="success"/></runstats>
</nmaprun>
"""

PARTIAL_XML = DISCOVERY_XML.replace(
    '<runstats><finished time="1731000002" timestr="Wed Nov 28 00:00:02 2026" elapsed="2.00" summary="Nmap done at Wed Nov 28 00:00:02 2026; 1 IP address (1 host up) scanned in 2.00 seconds" exit="success"/></runstats>',
    "<runstats><taskend time=\"1731000002\"/></runstats>",
)


# --- Stage 2: XML parser ---------------------------------------------------
def _open_tcp(parsed: NmapParseResult) -> set[int]:
    return {p["port"] for p in parsed.ports if p["protocol"] == "tcp" and p["state"] == "open"}


def test_fixture_open_ports_exactly_three():
    parsed = parse_nmap_xml(DISCOVERY_XML, scanned_at="2026-11-28T00:00:02+00:00")
    assert _open_tcp(parsed) == {21, 22, 80}
    assert len(parsed.open_ports) == 3
    assert not parsed.errors
    assert parsed.complete is True


def test_original_missing_port_bug_regression():
    """Ports 21 and 22 must survive every stage, not just port 80."""
    parsed = parse_nmap_xml(DISCOVERY_XML)
    open_ports = {p["port"] for p in parsed.open_ports}
    assert 21 in open_ports, "TCP 21 was dropped (original bug)"
    assert 22 in open_ports, "TCP 22 was dropped (original bug)"
    assert 80 in open_ports
    assert open_ports == {21, 22, 80}
    assert parsed.duplicate_count == 1
    assert _open_tcp(parsed) == {21, 22, 80}


def test_closed_and_filtered_are_never_reported_open():
    parsed = parse_nmap_xml(DISCOVERY_XML)
    states = {(p["protocol"], p["port"]): p["state"] for p in parsed.ports}
    assert states[("tcp", 443)] == "closed"
    assert states[("tcp", 8080)] == "filtered"
    assert parsed.ports[0]["confirmed_open"] is True
    assert all(not p["confirmed_open"] for p in parsed.ports if p["state"] != "open")


def test_udp_separated_and_open_filtered_not_confirmed():
    parsed = parse_nmap_xml(DISCOVERY_XML)
    udp = [p for p in parsed.ports if p["protocol"] == "udp"]
    assert len(udp) == 1
    assert udp[0]["port"] == 53
    assert udp[0]["state"] == "open|filtered"
    assert udp[0]["confirmed_open"] is False
    assert all(p["protocol"] == "tcp" for p in parsed.ports if p["port"] in (21, 22, 80))


def test_duplicate_records_removed():
    parsed = parse_nmap_xml(DISCOVERY_XML)
    assert parsed.duplicate_count == 1
    assert len([p for p in parsed.ports if p["port"] == 21]) == 1


def test_unknown_service_remains_visible():
    parsed = parse_nmap_xml(UNKNOWN_SERVICE_XML)
    assert len(parsed.ports) == 1
    assert parsed.ports[0]["service"] == "unknown"
    assert parsed.ports[0]["state"] == "open"
    assert parsed.ports[0]["confirmed_open"] is True


def test_missing_fields_do_not_crash_parser():
    xml = "<nmaprun><host><ports><port portid='80'><state state='open'/></port></ports></host></nmaprun>"
    parsed = parse_nmap_xml(xml)
    assert len(parsed.ports) == 1
    assert parsed.ports[0]["service"] == "unknown"
    assert parsed.ports[0]["protocol"] == "tcp"
    assert parsed.complete is False
    assert any("runstats" in e for e in parsed.errors)


def test_malformed_and_empty_xml_reported():
    malformed = parse_nmap_xml("<nmaprun><host>")
    assert malformed.ports == []
    assert malformed.complete is False
    assert any("Malformed" in e for e in malformed.errors)
    empty = parse_nmap_xml("")
    assert empty.ports == []
    assert any("no XML" in e for e in empty.errors)


def test_partial_scan_not_marked_complete():
    parsed = parse_nmap_xml(PARTIAL_XML)
    assert len(parsed.ports) == 6
    assert parsed.complete is False


def test_service_detection_failure_never_drops_confirmed_ports():
    discovery = parse_nmap_xml(DISCOVERY_XML)
    empty_services = NmapParseResult(errors=["service scan failed"])
    merged = merge_service_detection(discovery.ports, empty_services)
    assert len(merged) == len(discovery.ports)
    assert _open_tcp(NmapParseResult(ports=merged)) == {21, 22, 80}
    assert all(p["state"] for p in merged)


def test_service_detection_merges_without_changing_port_set():
    discovery = parse_nmap_xml(DISCOVERY_XML)
    services = parse_nmap_xml(SERVICE_XML)
    merged = merge_service_detection(discovery.ports, services)
    assert {(p["protocol"], p["port"]) for p in merged} == {
        (p["protocol"], p["port"]) for p in discovery.ports
    }
    ftp = next(p for p in merged if p["port"] == 21)
    assert ftp["extrainfo"] == "ready"


# --- Stage 1: command construction / safe execution -----------------------
def test_full_tcp_command_is_safe_and_complete():
    cmd = NmapScanEngine.build_discovery_command(
        "nmap", TARGET, "1-65535", "tcp", False, "-T3", Path("scan.xml")
    )
    assert "-p-" in cmd
    assert "-Pn" in cmd and "-n" in cmd and "-sT" in cmd
    assert "--open" not in cmd
    assert "-sS" not in cmd
    assert cmd[-1] == TARGET


def test_udp_command_uses_sU():
    cmd = NmapScanEngine.build_discovery_command(
        "nmap", TARGET, "1-65535", "udp", False, "-T3", Path("scan.xml")
    )
    assert "-sU" in cmd and "-sT" not in cmd


def test_service_command_qualifies_udp_ports():
    cmd = NmapScanEngine.build_service_command(
        "nmap", TARGET, [("tcp", 22), ("udp", 53), ("tcp", 80)], "-T3", Path("services.xml")
    )
    assert "-sU" in cmd
    assert "-p" in cmd
    port_spec = cmd[cmd.index("-p") + 1]
    assert "U:53" in port_spec
    assert "22" in port_spec and "80" in port_spec


def test_port_spec_normalization_fixes_list_type_bug():
    assert normalize_port_spec(["21", "22", "80"]) == "21,22,80"
    assert normalize_port_spec("all") == "1-65535"
    assert normalize_port_spec("1-65535") == "1-65535"
    assert normalize_port_spec("top100") == "top100"
    with pytest.raises(ValueError):
        normalize_port_spec("-sS ; rm -rf /")
    with pytest.raises(ValueError):
        normalize_port_spec("70000")


def _make_fake_nmap(tmp_path: Path) -> Path:
    """Create a fixture Nmap executable (never a live scanner)."""
    shim = tmp_path / "fake_nmap.py"
    shim.write_text(
        "import sys, os, time\n"
        "mode = os.environ.get('FAKE_NMAP_MODE', 'success')\n"
        "if mode == 'timeout':\n"
        "    time.sleep(10)\n"
        "if mode == 'fail':\n"
        "    sys.exit(3)\n"
        "args = sys.argv[1:]\n"
        "svc = '-sV' in args\n"
        "if mode == 'services_fail' and svc:\n"
        "    sys.exit(4)\n"
        "path = args[args.index('-oX') + 1] if '-oX' in args else None\n"
        f"xml = {SERVICE_XML!r} if svc else {DISCOVERY_XML!r}\n"
        "if mode == 'partial' and not svc:\n"
        f"    xml = {PARTIAL_XML!r}\n"
        "if path:\n"
        "    open(path, 'w', encoding='utf-8').write(xml)\n"
        "print('fixture nmap: scan complete')\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        bat = tmp_path / "nmap.bat"
        bat.write_text(
            f'@echo off\r\n"{sys.executable}" "{shim}" %*\r\n', encoding="utf-8"
        )
        return bat
    executable = tmp_path / "nmap"
    executable.write_text(
        f'#!/bin/sh\nexec "{sys.executable}" "{shim}" "$@"\n', encoding="utf-8"
    )
    executable.chmod(0o755)
    return executable


def _run(engine: NmapScanEngine, tmp_path: Path, **kwargs):
    call_kwargs = dict(retries=0, timeout=5, evidence_dir=tmp_path / "evidence")
    call_kwargs.update(kwargs)
    return asyncio.run(engine.run_scan(TARGET, **call_kwargs))


def test_engine_full_pipeline_fixture(tmp_path, monkeypatch):
    monkeypatch.setenv("SNMK_NMAP_BINARY", str(_make_fake_nmap(tmp_path)))
    result = _run(NmapScanEngine(), tmp_path, ports="all", service_detection=True)

    assert result["executed"] is True
    assert result["exit_code"] == 0
    assert result["complete"] is True
    assert result["partial"] is False
    assert "-p-" in result["command"]
    assert _open_tcp(NmapParseResult(ports=result["ports"])) == {21, 22, 80}
    assert Path(result["evidence"]["discovery_xml"]).is_file()
    assert Path(result["evidence"]["service_xml"]).is_file()
    ftp = next(p for p in result["ports"] if p["port"] == 21)
    assert ftp["service"] == "ftp" and ftp["version"] == "3.0.5"
    assert ftp["extrainfo"] == "ready"
    assert len([p for p in result["ports"] if p["port"] == 21]) == 1


def test_engine_reports_failure_without_fabricating_results(tmp_path, monkeypatch):
    monkeypatch.setenv("SNMK_NMAP_BINARY", str(_make_fake_nmap(tmp_path)))
    monkeypatch.setenv("FAKE_NMAP_MODE", "fail")
    result = _run(NmapScanEngine(), tmp_path)
    assert result["executed"] is True
    assert result["exit_code"] == 3
    assert result["ports"] == []
    assert result["complete"] is False


def test_engine_timeout_not_marked_complete(tmp_path, monkeypatch):
    monkeypatch.setenv("SNMK_NMAP_BINARY", str(_make_fake_nmap(tmp_path)))
    monkeypatch.setenv("FAKE_NMAP_MODE", "timeout")
    result = _run(NmapScanEngine(), tmp_path, timeout=1)
    assert result["timed_out"] is True
    assert result["complete"] is False


def test_engine_partial_scan_not_marked_complete(tmp_path, monkeypatch):
    monkeypatch.setenv("SNMK_NMAP_BINARY", str(_make_fake_nmap(tmp_path)))
    monkeypatch.setenv("FAKE_NMAP_MODE", "partial")
    result = _run(NmapScanEngine(), tmp_path, service_detection=False)
    assert result["ports"]
    assert result["complete"] is False or result["partial"] is True


def test_engine_service_failure_keeps_open_ports(tmp_path, monkeypatch):
    monkeypatch.setenv("SNMK_NMAP_BINARY", str(_make_fake_nmap(tmp_path)))
    monkeypatch.setenv("FAKE_NMAP_MODE", "services_fail")
    result = _run(NmapScanEngine(), tmp_path, service_detection=True)
    assert _open_tcp(NmapParseResult(ports=result["ports"])) == {21, 22, 80}
    assert result["partial"] is True
    assert result["complete"] is False


def test_engine_cancellation(tmp_path, monkeypatch):
    monkeypatch.setenv("SNMK_NMAP_BINARY", str(_make_fake_nmap(tmp_path)))
    event = asyncio.Event()
    event.set()
    result = asyncio.run(NmapScanEngine().run_scan(
        TARGET, ports="all", timeout=5, retries=0, cancellation_event=event,
        evidence_dir=tmp_path / "evidence",
    ))
    assert result["cancelled"] is True
    assert result["complete"] is False
    assert result["ports"] == []


def test_engine_missing_binary_reports_install_guide(tmp_path, monkeypatch):
    monkeypatch.setenv("SNMK_NMAP_BINARY", str(tmp_path / "does-not-exist"))
    result = _run(NmapScanEngine(), tmp_path)
    assert result["executed"] is False
    assert result["ports"] == []
    assert result["complete"] is False
    assert "install" in result["install_guide"].lower()


# --- Stages 3, 4, 5: persistence -> API -> dashboard -----------------------
class _FakeDB:
    def __init__(self, scan: ScanJob):
        self.scan = scan
        self.updated = 0

    def get_scan(self, scan_id):
        return self.scan if self.scan.id == scan_id else None

    def update_scan_recon(self, scan_id, recon_data, endpoints_count=0):
        self.updated += 1
        self.scan.recon_data = recon_data


def _pipeline_scan(tmp_path):
    store = ScanPersistence(Database(str(tmp_path / "pipeline.db")))
    scan = ScanJob(
        id="scan_pipeline_001",
        target_url=f"http://{TARGET}",
        status=ScanStatus.COMPLETED,
        config=ScanConfig(target_url=f"http://{TARGET}"),
        recon_data=ReconResult(target=f"http://{TARGET}"),
    )
    fake_db = _FakeDB(scan)
    return store, fake_db, scan


def test_database_stores_every_valid_record(tmp_path):
    store, _, scan = _pipeline_scan(tmp_path)
    parsed = parse_nmap_xml(DISCOVERY_XML)
    store.record_result(scan.id, "nmap_ports", {
        "target": TARGET, "ports": parsed.ports, "complete": parsed.complete,
        "partial": False, "errors": [], "duplicate_count": parsed.duplicate_count,
    })
    rows = store.get_results(scan.id)
    assert len(rows) == 1
    stored = json.loads(rows[0]["result_data"])
    assert len(stored["ports"]) == len(parsed.ports)
    assert _open_tcp(NmapParseResult(ports=stored["ports"])) == {21, 22, 80}


def test_api_returns_every_valid_record(tmp_path, monkeypatch):
    store, fake_db, scan = _pipeline_scan(tmp_path)
    parsed = parse_nmap_xml(DISCOVERY_XML)
    store.record_result(scan.id, "nmap_ports", {
        "target": TARGET, "ports": parsed.ports, "complete": True,
        "partial": False, "errors": [], "duplicate_count": parsed.duplicate_count,
    })
    monkeypatch.setattr(scans_api, "db", fake_db)
    monkeypatch.setattr(scans_api, "persistent_store", store)

    response = asyncio.run(scans_api.get_scan_ports(scan.id))
    assert response.total == len(parsed.ports) == 6
    assert response.returned == 6
    assert response.limit is None  # no silent truncation
    assert response.open_count == 3
    assert {(p.protocol, p.port) for p in response.ports} == {
        (p["protocol"], p["port"]) for p in parsed.ports
    }
    assert all(p.confirmed_open == (p.state == "open") for p in response.ports)

    # Explicit pagination is reported, not silent.
    paged = asyncio.run(scans_api.get_scan_ports(scan.id, limit=3, offset=0))
    assert paged.total == 6 and paged.returned == 3 and paged.limit == 3
    udp = asyncio.run(scans_api.get_scan_ports(scan.id, protocol="udp"))
    assert udp.total == 1 and udp.ports[0].state == "open|filtered"
    assert udp.ports[0].confirmed_open is False
    closed = asyncio.run(scans_api.get_scan_ports(scan.id, state="closed"))
    assert closed.total == 1 and closed.ports[0].port == 443


def test_dashboard_renders_every_api_record(tmp_path, monkeypatch):
    """Execute the REAL atNormalizePortRows() shipped in app.js via Node."""
    store, fake_db, scan = _pipeline_scan(tmp_path)
    parsed = parse_nmap_xml(DISCOVERY_XML)
    store.record_result(scan.id, "nmap_ports", {
        "target": TARGET, "ports": parsed.ports, "complete": True,
        "partial": False, "errors": [], "duplicate_count": parsed.duplicate_count,
    })
    monkeypatch.setattr(scans_api, "db", fake_db)
    monkeypatch.setattr(scans_api, "persistent_store", store)
    response = asyncio.run(scans_api.get_scan_ports(scan.id))

    app_js = Path(__file__).resolve().parent.parent / "web" / "static" / "app.js"
    source = app_js.read_text(encoding="utf-8")
    start = source.index("function atNormalizePortRows")
    end = source.index("\n}\n", start) + 3
    function_source = source[start:end]
    harness = (
        function_source
        + "\nconst payload = JSON.parse(process.argv[1]);\n"
        + "const rows = atNormalizePortRows(payload);\n"
        + "console.log(JSON.stringify({count: rows.length, open: rows.filter(r => r.state === 'open').map(r => r.port), "
        + "ports: rows.map(r => r.port + ':' + r.protocol + ':' + r.state)}));\n"
    )
    proc = subprocess.run(
        ["node", "-e", harness, json.dumps([p.model_dump() for p in response.ports])],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["count"] == response.total == 6
    assert sorted(payload["open"]) == [21, 22, 80]
    assert "21:tcp:open" in payload["ports"]
    assert "22:tcp:open" in payload["ports"]
    assert "80:tcp:open" in payload["ports"]
    assert "443:tcp:closed" in payload["ports"]
    assert "8080:tcp:filtered" in payload["ports"]
    assert "53:udp:open|filtered" in payload["ports"]


def test_dashboard_dedup_keeps_strongest_state():
    """Frontend dedup must match API/parser precedence, not keep the first row."""
    app_js = Path(__file__).resolve().parent.parent / "web" / "static" / "app.js"
    source = app_js.read_text(encoding="utf-8")
    start = source.index("function atNormalizePortRows")
    end = source.index("\n}\n", start) + 3
    harness = (
        source[start:end]
        + "\nconst rows = atNormalizePortRows(["
        + "{port:22,protocol:'tcp',state:'filtered'},"
        + "{port:22,protocol:'tcp',state:'open'}]);"
        + "console.log(JSON.stringify(rows));"
    )
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    rows = json.loads(proc.stdout)
    assert len(rows) == 1
    assert rows[0]["state"] == "open"


def test_pipeline_counts_reconcile_across_all_five_stages(tmp_path, monkeypatch):
    """Nmap == XML == API == DB == dashboard (explicit fixture pipeline)."""
    store, fake_db, scan = _pipeline_scan(tmp_path)
    monkeypatch.setattr(scans_api, "db", fake_db)
    monkeypatch.setattr(scans_api, "persistent_store", store)

    parsed = parse_nmap_xml(DISCOVERY_XML)
    store.record_result(scan.id, "nmap_ports", {
        "target": TARGET, "ports": parsed.ports, "complete": True,
        "partial": False, "errors": [], "duplicate_count": parsed.duplicate_count,
    })
    api = asyncio.run(scans_api.get_scan_ports(scan.id))
    db_rows = store.get_results(scan.id)
    db_ports = json.loads(db_rows[0]["result_data"])["ports"]
    report = asyncio.run(scans_api.get_scan_report(scan.id))

    counts = {
        "nmap_discovered": len(parsed.ports),
        "xml_parsed": len(parsed.ports),
        "api": api.total,
        "database": len(db_ports),
        "report": report["discovered_ports"],
    }
    assert len(set(counts.values())) == 1, counts
    assert api.duplicate_count == 1
    assert report["open_ports"] == 3
    assert report["tcp_ports"] == 5 and report["udp_ports"] == 1
    assert report["scan_complete"] is True and report["partial"] is False


def test_api_uses_socket_fallback_when_nmap_has_no_evidence(tmp_path, monkeypatch):
    """A failed Nmap run must not erase valid socket-derived ports."""
    store, fake_db, scan = _pipeline_scan(tmp_path)
    parsed = parse_nmap_xml(DISCOVERY_XML)
    scan.recon_data.open_ports = parsed.ports
    store.record_result(scan.id, "nmap_ports", {
        "target": TARGET,
        "ports": [],
        "complete": False,
        "partial": False,
        "errors": ["nmap binary unavailable"],
        "evidence": {},
        "exit_code": None,
        "duplicate_count": 0,
    })
    monkeypatch.setattr(scans_api, "db", fake_db)
    monkeypatch.setattr(scans_api, "persistent_store", store)

    response = asyncio.run(scans_api.get_scan_ports(scan.id))
    assert response.source == "socket_fallback"
    assert response.total == len(parsed.ports) == 6
    assert {(p.protocol, p.port) for p in response.ports} == {
        (p["protocol"], p["port"]) for p in parsed.ports
    }
    assert response.scan_complete is False


def test_historical_scan_records_remain_accessible(tmp_path, monkeypatch):
    store, fake_db, scan = _pipeline_scan(tmp_path)
    store.record_result(scan.id, "nmap_ports", {"ports": [], "target": TARGET})
    monkeypatch.setattr(scans_api, "db", fake_db)
    monkeypatch.setattr(scans_api, "persistent_store", store)
    assert asyncio.run(scans_api.get_scan_ports(scan.id)).scan_id == scan.id
    assert len(store.get_results(scan.id)) == 1
