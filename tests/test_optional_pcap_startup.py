"""Regression for optional PCAP dependencies on restricted hosts."""
import builtins
import os
import sys
from types import ModuleType

from core.network.pcap_forensics import PcapForensicsEngine, PCAP_MAGIC_LE


def test_unavailable_scapy_is_a_feature_error(monkeypatch):
    original_import = builtins.__import__

    def denied_import(name, *args, **kwargs):
        if name == "scapy.all":
            raise PermissionError("synthetic-private-diagnostic")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", denied_import)
    result = PcapForensicsEngine().analyze_bytes(PCAP_MAGIC_LE)
    assert result == {"success": False, "error": "PCAP analysis is unavailable on this host."}


def test_temporary_capture_is_unique_and_removed(monkeypatch):
    paths = []
    fake = ModuleType("scapy.all")

    def reader(path, count):
        paths.append(path)
        with open(path, "rb") as capture:
            assert capture.read() == PCAP_MAGIC_LE
        return []

    fake.rdpcap = reader
    monkeypatch.setitem(sys.modules, "scapy.all", fake)
    engine = PcapForensicsEngine()
    for _ in range(2):
        result = engine.analyze_bytes(PCAP_MAGIC_LE, filename="../test.pcap")
        assert result["success"] is True
        assert result["total_packets"] == 0
        assert not os.path.exists(paths[-1])
    assert len(set(paths)) == 2
