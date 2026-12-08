"""
SNMK Infrastructure Security
============================
Inventories the host the platform runs on and flags actual exposure:

* listening services, with the interface they are bound to;
* well-known risky ports that are reachable;
* firewall state;
* capacity pressure (disk / memory);
* drift against the previous snapshot (new/removed ports and addresses).

Collectors are injectable so the logic is testable without touching the host.
Nothing is modified on the host.
"""

from __future__ import annotations

import os
import platform
import socket
import subprocess  # nosec B404 - read-only firewall state query
import sys
from typing import Any, Callable

from core.error_sanitizer import safe_log_text

# port -> (service, severity when reachable)
RISKY_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "MEDIUM"),
    23: ("Telnet", "HIGH"),
    135: ("MS RPC", "LOW"),
    139: ("NetBIOS", "MEDIUM"),
    445: ("SMB", "HIGH"),
    1433: ("MSSQL", "MEDIUM"),
    3306: ("MySQL", "MEDIUM"),
    3389: ("RDP", "MEDIUM"),
    5432: ("PostgreSQL", "MEDIUM"),
    5900: ("VNC", "HIGH"),
    6379: ("Redis", "HIGH"),
    27017: ("MongoDB", "HIGH"),
}

_WILDCARD_BINDINGS = {"0.0.0.0", "::", ""}  # nosec B104 - comparison constant, not a bind address


def _default_system_info() -> dict[str, Any]:
    import psutil

    vm = psutil.virtual_memory()
    disk = psutil.disk_usage(os.path.abspath(os.sep))
    return {
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": psutil.cpu_count(logical=True),
        "memory_total_mb": round(vm.total / (1024 * 1024), 1),
        "memory_percent": vm.percent,
        "disk_total_gb": round(disk.total / (1024 ** 3), 1),
        "disk_percent": disk.percent,
    }


def _default_interfaces() -> dict[str, list[str]]:
    import psutil

    result: dict[str, list[str]] = {}
    for name, addresses in psutil.net_if_addrs().items():
        ips = [addr.address for addr in addresses if addr.family in (socket.AF_INET, socket.AF_INET6)]
        if ips:
            result[name] = ips
    return result


def _default_listening_ports() -> list[dict[str, Any]]:
    import psutil

    listeners: list[dict[str, Any]] = []
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return listeners
    for conn in connections:
        if conn.status != psutil.CONN_LISTEN or not conn.laddr:
            continue
        listeners.append({
            "address": conn.laddr.ip,
            "port": int(conn.laddr.port),
            "pid": conn.pid,
        })
    # Deduplicate (dual-stack sockets are reported twice).
    unique = {(item["address"], item["port"], item["pid"]): item for item in listeners}
    return sorted(unique.values(), key=lambda item: (item["port"], item["address"]))


def _default_firewall_state() -> str:
    """Returns 'ON', 'OFF' or 'UNKNOWN'. Read-only, best effort."""
    commands: list[list[str]] = []
    if sys.platform.startswith("win"):
        commands = [["netsh", "advfirewall", "show", "allprofiles", "state"]]
    elif sys.platform == "darwin":
        commands = [["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]]
    else:
        commands = [["ufw", "status"], ["firewall-cmd", "--state"], ["iptables", "-S"]]
    for command in commands:
        try:
            proc = subprocess.run(command, capture_output=True, text=True, timeout=10)  # nosec B603 - fixed argv, no shell
        except (OSError, subprocess.SubprocessError):
            continue
        text = ((proc.stdout or "") + (proc.stderr or "")).lower()
        if not text.strip():
            continue
        if "off" in text and "on" not in text:
            return "OFF"
        if "on" in text or "active" in text or "running" in text or "allow" in text:
            return "ON"
    return "UNKNOWN"


async def collect_infrastructure_inventory(
    system_info: Callable[[], dict[str, Any]] | None = None,
    interfaces: Callable[[], dict[str, list[str]]] | None = None,
    listening_ports: Callable[[], list[dict[str, Any]]] | None = None,
    firewall_state: Callable[[], str] | None = None,
) -> dict[str, Any]:
    """Collects host inventory and runs exposure checks."""
    system_info = system_info or _default_system_info
    interfaces = interfaces or _default_interfaces
    listening_ports = listening_ports or _default_listening_ports
    firewall_state = firewall_state or _default_firewall_state

    errors: list[str] = []

    def guarded(fn, default):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001
            errors.append(safe_log_text(f"{getattr(fn, '__name__', 'collector')}: {exc}"))
            return default

    info = guarded(system_info, {})
    ifaces = guarded(interfaces, {})
    listeners = guarded(listening_ports, [])
    firewall = guarded(firewall_state, "UNKNOWN")

    findings: list[dict[str, str]] = []

    for listener in listeners:
        port = int(listener.get("port") or 0)
        address = str(listener.get("address") or "")
        exposed = address in _WILDCARD_BINDINGS
        if port in RISKY_PORTS:
            service, severity = RISKY_PORTS[port]
            findings.append({
                "id": f"INFRA-PORT-{port}",
                "severity": severity if exposed else "LOW",
                "title": f"{service} port {port} is listening" + (" on all interfaces" if exposed else " (local only)"),
                "evidence": f"{address}:{port} pid={listener.get('pid')}",
                "recommendation": f"Restrict {service} to trusted networks or disable it if unused.",
            })
        elif exposed and port not in (80, 443):
            findings.append({
                "id": f"INFRA-EXPOSED-{port}",
                "severity": "LOW",
                "title": f"Service bound to all interfaces on port {port}",
                "evidence": f"{address}:{port} pid={listener.get('pid')}",
                "recommendation": "Bind to loopback or a trusted interface unless remote access is intended.",
            })

    if str(firewall).upper() == "OFF":
        findings.append({
            "id": "INFRA-FIREWALL-OFF",
            "severity": "HIGH",
            "title": "Host firewall is disabled",
            "evidence": "firewall state: OFF",
            "recommendation": "Enable the host firewall and allow only required services.",
        })

    try:
        if float(info.get("disk_percent") or 0) >= 90:
            findings.append({
                "id": "INFRA-DISK", "severity": "MEDIUM",
                "title": "Disk usage above 90%",
                "evidence": f"disk_percent={info.get('disk_percent')}",
                "recommendation": "Free space or move data to another volume.",
            })
        if float(info.get("memory_percent") or 0) >= 90:
            findings.append({
                "id": "INFRA-MEMORY", "severity": "MEDIUM",
                "title": "Memory usage above 90%",
                "evidence": f"memory_percent={info.get('memory_percent')}",
                "recommendation": "Reduce concurrent workloads or add memory.",
            })
    except (TypeError, ValueError) as exc:
        errors.append(f"capacity check skipped: {type(exc).__name__}")

    # One finding per issue: dual-stack sockets are reported twice by the OS.
    severity_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    deduped: dict[str, dict[str, str]] = {}
    for finding in findings:
        existing = deduped.get(finding["id"])
        if existing is None or severity_rank.get(finding["severity"], 0) > severity_rank.get(existing["severity"], 0):
            deduped[finding["id"]] = finding
    findings = list(deduped.values())

    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1

    return {
        "success": True,
        "host": info,
        "interfaces": ifaces,
        "listening_ports": listeners,
        "firewall_state": str(firewall).upper(),
        "findings": findings,
        "summary": {
            "listeners": len(listeners),
            "findings": len(findings),
            "by_severity": counts,
            "errors": errors,
        },
    }


def compute_drift(previous: dict[str, Any] | None, current: dict[str, Any]) -> dict[str, Any]:
    """Compares two inventories (new/removed listening ports and addresses)."""
    def ports(inv: dict[str, Any] | None) -> set[int]:
        return {int(item["port"]) for item in (inv or {}).get("listening_ports", [])}

    def addresses(inv: dict[str, Any] | None) -> set[str]:
        return {
            addr
            for values in ((inv or {}).get("interfaces") or {}).values()
            for addr in (values or [])
        }

    old_ports, new_ports = ports(previous), ports(current)
    old_addr, new_addr = addresses(previous), addresses(current)
    return {
        "baseline_available": previous is not None,
        "new_ports": sorted(new_ports - old_ports),
        "removed_ports": sorted(old_ports - new_ports),
        "new_addresses": sorted(new_addr - old_addr),
        "removed_addresses": sorted(old_addr - new_addr),
    }


async def capture_infrastructure_snapshot(store: Any | None = None, **collectors: Any) -> dict[str, Any]:
    """Collects inventory, computes drift against the last snapshot and stores it."""
    if store is None:
        from core.persistent_store import persistent_store

        store = persistent_store
    inventory = await collect_infrastructure_inventory(**collectors)

    previous = None
    try:
        rows = store.get_results("infrastructure")
        for row in rows:
            if row.get("result_type") == "latest_snapshot":
                import json

                previous = json.loads(row.get("result_data") or "null")
    except Exception:
        previous = None

    drift = compute_drift(previous, inventory)
    try:
        store.record_result("infrastructure", "latest_snapshot", inventory)
    except Exception:
        inventory["summary"]["errors"].append("snapshot could not be persisted")
    return {"inventory": inventory, "drift": drift}
