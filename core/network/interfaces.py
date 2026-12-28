"""
SNMK MAP ?" Network Interface Discovery and Configuration Service
Detects host interfaces, IP addresses (IPv4 & IPv6), MAC addresses,
default gateways, DNS servers, and capture driver capabilities across Windows, Linux, and macOS.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from typing import Any

import psutil

from core.network.models import LocalNetworkInfo, NetworkInterfaceInfo
from core.error_sanitizer import safe_log_text

logger = logging.getLogger("snmk.map.interfaces")


# Mutable cache container: updating entries avoids reassigning a module global,
# which static analysers flag as an unused global variable.
_network_cache: dict[str, object] = {"at": 0.0, "info": None}
_NETWORK_CACHE_TTL_SEC: float = 10.0

_VIRTUAL_KEYWORDS = (
    "loopback", "npcap", "virtualbox", "host-only", "vmware", "vmnet",
    "hyper-v", "vethernet", "docker", "wsl", "br-", "veth", "virtual",
)
_VPN_KEYWORDS = (
    "wireguard", "wg", "openvpn", "tap", "tun", "tailscale", "zerotier",
    "anyconnect", "globalprotect", "fortinet", "mullvad", "nordlynx",
    "protonvpn", "ikev2", "vpn", "tunnel", "ppp",
)


def _classify_adapter(iface_name: str, description: str = "") -> tuple[str, bool, bool]:
    """Classify an adapter as (interface_type, is_virtual, is_vpn) using name and description."""
    combined = f"{iface_name} {description}".lower()
    if "loopback" in combined:
        return "Loopback", True, False
    if any(k in combined for k in _VPN_KEYWORDS):
        return "VPN / Tunnel", True, True
    if any(k in combined for k in _VIRTUAL_KEYWORDS):
        return "Virtual / Hypervisor", True, False
    if any(k in combined for k in ("wi-fi", "wlan", "wireless", "802.11")):
        return "Wi-Fi", False, False
    return "Ethernet", False, False


def check_capture_drivers() -> tuple[bool, str]:
    """Detects packet capture capabilities on host (Npcap, libpcap, TShark, Scapy)."""
    # Check TShark / Dumpcap
    tshark_path = shutil.which("tshark") or shutil.which("dumpcap")
    if sys.platform.startswith("win"):
        win_tshark = r"C:\Program Files\Wireshark\tshark.exe"
        if not tshark_path and os.path.exists(win_tshark):
            tshark_path = win_tshark

    # Check Npcap on Windows
    if sys.platform.startswith("win"):
        npcap_dll = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap", "wpcap.dll")
        winpcap_dll = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "wpcap.dll")
        if os.path.exists(npcap_dll):
            driver_installed = True
            driver_type = "Npcap (Windows Packet Capture Driver)"
        elif os.path.exists(winpcap_dll):
            driver_installed = True
            driver_type = "WinPcap (Legacy Windows Packet Capture)"
        elif tshark_path:
            driver_installed = True
            driver_type = f"TShark Dissector ({tshark_path})"
        else:
            driver_installed = False
            driver_type = "Socket Flow Monitor & Offline PCAP/PCAPNG Dissector (Npcap Not Installed)"
    else:
        # Linux / macOS
        libpcap_installed = bool(shutil.which("tcpdump") or tshark_path)
        driver_installed = libpcap_installed
        driver_type = "libpcap / BPF Driver" if libpcap_installed else "Socket Flow Monitor"

    return driver_installed, driver_type


def _probe_windows_routing_and_adapters() -> dict[str, Any]:
    """Fast (<150ms) read-only Windows routing, interface metric, and active-interface DNS probe via netsh/route."""
    gateway_ip: str | None = None
    preferred_src: str | None = None
    route_metric: int | None = None
    active_alias: str | None = None
    active_if_index: int | None = None
    interface_metric: int | None = None
    dns_servers: list[str] = []
    adapters: list[dict[str, Any]] = []
    metrics: list[dict[str, Any]] = []

    try:
        proc = subprocess.run(["route", "print", "0.0.0.0"], capture_output=True, text=True, timeout=2)  # nosec B104
        best_metric = 10**9
        for line in proc.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":  # nosec B104
                try:
                    m = int(parts[4])
                except ValueError:
                    m = 9999
                if m < best_metric:
                    best_metric = m
                    gateway_ip = parts[2]
                    preferred_src = parts[3]
                    route_metric = m
    except Exception as e:
        logger.debug(f"route print failed: {safe_log_text(e)}")

    if_by_name: dict[str, dict[str, Any]] = {}
    try:
        proc = subprocess.run(["netsh", "interface", "ipv4", "show", "interfaces"], capture_output=True, text=True, timeout=2)
        for line in proc.stdout.splitlines():
            m = re.match(r"^\s*(\d+)\s+(\d+)\s+\d+\s+(\S+)\s+(.+?)\s*$", line)
            if m:
                idx = int(m.group(1))
                met = int(m.group(2))
                state = m.group(3)
                name = m.group(4).strip()
                if_by_name[name] = {"ifIndex": idx, "Name": name, "Status": "Up" if state.lower() == "connected" else "Disconnected", "InterfaceDescription": name}
                adapters.append(if_by_name[name])
                metrics.append({"ifIndex": idx, "InterfaceMetric": met})
    except Exception as e:
        logger.debug(f"netsh show interfaces failed: {safe_log_text(e)}")

    if preferred_src:
        addrs = psutil.net_if_addrs()
        for if_name, addr_list in addrs.items():
            if any(a.family == socket.AF_INET and a.address == preferred_src for a in addr_list):
                active_alias = if_name
                if if_name in if_by_name:
                    active_if_index = if_by_name[if_name]["ifIndex"]
                    for met_row in metrics:
                        if met_row["ifIndex"] == active_if_index:
                            interface_metric = met_row["InterfaceMetric"]
                break

    if active_alias:
        try:
            proc = subprocess.run(
                ["netsh", "interface", "ipv4", "show", "dnsservers", f"name={active_alias}"],
                capture_output=True, text=True, timeout=2,
            )
            for ip_m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", proc.stdout):
                dns_servers.append(ip_m)
        except Exception as e:
            logger.debug(f"netsh show dnsservers failed: {safe_log_text(e)}")

    proxy_enabled = False
    proxy_server: str | None = None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            pe, _ = winreg.QueryValueEx(k, "ProxyEnable")
            proxy_enabled = bool(pe)
            if proxy_enabled:
                proxy_server, _ = winreg.QueryValueEx(k, "ProxyServer")
    except (ImportError, OSError) as exc:
        logger.debug("Windows proxy settings unavailable (%s)", type(exc).__name__)

    return {
        "active_if_index": active_if_index,
        "active_alias": active_alias,
        "gateway_ip": gateway_ip,
        "route_metric": route_metric,
        "interface_metric": interface_metric,
        "preferred_source_ipv4": preferred_src,
        "dns_servers": list(dict.fromkeys(dns_servers)),
        "adapters": adapters,
        "metrics": metrics,
        "proxy_enabled": proxy_enabled,
        "proxy_server": proxy_server,
    }


def get_default_gateway_and_dns() -> tuple[str | None, str | None, list[str]]:
    """Retrieves system default gateway IP, interface alias, and DNS servers."""
    gateway_ip = None
    iface_alias = None
    dns_servers: list[str] = []

    if sys.platform.startswith("win"):
        probe = _probe_windows_routing_and_adapters()
        gateway_ip = probe.get("gateway_ip")
        iface_alias = probe.get("active_alias")
        raw_dns = probe.get("dns_servers") or []
        if isinstance(raw_dns, str):
            raw_dns = [raw_dns]
        dns_servers = [str(s).strip() for s in raw_dns if s and not str(s).startswith("fec0:")]

        if not gateway_ip:
            try:
                proc = subprocess.run(["route", "print", "0.0.0.0"], capture_output=True, text=True, timeout=3)  # nosec B104
                for line in proc.stdout.splitlines():
                    parts = line.strip().split()
                    if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":  # nosec B104
                        gateway_ip = parts[2]
                        break
            except Exception as e:
                logger.debug(f"Fast route print gateway lookup failed: {safe_log_text(e)}")

        if not dns_servers:
            try:
                import dns.resolver
                res = dns.resolver.Resolver()
                if res.nameservers:
                    dns_servers = list(res.nameservers)
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
    elif sys.platform == "darwin":
        try:
            proc = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=4)
            gw_m = re.search(r"gateway:\s*(\S+)", proc.stdout)
            if_m = re.search(r"interface:\s*(\S+)", proc.stdout)
            if gw_m:
                gateway_ip = gw_m.group(1)
            if if_m:
                iface_alias = if_m.group(1)
        except Exception:
            logging.getLogger(__name__).debug("macOS route lookup failed", exc_info=True)
        try:
            with open("/etc/resolv.conf", "r") as f:
                for line in f:
                    if line.startswith("nameserver"):
                        dns_servers.append(line.split()[1].strip())
        except Exception:
            logging.getLogger(__name__).debug("macOS resolv.conf read failed", exc_info=True)
    else:
        try:
            proc = subprocess.run(["ip", "route", "get", "1.1.1.1"], capture_output=True, text=True, timeout=4)
            gw_m = re.search(r"via\s+([0-9a-fA-F.:]+)", proc.stdout)
            dev_m = re.search(r"dev\s+(\S+)", proc.stdout)
            if gw_m:
                gateway_ip = gw_m.group(1)
            if dev_m:
                iface_alias = dev_m.group(1)
        except Exception:
            logging.getLogger(__name__).debug("Linux ip route get failed", exc_info=True)
        if not gateway_ip:
            try:
                proc = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=4)
                match = re.search(r"default via ([0-9.]+)\s+dev\s+(\S+)", proc.stdout)
                if match:
                    gateway_ip = match.group(1)
                    iface_alias = match.group(2)
            except Exception:
                logging.getLogger(__name__).debug("Linux default route lookup failed", exc_info=True)
        try:
            with open("/etc/resolv.conf", "r") as f:
                for line in f:
                    if line.startswith("nameserver"):
                        dns_servers.append(line.split()[1].strip())
        except Exception:
            logging.getLogger(__name__).debug("Linux resolv.conf read failed", exc_info=True)

    return gateway_ip, iface_alias, list(dict.fromkeys(dns_servers))


def _build_interface_list(
    gateway_ip: str | None,
    gateway_iface: str | None,
    adapter_meta: dict[str, dict[str, Any]] | None = None,
) -> list[NetworkInterfaceInfo]:
    """Inspects all network interfaces on the system and formats into models."""
    results: list[NetworkInterfaceInfo] = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    adapter_meta = adapter_meta or {}

    for iface_name, addr_list in addrs.items():
        ipv4_list = []
        ipv6_list = []
        mac = None
        netmask = None
        broadcast = None

        for addr in addr_list:
            if addr.family == socket.AF_INET:
                ipv4_list.append(addr.address)
                if not netmask and addr.netmask:
                    netmask = addr.netmask
                if not broadcast and addr.broadcast:
                    broadcast = addr.broadcast
            elif addr.family == socket.AF_INET6:
                ipv6_list.append(addr.address)
            elif hasattr(psutil, "AF_LINK") and addr.family == psutil.AF_LINK:
                mac = addr.address

        iface_stat = stats.get(iface_name)
        is_up = iface_stat.isup if iface_stat else False
        speed = iface_stat.speed if iface_stat else 0
        mtu = iface_stat.mtu if iface_stat else 1500

        meta = adapter_meta.get(iface_name, {})
        raw_desc = str(meta.get("description") or "")
        iface_type, is_virtual, is_vpn = _classify_adapter(iface_name, raw_desc)
        has_gateway = (iface_name == gateway_iface) or (gateway_ip and any(ip == gateway_ip for ip in ipv4_list))

        info = NetworkInterfaceInfo(
            name=iface_name,
            description=raw_desc or f"{iface_type} Network Interface ({iface_name})",
            adapter_description=raw_desc,
            if_index=meta.get("if_index"),
            interface_type=iface_type,
            is_up=is_up,
            is_virtual=is_virtual,
            is_vpn=is_vpn,
            speed_mbps=speed,
            mtu=mtu,
            interface_metric=meta.get("metric"),
            mac_address=mac,
            ipv4_addresses=ipv4_list,
            ipv6_addresses=ipv6_list,
            netmask=netmask,
            broadcast=broadcast,
            gateway=gateway_ip if has_gateway else None,
            capture_capable=True,
            required_permissions="Local Host Administrator / Npcap / libpcap",
        )
        results.append(info)

    return results


def get_network_interfaces() -> list[NetworkInterfaceInfo]:
    """Inspects all network interfaces on the system and formats into models."""
    gateway_ip, gateway_iface, _ = get_default_gateway_and_dns()
    return _build_interface_list(gateway_ip, gateway_iface)


def _pick_preferred_ipv4(ips: list[str]) -> str:
    for ip in ips:
        if not ip.startswith("169.254.") and not ip.startswith("127."):
            return ip
    return ips[0] if ips else "127.0.0.1"


def _pick_preferred_ipv6(ips: list[str]) -> str | None:
    for ip in ips:
        clean = ip.split("%", 1)[0]
        if not clean.lower().startswith("fe80:") and clean != "::1":
            return clean
    return ips[0].split("%", 1)[0] if ips else None


def get_local_network_info(force_refresh: bool = False) -> LocalNetworkInfo:
    """Compiles complete local network posture for MAP dashboard using active routing."""
    now = time.time()
    cached = _network_cache
    cached_info = cached["info"]
    if not force_refresh and cached_info is not None:
        if (now - float(cached["at"])) < _NETWORK_CACHE_TTL_SEC:
            return cached_info

    hostname = socket.gethostname()
    capture_ok, driver_type = check_capture_drivers()

    probe: dict[str, Any] = {}
    adapter_meta: dict[str, dict[str, Any]] = {}
    if sys.platform.startswith("win"):
        probe = _probe_windows_routing_and_adapters()
        metric_by_idx = {
            int(m["ifIndex"]): int(m["InterfaceMetric"])
            for m in (probe.get("metrics") or [])
            if isinstance(m, dict) and m.get("ifIndex") is not None and m.get("InterfaceMetric") is not None
        }
        for a in (probe.get("adapters") or []):
            if isinstance(a, dict) and a.get("Name"):
                idx = int(a["ifIndex"]) if a.get("ifIndex") is not None else None
                adapter_meta[str(a["Name"])] = {
                    "if_index": idx,
                    "description": str(a.get("InterfaceDescription") or ""),
                    "metric": metric_by_idx.get(idx) if idx is not None else None,
                }

    gateway_ip = probe.get("gateway_ip") if probe else None
    gateway_iface = probe.get("active_alias") if probe else None
    raw_dns = probe.get("dns_servers") or [] if probe else []
    if isinstance(raw_dns, str):
        raw_dns = [raw_dns]
    dns_servers = [str(s).strip() for s in raw_dns if s and not str(s).startswith("fec0:")]

    if not gateway_ip or not gateway_iface:
        fb_gw, fb_iface, fb_dns = get_default_gateway_and_dns()
        gateway_ip = gateway_ip or fb_gw
        gateway_iface = gateway_iface or fb_iface
        if not dns_servers:
            dns_servers = fb_dns

    interfaces = _build_interface_list(gateway_ip, gateway_iface, adapter_meta)

    # Select primary interface by active default route first, never blindly first Up virtual adapter
    primary_iface = None
    if gateway_iface:
        for ifc in interfaces:
            if ifc.name == gateway_iface:
                primary_iface = ifc
                break

    if not primary_iface:
        for ifc in interfaces:
            if (
                ifc.is_up
                and not ifc.is_virtual
                and ifc.interface_type != "Loopback"
                and any(not ip.startswith("169.254.") for ip in ifc.ipv4_addresses)
            ):
                primary_iface = ifc
                break

    if not primary_iface:
        for ifc in interfaces:
            if ifc.is_up and ifc.ipv4_addresses and ifc.interface_type != "Loopback":
                primary_iface = ifc
                break

    if not primary_iface and interfaces:
        primary_iface = interfaces[0]

    local_ip = "127.0.0.1"
    local_ipv6 = None
    mac = None
    subnet_cidr = None

    if primary_iface:
        if primary_iface.ipv4_addresses:
            local_ip = _pick_preferred_ipv4(primary_iface.ipv4_addresses)
        if primary_iface.ipv6_addresses:
            local_ipv6 = _pick_preferred_ipv6(primary_iface.ipv6_addresses)
        mac = primary_iface.mac_address
        if primary_iface.netmask and local_ip != "127.0.0.1":
            try:
                net = ipaddress.IPv4Network(f"{local_ip}/{primary_iface.netmask}", strict=False)
                subnet_cidr = str(net)
            except Exception:
                subnet_cidr = f"{local_ip}/24"

    vpn_ifaces = [ifc for ifc in interfaces if ifc.is_up and ifc.is_vpn]
    vpn_active = bool(vpn_ifaces) or (primary_iface.is_vpn if primary_iface else False)
    vpn_name = vpn_ifaces[0].name if vpn_ifaces else (primary_iface.name if vpn_active and primary_iface else None)

    ctx_raw = "|".join([
        primary_iface.name if primary_iface else "",
        local_ip,
        local_ipv6 or "",
        gateway_ip or "",
        "vpn1" if vpn_active else "vpn0",
    ])
    network_context_id = hashlib.sha256(ctx_raw.encode("utf-8")).hexdigest()[:12]

    res = LocalNetworkInfo(
        hostname=hostname,
        primary_interface=primary_iface.name if primary_iface else "Ethernet",
        active_if_index=primary_iface.if_index if primary_iface else probe.get("active_if_index"),
        active_interface_description=primary_iface.description if primary_iface else None,
        active_interface_type=primary_iface.interface_type if primary_iface else None,
        local_ipv4=local_ip,
        local_ipv6=local_ipv6,
        preferred_source_ipv4=probe.get("preferred_source_ipv4") or (local_ip if local_ip != "127.0.0.1" else None),
        preferred_source_ipv6=local_ipv6,
        mac_address=mac,
        gateway_ip=gateway_ip,
        gateway_mac=None,
        dns_servers=dns_servers,
        subnet_cidr=subnet_cidr or "192.168.1.0/24",
        route_metric=probe.get("route_metric"),
        interface_metric=primary_iface.interface_metric if primary_iface else probe.get("interface_metric"),
        vpn_active=vpn_active,
        vpn_interface=vpn_name,
        proxy_enabled=bool(probe.get("proxy_enabled", False)),
        proxy_server=probe.get("proxy_server"),
        network_context_id=network_context_id,
        measured_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        interfaces=interfaces,
        capture_driver_installed=capture_ok,
        capture_driver_type=driver_type,
    )
    _network_cache["at"] = now
    _network_cache["info"] = res
    return res
