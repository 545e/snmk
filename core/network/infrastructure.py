"""
SNMK MAP ?" Internet Infrastructure Intelligence Engine
Resolves Public IP, ISP, Autonomous System Number (ASN),
RDAP registry allocations, BGP announced prefix data, and Reverse DNS.
"""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import logging
import time
import urllib.parse
from typing import Any

import httpx

from core.network.geo_engine import is_private_ip
from core.network.models import BgpPrefixInfo, IspAsnInfo
from core.error_sanitizer import safe_log_text

logger = logging.getLogger("snmk.map.infra")

_PUBLIC_IP_TTL_SEC = 15.0
_ISP_CACHE_TTL_SEC = 60.0
_CIRCUIT_FAIL_THRESHOLD = 3
_CIRCUIT_OPEN_SEC = 30.0


class InternetInfrastructureEngine:
    """Discovers and queries public internet infrastructure, ASNs, and BGP routing prefixes."""

    def __init__(self):
        self._public_ip_cache: dict[str, Any] | None = None
        self._public_ip_cached_at: float = 0.0
        self._last_context_id: str | None = None
        self._cache: dict[str, tuple[float, IspAsnInfo]] = {}
        self._circuits: dict[str, dict[str, Any]] = {}

    def invalidate_cache(self) -> None:
        """Clears cached public IP and ISP/ASN observations."""
        self._public_ip_cache = None
        self._public_ip_cached_at = 0.0
        self._cache.clear()

    def _sync_context(self, network_context_id: str | None) -> None:
        if network_context_id and self._last_context_id and network_context_id != self._last_context_id:
            logger.info("Network context changed (%s -> %s); invalidating infra cache", self._last_context_id, network_context_id)
            self.invalidate_cache()
        if network_context_id:
            self._last_context_id = network_context_id

    def _circuit_open(self, provider: str) -> bool:
        st = self._circuits.get(provider)
        if not st:
            return False
        if st.get("open_until", 0.0) > time.time():
            return True
        return False

    def _record_success(self, provider: str) -> None:
        self._circuits[provider] = {"fails": 0, "open_until": 0.0}

    def _record_failure(self, provider: str) -> None:
        st = self._circuits.setdefault(provider, {"fails": 0, "open_until": 0.0})
        st["fails"] = int(st.get("fails", 0)) + 1
        if st["fails"] >= _CIRCUIT_FAIL_THRESHOLD:
            st["open_until"] = time.time() + _CIRCUIT_OPEN_SEC

    @staticmethod
    def _parse_ip_response(url: str, res: httpx.Response) -> str | None:
        if res.status_code != 200:
            return None
        text = res.text.strip()
        if url.endswith("json") or text.startswith("{"):
            try:
                data = res.json()
                ip = data.get("ip") or data.get("ip_addr")
                if ip:
                    ipaddress.ip_address(str(ip).strip())
                    return str(ip).strip()
            except Exception:
                return None
        try:
            ipaddress.ip_address(text)
            return text
        except ValueError:
            return None

    async def _fetch_ip_from(self, client: httpx.AsyncClient, name: str, url: str) -> tuple[str, str | None]:
        if self._circuit_open(name):
            return name, None
        try:
            res = await asyncio.wait_for(client.get(url), timeout=3.5)
            ip = self._parse_ip_response(url, res)
            if ip:
                self._record_success(name)
                return name, ip
            self._record_failure(name)
        except Exception as e:
            self._record_failure(name)
            logger.debug(f"Public IP query to {safe_log_text(url)} failed: {safe_log_text(e)}")
        return name, None

    async def get_public_ip(self, force_refresh: bool = False, network_context_id: str | None = None) -> dict[str, Any]:
        """Discovers and cross-verifies public IPv4/IPv6 from the backend host's egress."""
        self._sync_context(network_context_id)
        now = time.time()
        if not force_refresh and self._public_ip_cache and (now - self._public_ip_cached_at) < _PUBLIC_IP_TTL_SEC:
            return {**self._public_ip_cache, "cached": True}

        v4_endpoints = [
            ("ipify", "https://api.ipify.org?format=json"),
            ("aws_checkip", "https://checkip.amazonaws.com"),
            ("ifconfig_co", "https://ifconfig.co/ip"),
        ]
        v6_endpoint = ("ipify64", "https://api64.ipify.org?format=json")

        async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
            tasks = [self._fetch_ip_from(client, name, url) for name, url in v4_endpoints]
            tasks.append(self._fetch_ip_from(client, v6_endpoint[0], v6_endpoint[1]))
            results = await asyncio.gather(*tasks)

        v4_hits: dict[str, str] = {}
        ipv6: str | None = None
        providers_checked: list[str] = []
        for name, ip in results:
            providers_checked.append(name)
            if not ip:
                continue
            try:
                addr = ipaddress.ip_address(ip)
                if addr.version == 4 and name != "ipify64":
                    v4_hits[name] = ip
                elif addr.version == 6:
                    ipv6 = ip
            except ValueError:
                continue

        unique_v4 = list(dict.fromkeys(v4_hits.values()))
        ipv4 = unique_v4[0] if unique_v4 else None
        if len(unique_v4) > 1:
            # Pick majority if 2+ agree
            counts = {ip: list(v4_hits.values()).count(ip) for ip in unique_v4}
            ipv4 = max(unique_v4, key=lambda x: counts[x])
            agreement = "conflict"
        elif len(v4_hits) >= 2:
            agreement = "confirmed"
        elif len(v4_hits) == 1 or ipv6:
            agreement = "single_provider"
        else:
            agreement = "unavailable"

        primary_ip = ipv4 or ipv6
        if not primary_ip:
            return {
                "success": False,
                "ip": None,
                "ipv4": None,
                "ipv6": None,
                "providers_checked": providers_checked,
                "agreement": "unavailable",
                "measurement_origin": "backend_host",
                "network_context_id": network_context_id,
                "measured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "message": "Unable to discover public IP address (Internet unreachable).",
            }

        source_name = next((k for k, v in v4_hits.items() if v == ipv4), "ipify64")
        res_obj = {
            "success": True,
            "ip": primary_ip,
            "ipv4": ipv4,
            "ipv6": ipv6,
            "source": source_name,
            "providers_checked": [k for k in v4_hits] + (["ipify64"] if ipv6 else []),
            "agreement": agreement,
            "measurement_origin": "backend_host",
            "network_context_id": network_context_id,
            "measured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "cached": False,
        }
        self._public_ip_cache = res_obj
        self._public_ip_cached_at = now
        return res_obj

    async def lookup_isp_asn(
        self,
        ip: str,
        force_refresh: bool = False,
        network_context_id: str | None = None,
    ) -> IspAsnInfo:
        """Retrieves ISP, ASN, prefix, and reverse DNS for any IPv4 or IPv6."""
        self._sync_context(network_context_id)
        ip = ip.strip()
        try:
            ip_obj = ipaddress.ip_address(ip)
            clean_ip = str(ip_obj)
        except ValueError:
            return IspAsnInfo(
                ip=ip,
                asn="INVALID",
                asn_org="Invalid IP Format",
                isp="Invalid IP Format",
                organization="Invalid",
                retail_isp="Invalid IP Format",
                retail_isp_verified=False,
                rdap_registry="None",
                network_prefix="None",
                reverse_dns=None,
                bgp_announced=False,
                country="INVALID",
                measured_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            )

        now = time.time()
        if not force_refresh and clean_ip in self._cache:
            cached_at, cached_val = self._cache[clean_ip]
            if (now - cached_at) < _ISP_CACHE_TTL_SEC:
                return cached_val

        # Handle private address
        if is_private_ip(clean_ip) or ip_obj.is_private or ip_obj.is_loopback:
            rev_dns = "localhost" if clean_ip in ("127.0.0.1", "::1") else "internal.local"
            return IspAsnInfo(
                ip=clean_ip,
                asn="PRIVATE",
                asn_org="Private Subnet (RFC 1918 / Local Area Network)",
                isp="Local Gateway / Internal Network",
                organization="Private Enterprise Network",
                retail_isp="Local Gateway / Internal Network",
                retail_isp_verified=False,
                registered_org="Private Enterprise Network",
                rdap_registry="IANA Reserved",
                network_prefix="Private",
                reverse_dns=rev_dns,
                bgp_announced=False,
                country="LOCAL",
                measured_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            )

        # Reverse DNS lookup. socket.gethostbyaddr is synchronous and can
        # block the event loop for seconds (Windows resolver timeouts),
        # which also delays every other request; use the async resolver
        # with a hard 2s bound instead.
        rev_dns = None
        try:
            host, _port = await asyncio.wait_for(
                asyncio.get_running_loop().getnameinfo((clean_ip, 0), 0), timeout=2.0
            )
            rev_dns = host
        except Exception:
            logging.getLogger(__name__).debug("Reverse DNS unavailable (audited)", exc_info=True)

        asn_ipinfo: str | None = None
        org_ipinfo: str | None = None
        country: str | None = None
        providers_checked: list[str] = []

        safe_ip = urllib.parse.quote(clean_ip, safe="")

        # 1. Query ipinfo.io
        if not self._circuit_open("ipinfo"):
            try:
                async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
                    res = await client.get(f"https://ipinfo.io/{safe_ip}/json")
                    if res.status_code == 200:
                        self._record_success("ipinfo")
                        providers_checked.append("ipinfo.io")
                        data = res.json()
                        org_str = data.get("org", "")
                        if org_str:
                            parts = org_str.split(" ", 1)
                            if parts[0].upper().startswith("AS"):
                                asn_ipinfo = parts[0].upper()
                                org_ipinfo = parts[1] if len(parts) > 1 else asn_ipinfo
                            else:
                                org_ipinfo = org_str
                        country = data.get("country")
                        if not rev_dns and data.get("hostname"):
                            rev_dns = data.get("hostname")
                    else:
                        self._record_failure("ipinfo")
            except Exception as e:
                self._record_failure("ipinfo")
                logger.debug(f"ipinfo ASN lookup failed for {safe_log_text(clean_ip)}: {safe_log_text(e)}")

        # 2. Query RIPEstat BGP Prefix Overview
        asn_ripe: str | None = None
        org_ripe: str | None = None
        network_prefix = None
        bgp_announced = True
        if not self._circuit_open("ripestat"):
            try:
                async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
                    res = await client.get("https://stat.ripe.net/data/prefix-overview/data.json", params={"resource": clean_ip})
                    if res.status_code == 200:
                        self._record_success("ripestat")
                        providers_checked.append("RIPEstat")
                        rdata = res.json().get("data", {})
                        asns = rdata.get("asns", [])
                        if asns:
                            asn_ripe = f"AS{asns[0].get('asn')}"
                            org_ripe = asns[0].get("holder")
                        block = rdata.get("block", {})
                        if block:
                            network_prefix = block.get("resource")
                    else:
                        self._record_failure("ripestat")
            except Exception as e:
                self._record_failure("ripestat")
                logger.debug(f"RIPEstat query failed: {safe_log_text(e)}")

        # 3. Authoritative RDAP lookup (rdap.org redirects to APNIC/RIPE/ARIN/LACNIC/AFRINIC)
        rdap_reg = "ARIN/RIPE/APNIC"
        rdap_name: str | None = None
        if not self._circuit_open("rdap"):
            try:
                async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as client:
                    res = await client.get(f"https://rdap.org/ip/{safe_ip}")
                    if res.status_code == 200:
                        self._record_success("rdap")
                        providers_checked.append("RDAP")
                        rdap_data = res.json()
                        rdap_reg = rdap_data.get("port43") or rdap_reg
                        rdap_name = rdap_data.get("name")
                        if not country and rdap_data.get("country"):
                            country = rdap_data.get("country")
                    else:
                        self._record_failure("rdap")
            except Exception:
                self._record_failure("rdap")
                logging.getLogger(__name__).debug("RDAP lookup unavailable", exc_info=True)

        asn = asn_ipinfo or asn_ripe
        asn_org = org_ipinfo or org_ripe
        isp = asn_org or rdap_name
        org = asn_org or rdap_name

        if asn_ipinfo and asn_ripe:
            agreement = "confirmed" if asn_ipinfo == asn_ripe else "conflict"
        elif asn or rdap_name:
            agreement = "single_provider"
        else:
            agreement = "unverified"

        retail_verified = agreement in ("confirmed", "single_provider") and bool(isp)
        retail_isp = isp if retail_verified else "Retail ISP unverified"
        vpn_keywords = ("vpn", "mullvad", "nordvpn", "proton", "expressvpn", "surfshark", "wireguard", "tor exit")
        is_vpn_proxy = any(k in (isp or "").lower() for k in vpn_keywords)

        result_obj = IspAsnInfo(
            ip=clean_ip,
            asn=asn or "AS-UNKNOWN",
            asn_org=asn_org or isp or "Autonomous System Unknown",
            isp=isp or "Retail ISP unverified",
            organization=org or "Public Network",
            retail_isp=retail_isp,
            retail_isp_verified=retail_verified,
            registered_org=org or rdap_name,
            origin_asn=asn_ripe or asn_ipinfo,
            upstream_transit=[],
            egress_provider=isp,
            is_vpn_or_proxy=is_vpn_proxy,
            providers_checked=providers_checked,
            provider_agreement=agreement,
            measurement_origin="backend_host",
            measured_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            rdap_registry=rdap_reg,
            network_prefix=network_prefix or f"{clean_ip}/24",
            reverse_dns=rev_dns,
            bgp_announced=bgp_announced,
            country=country or "GLOBAL",
        )
        self._cache[clean_ip] = (now, result_obj)
        return result_obj

    async def get_bgp_prefix_info(self, prefix_or_ip: str) -> BgpPrefixInfo:
        """Retrieves BGP prefix announcements, Origin ASN, and AS Path using RIPEstat."""
        import ipaddress
        import urllib.parse

        target = prefix_or_ip.strip()
        try:
            if "/" in target:
                net = ipaddress.ip_network(target, strict=False)
                clean_target = str(net)
            else:
                addr = ipaddress.ip_address(target)
                clean_target = str(addr)
        except ValueError:
            clean_target = urllib.parse.quote(target, safe="")

        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                res = await client.get("https://stat.ripe.net/data/routing-status/data.json", params={"resource": clean_target})
                if res.status_code == 200:
                    data = res.json().get("data", {})
                    origins = data.get("origins") or []
                    origin_val = origins[0].get("origin") if origins and isinstance(origins[0], dict) else data.get("origin_asn")
                    origin_asn = f"AS{origin_val}" if origin_val else "AS-UNKNOWN"
                    prefix = data.get("resource", clean_target)

                    # Get AS path data
                    path_res = await client.get("https://stat.ripe.net/data/looking-glass/data.json", params={"resource": clean_target})
                    as_path = []
                    if path_res.status_code == 200:
                        rdata = path_res.json().get("data", {})
                        rts = rdata.get("rrcs", [])
                        if rts and "peers" in rts[0] and rts[0]["peers"]:
                            as_path = [str(x) for x in rts[0]["peers"][0].get("as_path", "").split()]
                    if origin_asn == "AS-UNKNOWN" and as_path:
                        origin_asn = f"AS{as_path[-1]}" if not str(as_path[-1]).startswith("AS") else str(as_path[-1])

                    return BgpPrefixInfo(
                        prefix=prefix,
                        origin_asn=origin_asn,
                        asn_name=f"Origin {origin_asn}",
                        as_path=as_path if as_path else [origin_asn],
                        registry="RIPEstat / Global BGP Table",
                        is_valid=True
                    )
        except Exception as e:
            logger.error(f"BGP lookup failed: {safe_log_text(e)}")

        return BgpPrefixInfo(
            prefix=target,
            origin_asn="AS-UNKNOWN",
            asn_name="Unannounced / Private",
            as_path=[],
            registry="Local",
            is_valid=False
        )


infra_engine = InternetInfrastructureEngine()
