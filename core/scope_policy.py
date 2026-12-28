"""
SWA AI — Scope Policy & SSRF Protection Engine
Validates target inputs (IPv4, IPv6, FQDNs), enforces authorized allowlists,
guards against SSRF / cloud metadata access, and protects against DNS rebinding.
"""

import logging
import ipaddress
import json
import os
import re
import socket
from collections import OrderedDict
from urllib.parse import urlparse
from typing import List, Optional, Tuple, Set
from pydantic import BaseModel
from core.error_sanitizer import safe_error

DEFAULT_ALLOWED_LAB_TARGETS = [
    "127.0.0.1",
    "localhost",
    "0.0.0.0",  # nosec B104 - literal hostname entry in a set
    "::1",
    "0a2f008804b73639822f564400da00ed.web-security-academy.net"
]

# Host names that identify a local lab target.  Membership is tested against
# the *parsed hostname* only - never against the raw target string - so that a
# remote URL containing "localhost" cannot be mistaken for a lab host.
_LAB_HOST_NAMES = frozenset({
    "127.0.0.1",
    "localhost",
    "0.0.0.0",  # nosec B104 - literal hostname entry in a set
    "::1",
    "::",
})

CLOUD_METADATA_IPS = [
    "169.254.169.254", # AWS, GCP, Azure, OpenStack IMDS
    "169.254.170.2",   # AWS ECS metadata
    "fd00:ec2::254"    # AWS IPv6 IMDS
]

class ScopeValidationResult(BaseModel):
    is_allowed: bool
    target: str
    hostname: str
    resolved_ip: Optional[str] = None
    is_lab_target: bool = False
    reason: str
    error_code: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.is_allowed

class ScopePolicy:
    # Maximum number of dynamically (session-scoped) authorized hostnames kept
    # in memory.  The set used to grow without limit for the lifetime of the
    # process, and every validation swept the whole set.
    MAX_SESSION_DOMAINS = 256

    def __init__(self, targets_config_path: Optional[str] = None, allow_lab_mode: bool = False):
        self.config_path = targets_config_path or os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "config", "targets.json"
        )
        env_lab = os.environ.get("SWA_LAB_MODE", "").strip().lower() in ("1", "true", "yes", "on")
        self.allow_lab_mode = allow_lab_mode or env_lab
        self.allowed_domains: Set[str] = set()
        self.allowed_ips: Set[str] = set()
        # Session-scoped (not persisted) authorizations, kept in insertion
        # order so the oldest entry can be evicted when the cap is reached.
        self._session_domains: "OrderedDict[str, None]" = OrderedDict()
        self._last_mtime: float = 0.0
        self._load_config()

    def _load_config(self):
        """Loads configured target allowlist from targets.json if available."""
        if os.path.isfile(self.config_path):
            try:
                mtime = os.path.getmtime(self.config_path)
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        new_domains = set()
                        for item in data:
                            if isinstance(item, dict) and item.get("enabled", True):
                                domain = item.get("domain") or item.get("target")
                                if domain:
                                    clean = self._normalize_hostname(domain)
                                    new_domains.add(clean)
                        self.allowed_domains = new_domains
                self._last_mtime = mtime
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

    def check_reload(self):
        """Reloads targets.json if the file was modified on disk."""
        try:
            if os.path.isfile(self.config_path):
                mtime = os.path.getmtime(self.config_path)
                if mtime != self._last_mtime:
                    self._load_config()
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

    def _matches_allowlist(self, hostname: str) -> bool:
        """
        True when *hostname* is covered by the allowlist.

        Both the configured (persisted) allowlist and the session-scoped
        authorizations are consulted.  The configured set is small and
        stable, so the suffix sweep over it is cheap; the session set is
        bounded (see ``MAX_SESSION_DOMAINS``) so the same sweep over it is
        bounded too.
        """
        if hostname in self.allowed_domains:
            return True
        if hostname in self._session_domains:
            return True
        for domain in self.allowed_domains:
            if hostname.endswith(f".{domain}"):
                return True
        for domain in self._session_domains:
            if hostname.endswith(f".{domain}"):
                return True
        return False

    def _add_session_domain(self, hostname: str) -> None:
        """
        Records a session-scoped authorization for *hostname*.

        The session set is capped; when it is full the oldest entry is
        evicted.  An unbounded set would grow for the lifetime of the
        process and slow down every subsequent validation.
        """
        self._session_domains.pop(hostname, None)
        self._session_domains[hostname] = None
        while len(self._session_domains) > self.MAX_SESSION_DOMAINS:
            self._session_domains.popitem(last=False)

    def add_target(self, domain: str, description: str = "Authorized target domain", profile: str = "standard") -> bool:
        """Dynamically authorizes a domain and persists it to targets.json."""
        clean = self._normalize_hostname(domain)
        if not clean:
            return False
        self.allowed_domains.add(clean)
        try:
            records = []
            if os.path.isfile(self.config_path):
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        records = data
            exists = any(r.get("domain") == clean for r in records if isinstance(r, dict))
            if not exists:
                records.append({
                    "domain": clean,
                    "profile": profile,
                    "enabled": True,
                    "description": description
                })
                with open(self.config_path, "w", encoding="utf-8") as f:
                    json.dump(records, f, indent=2)
                self._last_mtime = os.path.getmtime(self.config_path)
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
        return True

    def _normalize_hostname(self, target: str) -> str:
        t = target.strip().lower()
        try:
            ip = ipaddress.ip_address(t)
            return str(ip)
        except ValueError:
            logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

        if "://" in t:
            parsed = urlparse(t)
            t = parsed.hostname or t
        elif t.startswith("//"):
            parsed = urlparse(t)
            t = parsed.hostname or t
        else:
            if t.startswith("[") and "]" in t:
                end_bracket = t.find("]")
                t = t[1:end_bracket]
            elif ":" in t and t.count(":") == 1:
                t = t.split(":")[0]
            else:
                parsed = urlparse("//" + t)
                if parsed.hostname:
                    t = parsed.hostname
        return t.strip().rstrip(".")

    def is_ip_address(self, host: str) -> bool:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def is_lab_target(self, target: str) -> bool:
        """Return True when ``target`` resolves to a local lab host.

        The decision is made on the *parsed hostname* only.  A substring test
        such as ``"localhost" in target`` is trivially spoofed by a remote
        URL (``https://evil.example/?ref=http://localhost``) and would
        therefore bypass the human-approval gate that protects active
        exploitation steps.
        """
        try:
            host = self._normalize_hostname(target)
        except Exception:
            return False
        if not host:
            return False
        if host in _LAB_HOST_NAMES or host in _LAB_HOST_SET:
            return True
        if (
            host.endswith(".localhost")
            or host.endswith(".local")
            or host.endswith(".internal")
            or host.endswith(".lan")
            or host.endswith(".lab")
        ):
            return True
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_link_local or host in _CLOUD_METADATA_IP_SET or host == "169.254.169.254":
                return False
            is_rfc1918 = any(ip in net for net in [
                ipaddress.ip_network("10.0.0.0/8"),
                ipaddress.ip_network("172.16.0.0/12"),
                ipaddress.ip_network("192.168.0.0/16")
            ])
            return ip.is_loopback or is_rfc1918
        except ValueError:
            return False

    def is_lab_authorized(self, target: str) -> bool:
        """Checks whether the target is an authorized lab target under active policy."""
        if not self.is_lab_target(target):
            return False
        clean_h = self._normalize_hostname(target)
        return (
            self.allow_lab_mode
            or clean_h in self.allowed_domains
            or clean_h in self._session_domains
            or self._matches_allowlist(clean_h)
            or self.is_ip_address(clean_h)
        )

    def is_private_or_restricted(self, ip_str: str) -> Tuple[bool, str]:
        """Checks whether an IP address belongs to loopback, RFC1918, link-local, or cloud metadata."""
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            mapped = getattr(ip_obj, "ipv4_mapped", None)
            if mapped:
                is_restr, reason = self.is_private_or_restricted(str(mapped))
                if is_restr:
                    return True, f"IPv4-mapped restricted address ({reason})"

            if ip_str in _CLOUD_METADATA_IP_SET or str(ip_obj) in _CLOUD_METADATA_IP_SET:
                return True, "Cloud Metadata Service (IMDS) blocked"
            if ip_obj.is_loopback:
                return True, "Loopback address (127.0.0.0/8 or ::1)"
            if ip_obj.is_link_local:
                return True, "Link-local address (169.254.0.0/16 or fe80::/10)"
            if ip_obj.is_private:
                return True, "Private internal network (RFC 1918)"
            if ip_obj.is_multicast:
                return True, "Multicast address range"
            if ip_obj.is_reserved or ip_obj.is_unspecified:
                return True, "Reserved or Unspecified IP space"
            return False, "Public IP"
        except ValueError:
            return False, "Invalid IP string"

    def validate_target(self, target_input: str, explicit_lab_authorization: bool = False, lab_mode: Optional[bool] = None, auto_authorize: bool = True, resolved_ips: Optional[List[str]] = None) -> ScopeValidationResult:
        if lab_mode is not None:
            explicit_lab_authorization = lab_mode
        """
        Validates target authorization and guards against SSRF / unauthorized scope expansion.
        """
        self.check_reload()
        clean_target = target_input.strip()
        if not clean_target:
            return ScopeValidationResult(
                is_allowed=False,
                target=clean_target,
                hostname="",
                reason="Target input is empty.",
                error_code="EMPTY_TARGET"
            )

        # Protocol validation: reject dangerous schemes
        if "://" in clean_target:
            scheme = clean_target.split("://")[0].lower()
            if scheme not in ["http", "https"]:
                return ScopeValidationResult(
                    is_allowed=False,
                    target=clean_target,
                    hostname="",
                    reason=f"Dangerous or unsupported protocol scheme '{scheme}://'. Only HTTP and HTTPS are permitted.",
                    error_code="INVALID_SCHEME"
                )

        hostname = self._normalize_hostname(clean_target)

        # Domain syntax validation
        if not self.is_ip_address(hostname):
            # Check domain name format
            if not re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$", hostname):
                return ScopeValidationResult(
                    is_allowed=False,
                    target=clean_target,
                    hostname=hostname,
                    reason=f"Malformed domain name syntax: '{hostname}'",
                    error_code="INVALID_DOMAIN_SYNTAX"
                )

        # Check for designated Lab Targets (DVWA, PortSwigger, local testbeds, RFC 1918)
        is_loopback = False
        is_private_ip = False
        if self.is_ip_address(hostname):
            try:
                ip_obj = ipaddress.ip_address(hostname)
                is_loopback = ip_obj.is_loopback or hostname == "0.0.0.0"  # nosec B104 - hostname comparison, not a bind address
                is_private_ip = ip_obj.is_private
            except ValueError:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

        is_lab = (
            hostname in _LAB_HOST_SET
            or is_loopback
            or is_private_ip
            or hostname.endswith(".localhost")
            or hostname.endswith(".local")
            or hostname.endswith(".internal")
            or hostname.endswith(".lan")
            or hostname.endswith(".lab")
            or any(hostname.endswith(sfx) for sfx in _LAB_HOST_SUFFIXES)
        )

        # Check explicit lab authorization
        lab_authorized = explicit_lab_authorization or self.allow_lab_mode

        # DNS Resolution & Rebinding Check (Evaluate all returned IPs)
        #
        # ``resolved_ips`` may be supplied by a caller that already resolved
        # this hostname during the same validation (see validate_tool_target).
        # Re-using those addresses avoids a second DNS round-trip -- and,
        # more importantly, avoids the window in which a second, different
        # answer could be returned for the same name.
        #
        # An empty list means "not resolved yet", not "resolved to nothing":
        # the name may simply have failed to resolve, and that must still
        # surface as a DNS failure rather than silently passing.
        if resolved_ips:
            resolved_ips = list(resolved_ips)
        else:
            resolved_ips = []
            try:
                addr_info = socket.getaddrinfo(hostname, None)
                for item in addr_info:
                    ip_cand = item[4][0]
                    if ip_cand not in resolved_ips:
                        resolved_ips.append(ip_cand)
            except Exception as e:
                return ScopeValidationResult(
                    is_allowed=False,
                    target=clean_target,
                    hostname=hostname,
                    reason=safe_error(f"Failed to resolve DNS for target '{hostname}'.", e),
                    error_code="DNS_RESOLUTION_FAILURE"
                )

        # SSRF & Private IP Inspection across all resolved IPs
        for ip in resolved_ips:
            is_restricted, restriction_reason = self.is_private_or_restricted(ip)
            if is_restricted:
                # Cloud Metadata (IMDS) must ALWAYS be blocked, even in lab mode
                is_cloud_metadata = (ip in _CLOUD_METADATA_IP_SET) or ("Metadata" in restriction_reason)
                is_lab_eligible = (
                    is_lab
                    or restriction_reason in (
                        "Private internal network (RFC 1918)",
                        "Loopback address (127.0.0.0/8 or ::1)",
                    )
                )
                if not is_cloud_metadata and is_lab_eligible and lab_authorized:
                    return ScopeValidationResult(
                        is_allowed=True,
                        target=clean_target,
                        hostname=hostname,
                        resolved_ip=ip,
                        is_lab_target=True,
                        reason=f"Target permitted under Authorized Lab Mode ({restriction_reason})."
                    )
                else:
                    return ScopeValidationResult(
                        is_allowed=False,
                        target=clean_target,
                        hostname=hostname,
                        resolved_ip=ip,
                        is_lab_target=is_lab,
                        reason=f"SSRF Protection: Target resolves to restricted address: {ip} ({restriction_reason}). Enable Lab Mode for authorized local testing.",
                        error_code="SSRF_RESTRICTED_IP"
                    )
        resolved_ip = resolved_ips[0] if resolved_ips else None

        # Allowlist Enforcement (if allowlist configured)
        if self.allowed_domains or self._session_domains:
            domain_matched = self._matches_allowlist(hostname)
            if not domain_matched and not (is_lab and lab_authorized):
                if auto_authorize and not _allowlist_enforced():
                    # Session-scoped authorization only — do NOT persist the
                    # hostname into targets.json (that would silently defeat
                    # the allowlist). Set SWA_ENFORCE_ALLOWLIST=1 to disable
                    # dynamic authorization entirely.
                    self._add_session_domain(hostname)
                    return ScopeValidationResult(
                        is_allowed=True,
                        target=clean_target,
                        hostname=hostname,
                        resolved_ip=resolved_ip,
                        is_lab_target=is_lab,
                        reason=f"Target '{hostname}' validated and dynamically authorized for this session (not persisted to allowlist)."
                    )
                return ScopeValidationResult(
                    is_allowed=False,
                    target=clean_target,
                    hostname=hostname,
                    resolved_ip=resolved_ip,
                    reason=f"Target '{hostname}' is not listed in configured scope allowlist.",
                    error_code="OUT_OF_SCOPE"
                )

        # Target approved
        return ScopeValidationResult(
            is_allowed=True,
            target=clean_target,
            hostname=hostname,
            resolved_ip=resolved_ip,
            is_lab_target=is_lab,
            reason=f"Target '{hostname}' validated and authorized for assessment (Resolved IP: {resolved_ip})."
        )

    def evaluate_scope_status(self, target_input: str) -> dict:
        """Read-only, non-blocking policy evaluation for dashboard/API status.

        Separates target selection, allowlist match, explicit exclusions,
        and authorization confirmation without auto-authorizing or doing DNS I/O.
        """
        self.check_reload()
        clean_target = (target_input or "").strip()
        if not clean_target:
            return {
                "target_selected": False,
                "target": "",
                "hostname": "",
                "scope_matched": False,
                "authorization_confirmed": False,
                "excluded": False,
                "is_lab_target": False,
                "error_code": "EMPTY_TARGET",
                "reason": "Select a target",
            }

        if "://" in clean_target:
            scheme = clean_target.split("://", 1)[0].lower()
            if scheme not in ("http", "https"):
                return {
                    "target_selected": True,
                    "target": clean_target,
                    "hostname": "",
                    "scope_matched": False,
                    "authorization_confirmed": False,
                    "excluded": True,
                    "is_lab_target": False,
                    "error_code": "INVALID_SCHEME",
                    "reason": f"Unsupported scheme '{scheme}://'. Only HTTP and HTTPS are permitted.",
                }

        hostname = self._normalize_hostname(clean_target)
        if not hostname:
            return {
                "target_selected": True,
                "target": clean_target,
                "hostname": "",
                "scope_matched": False,
                "authorization_confirmed": False,
                "excluded": True,
                "is_lab_target": False,
                "error_code": "INVALID_DOMAIN_SYNTAX",
                "reason": "Target hostname could not be parsed.",
            }

        if not self.is_ip_address(hostname):
            try:
                hostname = hostname.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return {
                    "target_selected": True,
                    "target": clean_target,
                    "hostname": hostname,
                    "scope_matched": False,
                    "authorization_confirmed": False,
                    "excluded": True,
                    "is_lab_target": False,
                    "error_code": "INVALID_DOMAIN_SYNTAX",
                    "reason": f"Malformed domain name syntax: '{hostname}'",
                }
            if not re.match(
                r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$",
                hostname,
            ):
                return {
                    "target_selected": True,
                    "target": clean_target,
                    "hostname": hostname,
                    "scope_matched": False,
                    "authorization_confirmed": False,
                    "excluded": True,
                    "is_lab_target": False,
                    "error_code": "INVALID_DOMAIN_SYNTAX",
                    "reason": f"Malformed domain name syntax: '{hostname}'",
                }

        is_lab = self.is_lab_target(hostname)
        if self.is_ip_address(hostname):
            is_restricted, restriction_reason = self.is_private_or_restricted(hostname)
            if is_restricted:
                is_cloud_metadata = (hostname in _CLOUD_METADATA_IP_SET) or ("Metadata" in restriction_reason)
                if is_cloud_metadata or not (is_lab and self.allow_lab_mode):
                    return {
                        "target_selected": True,
                        "target": clean_target,
                        "hostname": hostname,
                        "scope_matched": False,
                        "authorization_confirmed": False,
                        "excluded": True,
                        "is_lab_target": is_lab,
                        "error_code": "RESTRICTED_IP",
                        "reason": f"Excluded target: {restriction_reason}",
                    }

        matched = self._matches_allowlist(hostname)
        lab_authorized = bool(is_lab and self.allow_lab_mode)
        authorized = matched or lab_authorized
        if authorized:
            reason = (
                "Lab target matches global lab policy"
                if (lab_authorized and not matched)
                else "Domain matches allowlist"
            )
            error_code = None
        else:
            reason = (
                "Lab target · Global lab mode disabled and not in allowlist"
                if is_lab
                else "No domain match"
            )
            error_code = "OUT_OF_SCOPE"

        return {
            "target_selected": True,
            "target": clean_target,
            "hostname": hostname,
            "scope_matched": matched,
            "authorization_confirmed": authorized,
            "excluded": False,
            "is_lab_target": is_lab,
            "error_code": error_code,
            "reason": reason,
        }

# Global singleton scope policy
scope_policy = ScopePolicy()


# --- Tool-Execution Layer Scope Enforcement ---
class ScopeViolation(Exception):
    """Raised when a tool invocation targets an unauthorised or SSRF-unsafe host."""
    def __init__(self, result: "ScopeValidationResult"):
        super().__init__(result.reason)
        self.result = result


def _allowlist_enforced() -> bool:
    """True when SWA_ENFORCE_ALLOWLIST=1/true/yes/on — dynamic authorization is disabled."""
    return os.getenv("SWA_ENFORCE_ALLOWLIST", "0").strip().lower() in ("1", "true", "yes", "on")


# Enforcement modes:
#   "strict"  - every tool target must be allowlisted or an authorised lab target.
#   "passive" - intrusive tools require authorisation; passive read-only lookups
#               only have to clear the SSRF / restricted-address guard.
#   "off"     - legacy behaviour: SSRF guard only (NOT recommended).
SWA_TOOL_SCOPE_ENFORCEMENT = os.getenv("SWA_TOOL_SCOPE_ENFORCEMENT", "passive").strip().lower()

# Tools that actively touch the target (ports, fuzzing, crawling, templated
# exploits). These are gated strictly because they generate real traffic.
INTRUSIVE_TOOL_IDS = {
    "ports", "probe", "subdomains", "amass", "js-scan", "waf-check",
    "dependency-check", "scan-file", "fuzz",
}


def _resolve_addresses(hostname: str) -> List[str]:
    """
    Resolves *hostname* to the list of IP addresses it maps to.

    Returns an empty list when the name does not resolve.  Every returned
    address is checked by the callers: a name that maps to *any* restricted
    address is refused, not just the one that happened to be returned first.
    """
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    except OSError:
        return []

    addresses: List[str] = []
    for info in infos:
        try:
            address = info[4][0]
        except (IndexError, TypeError):
            continue
        if address and address not in addresses:
            addresses.append(address)
    return addresses


def _restricted_reason(
    hostname: str,
    resolved: Optional[List[str]] = None,
) -> Optional[str]:
    """Return a reason string when *hostname* resolves to a restricted address.

    Every address the name resolves to is inspected, not just the first one.
    A DNS response that mixes a public address with a private one must still
    be refused, otherwise the ordering of the resolver's answer would decide
    whether the SSRF guard fires.

    ``resolved`` may carry addresses that the caller has already looked up,
    so that a hostname is not resolved twice within one validation.
    """
    if not hostname:
        return "Empty target."
    candidate = hostname.strip().lower()
    if candidate in {"localhost", "localhost.localdomain"}:
        return "Loopback hostnames are restricted for this operation."
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        addresses = list(resolved) if resolved is not None else _resolve_addresses(candidate)
        if not addresses:
            return None  # Unresolvable; let the caller surface the DNS failure.
        for address in addresses:
            blocked, reason = scope_policy.is_private_or_restricted(address)
            if blocked:
                return f"{reason} ({address})"
        return None

    blocked, reason = scope_policy.is_private_or_restricted(candidate)
    return reason if blocked else None


def _is_builtin_lab_host(hostname: str) -> bool:
    """True when *hostname* is one of the pre-authorised local lab targets."""
    clean = (hostname or "").strip().lower()
    if not clean:
        return False
    if clean in _LAB_HOST_SET:
        return True
    try:
        ip = ipaddress.ip_address(clean)
        if ip.is_link_local or clean in _CLOUD_METADATA_IP_SET or clean == "169.254.169.254":
            return False
        is_rfc1918 = any(ip in net for net in [
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16")
        ])
        if ip.is_loopback or is_rfc1918:
            return True
    except ValueError:
        logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
    return (
        clean.endswith(".localhost")
        or clean.endswith(".local")
        or clean.endswith(".internal")
        or clean.endswith(".lan")
        or clean.endswith(".lab")
        or any(clean.endswith(sfx) for sfx in _LAB_HOST_SUFFIXES)
    )


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# --- derived lookup tables -------------------------------------------
# These were rebuilt on every validation call: a set comprehension plus
# one ``ipaddress.ip_address()`` parse per list element, per call.  They
# are constants, so they are computed once at import time.
_LAB_HOST_SET = frozenset(h.lower() for h in DEFAULT_ALLOWED_LAB_TARGETS)
_LAB_HOST_SUFFIXES = tuple(
    "." + h.lower() for h in DEFAULT_ALLOWED_LAB_TARGETS
    if not _looks_like_ip(h)
)
_CLOUD_METADATA_IP_SET = frozenset(CLOUD_METADATA_IPS)


def validate_tool_target(target: str, *, tool_id: str) -> ScopeValidationResult:
    """
    Scope gate for ad-hoc security-tool endpoints and tool adapters.

    Every call must clear the SSRF / restricted-address guard and pass basic
    input validation. Intrusive tools additionally require the target to be
    explicitly authorised (allowlist entry or a pre-authorised lab target)
    unless enforcement is relaxed via SWA_TOOL_SCOPE_ENFORCEMENT.
    """
    clean = (target or "").strip()
    if not clean:
        return ScopeValidationResult(
            is_allowed=False, target="", hostname="",
            reason="Target is required.", error_code="EMPTY_TARGET",
        )

    probe_host = scope_policy._normalize_hostname(clean)
    is_builtin_lab = _is_builtin_lab_host(probe_host)

    # 1. Scheme validation for URL-shaped inputs (rejects file://, gopher://, ftp://).
    if "://" in clean:
        scheme = clean.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            return ScopeValidationResult(
                is_allowed=False, target=clean, hostname=probe_host,
                reason=f"Unsupported protocol scheme '{scheme}://'. Only HTTP and HTTPS are permitted.",
                error_code="INVALID_SCHEME",
            )

    # 2. Basic hostname syntax validation (catches shell metacharacters and junk).
    if not is_builtin_lab and not _looks_like_ip(probe_host):
        if not _DOMAIN_RE.match(probe_host):
            return ScopeValidationResult(
                is_allowed=False, target=clean, hostname=probe_host,
                reason=f"Malformed target '{probe_host}'. Expected a valid hostname or IP address.",
                error_code="INVALID_TARGET_SYNTAX",
            )

    # 3. Unconditional SSRF / restricted-address guard. Pre-authorised lab
    #    targets (loopback, localhost, the PortSwigger academy host) are exempt.
    #
    #    The addresses resolved here are handed to validate_target() further
    #    down so the hostname is only resolved once per validation.
    pre_resolved: Optional[List[str]] = None
    if not is_builtin_lab:
        if _looks_like_ip(probe_host):
            pre_resolved = [probe_host]
        else:
            pre_resolved = _resolve_addresses(probe_host)
        restricted = _restricted_reason(probe_host, resolved=pre_resolved)
        if restricted:
            return ScopeValidationResult(
                is_allowed=False, target=clean, hostname=probe_host,
                reason=f"Target refused by SSRF guard: {restricted}",
                error_code="SSRF_BLOCKED",
            )

    # 4. Authorisation gate.
    mode = SWA_TOOL_SCOPE_ENFORCEMENT
    if mode == "off":
        return ScopeValidationResult(
            is_allowed=True, target=clean, hostname=probe_host,
            reason="Scope enforcement disabled by configuration (SSRF guard still applied).",
        )

    must_authorise = mode == "strict" or tool_id in INTRUSIVE_TOOL_IDS
    if not must_authorise:
        return ScopeValidationResult(
            is_allowed=True, target=clean, hostname=probe_host,
            reason=f"Passive tool '{tool_id}': validation and SSRF guard passed.",
        )

    result = scope_policy.validate_target(
        clean,
        explicit_lab_authorization=is_builtin_lab,
        resolved_ips=pre_resolved,
    )
    if not result.is_allowed:
        result.reason = (
            f"Target '{clean}' is outside the authorised scope for intrusive tool "
            f"'{tool_id}'. {result.reason} Add it to config/targets.json or enable "
            "lab mode to authorise it."
        )
    return result


def enforce_tool_scope(target: str, *, tool_id: str) -> str:
    """Validate *target* for *tool_id*; raise :class:`ScopeViolation` when refused."""
    result = validate_tool_target(target, tool_id=tool_id)
    if not result.is_allowed:
        raise ScopeViolation(result)
    return result.hostname or target.strip()
