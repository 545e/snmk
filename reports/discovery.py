"""Presentation of saved discovery observations for one assessment."""

from dataclasses import dataclass
from ipaddress import ip_address
import re
from urllib.parse import unquote, urlsplit

from core.app_security import redact_sensitive_evidence
from core.models import ReconResult

MISSING = "Not recorded"
NOTE = (
    "Counts refer to saved observations. Repeated responses may appear more than once. "
    "Discovery alone does not establish a vulnerability or affect the posture score."
)


@dataclass(frozen=True)
class DiscoveryTable:
    title: str
    headers: tuple[str, ...]
    rows: list[tuple[str, ...]]


def _identifier(value: object) -> str:
    """Only display names, never credentials, payloads or arbitrary metadata."""
    if isinstance(value, str) and re.fullmatch(r"[\w.*-]{1,253}", value):
        return value
    return MISSING


def _http(row: dict) -> str:
    for key in ("status", "status_code", "http_status"):
        code = str(row.get(key, "")).strip()
        if re.fullmatch("[1-5][0-9]{2}", code):
            return code
    return "-"


def _size(row: dict) -> str:
    size = str(row.get("content_length", row.get("length", "")))
    return size if re.fullmatch("[0-9]{1,18}", size) else "-"


def _path(row: dict) -> str:
    value = row.get("path") or row.get("url") or row.get("endpoint")
    if not isinstance(value, str):
        return MISSING
    try:
        parts = urlsplit(value)
    except ValueError:
        return MISSING
    if parts.scheme and parts.scheme.lower() not in {"http", "https"}:
        return MISSING
    # Never print URL userinfo, query values, fragments or matrix parameters.
    path = parts.path or ("/" if parts.netloc else "")
    path = "/".join(segment.partition(";")[0] for segment in path.split("/"))
    decoded = unquote(path)
    if not path or not decoded.isprintable() or any(c in decoded for c in "=?#;@\\"):
        return "[withheld]"
    if re.search(r"(?i)/(?:token|api[-_]?key|password|secret|session|reset)/|[\w-]{32,}", decoded):
        return "[withheld]"
    label = redact_sensitive_evidence(path) or MISSING
    return label if len(label) <= 320 else label[:317] + "..."


def report_url(value: str) -> str:
    """Preserve a report's origin and path without including URL credentials."""
    if not isinstance(value, str) or not value:
        return MISSING
    try:
        parts = urlsplit(value)
    except ValueError:
        return "[withheld]"
    if parts.scheme in ("http", "https") and parts.hostname:
        origin = parts.netloc.rsplit("@", 1)[-1]
        return f"{parts.scheme}://{origin}" + (_path({"path": parts.path}) if parts.path else "")
    return _path({"path": value})


def _subdomain(row: dict) -> tuple[str, ...]:
    name = _identifier(row.get("subdomain") or row.get("hostname") or row.get("name"))
    dns = MISSING
    if isinstance(row.get("dns_confirmed"), bool):
        dns = "Confirmed" if row["dns_confirmed"] else "Unconfirmed"
    try:
        address = str(ip_address(str(row.get("ip") or row.get("ip_address") or "")))
        if "%" in address:
            address = MISSING
    except ValueError:
        address = MISSING
    return name, address, dns, _http(row)


def discovery_tables(recon: ReconResult | None) -> list[DiscoveryTable]:
    if recon is None:
        return []
    return [
        DiscoveryTable("Subdomains", ("Hostname", "Primary IP", "DNS", "HTTP"),
                       [_subdomain(row) for row in recon.subdomains]),
        DiscoveryTable("Path fuzzing", ("Path", "HTTP", "Bytes"),
                       [(_path(row), _http(row), _size(row)) for row in recon.fuzzing_results]),
        DiscoveryTable("Parameter fuzzing", ("Path", "Parameter name", "HTTP", "Bytes"),
                       [(_path(row), _identifier(row.get("parameter") or row.get("param")),
                         _http(row), _size(row)) for row in recon.fuzzed_parameters]),
    ]


def discovery_summary(tables: list[DiscoveryTable]) -> str:
    if not tables:
        return "No discovery snapshot was saved for this assessment. Coverage is unknown."
    counts = "   |   ".join(f"{table.title}: {len(table.rows)}" for table in tables)
    return f"{counts}. A zero count means no records were saved for that category."
