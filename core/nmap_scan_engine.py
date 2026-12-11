"""
SNMK Structured Nmap Scan Engine.

Evidence-based TCP/UDP discovery with structured Nmap XML parsing.

Design guarantees
------------------
* Nmap is executed with an argument *array* (never shell interpolation).
* Full TCP discovery uses ``-p-`` (ports 1-65535), ``-Pn`` and ``-n``.
* Every discovered port is preserved with its *actual* state.  ``--open`` is
  never used, so closed / filtered / open|filtered ports remain visible.
* Service/version detection is a separate, dynamically generated second phase.
  Failure of that phase never removes an already confirmed open port.
* Raw XML is written to an evidence directory before parsing.
* Process exit codes, stderr, timeouts, partial scans and cancellation are
  reported explicitly.  Failed or partial scans are never marked complete.
* No results are fabricated: when Nmap is not installed the engine reports
  ``executed=False`` and an installation hint.
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import json
import logging
import os
import re
import shutil
import xml.etree.ElementTree as ET

from defusedxml import ElementTree as SafeET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from core.error_sanitizer import safe_error, safe_log_text

logger = logging.getLogger("snmk.nmap_scan_engine")

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EVIDENCE_DIR = REPO_ROOT / "data" / "scan_evidence"


def _write_evidence_manifest(evidence_dir: str) -> dict[str, Any] | None:
    """Writes a SHA-256 manifest of ``evidence_dir``.

    Returns ``{"path", "files"}`` on success or ``None`` when the manifest
    cannot be produced (recorded by the caller, never fatal).
    """
    try:
        from tools.evidence_manifest import build_manifest

        manifest_path = os.path.join(evidence_dir, "evidence_manifest.json")
        manifest = build_manifest(evidence_dir, exclude=[manifest_path])
        with open(manifest_path, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=2)
        return {"path": manifest_path, "files": len(manifest["files"])}
    except Exception as exc:  # noqa: BLE001 - integrity metadata is best-effort
        logging.getLogger(__name__).debug("Evidence manifest skipped: %s", safe_log_text(exc))
        return None

# Canonical states.  ``open|filtered`` and ``closed|filtered`` are *not*
# confirmed open states and are flagged accordingly.
CANONICAL_STATES = frozenset(
    {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered", "unknown"}
)
STATE_PRIORITY = {
    "open": 7,
    "open|filtered": 6,
    "unfiltered": 5,
    "closed|filtered": 4,
    "filtered": 3,
    "closed": 2,
    "unknown": 1,
}

_PORT_SPEC_RE = re.compile(r"[0-9]{1,5}(?:[,\-][0-9]{1,5})*")
_SERVICE_BATCH_SIZE = 200


def _utc_now() -> str:
    return _dt.datetime.now(_dt.UTC).isoformat()


def _safe_id(value: str | None) -> str:
    """Strip path traversal and unsafe characters from an identifier."""
    raw = (value or "adhoc").strip("._")
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", raw)[:64] or "adhoc"
    if not re.fullmatch(r"^[A-Za-z0-9_.-]+$", cleaned):
        cleaned = "adhoc"
    return cleaned


def _tag_name(tag: str) -> str:
    """Remove an XML namespace prefix from an element tag."""
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def normalize_port_spec(ports: Any) -> str:
    """Normalise a caller supplied port selection to a validated Nmap argument.

    Accepted values:
      * ``"all"`` / ``"1-65535"``  -> full TCP range (``-p-``)
      * ``"top100"``              -> Nmap fast mode (``-F``)
      * ``"top1000"``             -> Nmap default top ports
      * ``"21,22,80"`` / ``"8000-8010"`` -> validated explicit spec
      * an iterable of integers   -> comma separated validated spec
    """
    if isinstance(ports, (list, tuple, set)):
        if not ports:
            raise ValueError("Empty port list")
        normalized = sorted({int(p) for p in ports})
        ports = ",".join(str(p) for p in normalized)
    if ports is None:
        ports = "1-65535"
    text = str(ports).strip().lower()
    if text in ("all", "1-65535", "1-65535/tcp", "-", "full"):
        return "1-65535"
    if text in ("top100", "fast", "-f"):
        return "top100"
    if text in ("top1000", "default"):
        return "top1000"
    if not _PORT_SPEC_RE.fullmatch(text):
        raise ValueError(
            f"Invalid port specification {ports!r}. Use 'all', 'top100', 'top1000', "
            "or a comma-separated list of ports/ranges (1-65535)."
        )
    for part in re.split(r"[,\-]", text):
        if not 1 <= int(part) <= 65535:
            raise ValueError(f"Port out of range: {part}. Valid range is 1-65535.")
    return text


@dataclass
class NmapParseResult:
    """Structured result of one Nmap XML document."""

    ports: list[dict[str, Any]] = field(default_factory=list)
    hosts: list[dict[str, Any]] = field(default_factory=list)
    scan_info: dict[str, Any] = field(default_factory=dict)
    extraports: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duplicate_count: int = 0
    complete: bool = False

    @property
    def open_ports(self) -> list[dict[str, Any]]:
        """Only ports with direct evidence of being open (never open|filtered)."""
        return [p for p in self.ports if p.get("state") == "open"]

    def as_dict(self) -> dict[str, Any]:
        return {
            "ports": self.ports,
            "hosts": self.hosts,
            "scan_info": self.scan_info,
            "extraports": self.extraports,
            "errors": self.errors,
            "duplicate_count": self.duplicate_count,
            "complete": self.complete,
        }


def _canonical_state(raw: str | None) -> str:
    state = (raw or "unknown").strip().lower().replace(" ", "|")
    if state in CANONICAL_STATES:
        return state
    # Nmap occasionally emits "open|filtered" with different casing/spacing.
    parts = [p.strip() for p in re.split(r"[|/]", state) if p.strip()]
    if parts and all(p in ("open", "closed", "filtered", "unfiltered") for p in parts):
        return "|".join(parts)
    return "unknown"


def _confidence(conf: str | None) -> tuple[str, int]:
    try:
        value = int(conf or 0)
    except (TypeError, ValueError):
        value = 0
    label = "high" if value >= 9 else "medium" if value >= 5 else "low" if value > 0 else "unknown"
    return label, value


def _children(elem: ET.Element | None, name: str) -> list[ET.Element]:
    if elem is None:
        return []
    return [child for child in elem if _tag_name(child.tag) == name]


def _child(elem: ET.Element | None, name: str) -> ET.Element | None:
    found = _children(elem, name)
    return found[0] if found else None


def parse_nmap_xml(
    xml_text: str | bytes | None,
    *,
    source: str = "nmap-xml",
    scanned_at: str | None = None,
) -> NmapParseResult:
    """Parse Nmap XML into a complete, deduplicated structured result.

    Handles malformed/empty XML, missing attributes, multiple hosts, multiple
    protocols, duplicate ports and ``extraports``.  Valid ports are never
    silently discarded; each port carries its own evidence metadata.
    """
    result = NmapParseResult()
    timestamp = scanned_at or _utc_now()

    if not xml_text or not str(xml_text).strip():
        result.errors.append("Nmap produced no XML output")
        return result
    try:
        # defusedxml rejects entity-expansion / external-entity attacks.
        root = SafeET.fromstring(xml_text)
    except ET.ParseError as exc:
        result.errors.append(f"Malformed Nmap XML: {safe_error('parse failed', exc)}")
        return result

    if _tag_name(root.tag) != "nmaprun":
        result.errors.append(f"Unexpected root element in Nmap XML: {_tag_name(root.tag)}")

    # --- scan metadata -----------------------------------------------------
    scaninfo = _child(root, "scaninfo")
    if scaninfo is not None:
        result.scan_info = {
            "scanner": root.attrib.get("scanner", "nmap"),
            "version": root.attrib.get("version", ""),
            "args": root.attrib.get("args", ""),
            "scan_type": scaninfo.attrib.get("type", ""),
            "protocol": scaninfo.attrib.get("protocol", ""),
            "services": scaninfo.attrib.get("services", ""),
            "started": root.attrib.get("start", ""),
            "started_str": root.attrib.get("startstr", ""),
        }
    runstats = _child(root, "runstats")
    finished = _child(runstats, "finished") if runstats is not None else None
    if finished is not None:
        result.scan_info.update({
            "finished": finished.attrib.get("time", ""),
            "finished_str": finished.attrib.get("timestr", ""),
            "elapsed_seconds": finished.attrib.get("elapsed", ""),
            "summary": finished.attrib.get("summary", ""),
            "exit_status": finished.attrib.get("exit", ""),
        })
        result.complete = (finished.attrib.get("exit", "") or "").lower() in ("success", "")
    else:
        result.errors.append("Nmap XML has no <runstats><finished> element; scan may be incomplete")

    if _child(root, "taskend") is None and _child(root, "taskbegin") is not None:
        result.complete = False
        result.errors.append("Nmap XML has no taskend element; scan was interrupted")

    # --- hosts and ports ---------------------------------------------------
    seen: dict[tuple[str, int], dict[str, Any]] = {}
    for host in _children(root, "host"):
        status = _child(host, "status")
        addresses = [
            {
                "address": addr.attrib.get("addr", ""),
                "type": addr.attrib.get("addrtype", "ipv4"),
                "vendor": addr.attrib.get("vendor", ""),
            }
            for addr in _children(host, "address")
        ]
        hostnames = [
            {"name": hn.attrib.get("name", ""), "type": hn.attrib.get("type", "user")}
            for hn in _children(_child(host, "hostnames"), "hostname")
        ]
        result.hosts.append({
            "status": status.attrib.get("state", "unknown") if status is not None else "unknown",
            "reason": status.attrib.get("reason", "") if status is not None else "",
            "addresses": addresses,
            "hostnames": hostnames,
            "starttime": host.attrib.get("starttime", ""),
            "endtime": host.attrib.get("endtime", ""),
        })

        ports_elem = _child(host, "ports")
        if ports_elem is None:
            continue

        for extra in _children(ports_elem, "extraports"):
            result.extraports.append({
                "state": _canonical_state(extra.attrib.get("state")),
                "count": int(extra.attrib.get("count") or 0),
                "reasons": [
                    {"reason": r.attrib.get("reason", ""), "count": int(r.attrib.get("count") or 0)}
                    for r in _children(extra, "extrareasons")
                ],
            })

        for port_elem in _children(ports_elem, "port"):
            raw_id = port_elem.attrib.get("portid", "")
            try:
                port_number = int(raw_id)
            except (TypeError, ValueError):
                result.errors.append(f"Skipping port with invalid portid: {raw_id!r}")
                continue
            if not 1 <= port_number <= 65535:
                result.errors.append(f"Skipping out-of-range portid: {port_number}")
                continue

            protocol = (port_elem.attrib.get("protocol", "tcp") or "tcp").lower()
            state_elem = _child(port_elem, "state")
            state = _canonical_state(
                state_elem.attrib.get("state") if state_elem is not None else "unknown"
            )
            reason = state_elem.attrib.get("reason", "") if state_elem is not None else ""
            reason_ttl = state_elem.attrib.get("reason_ttl", "") if state_elem is not None else ""

            service_elem = _child(port_elem, "service")
            service_name = (
                service_elem.attrib.get("name", "") if service_elem is not None else ""
            ) or "unknown"
            product = service_elem.attrib.get("product", "") if service_elem is not None else ""
            version = service_elem.attrib.get("version", "") if service_elem is not None else ""
            extrainfo = service_elem.attrib.get("extrainfo", "") if service_elem is not None else ""
            ostype = service_elem.attrib.get("ostype", "") if service_elem is not None else ""
            method = service_elem.attrib.get("method", "") if service_elem is not None else ""
            conf_label, conf_value = _confidence(
                service_elem.attrib.get("conf") if service_elem is not None else None
            )
            cpes = [c.text or "" for c in _children(service_elem, "cpe") if c.text]

            record = {
                "port": port_number,
                "protocol": protocol,
                "state": state,
                "confirmed_open": state == "open",
                "service": service_name,
                "product": product,
                "version": version,
                "extrainfo": extrainfo,
                "ostype": ostype,
                "cpe": cpes,
                "reason": reason,
                "reason_ttl": reason_ttl,
                "detection_method": method,
                "confidence": conf_label,
                "confidence_score": conf_value,
                "scanned_at": timestamp,
                "evidence_source": source,
            }

            key = (protocol, port_number)
            if key in seen:
                result.duplicate_count += 1
                existing = seen[key]
                # Keep the strongest state, then the richest service evidence.
                new_rank = (STATE_PRIORITY.get(state, 0), conf_value, bool(cpes))
                old_rank = (
                    STATE_PRIORITY.get(existing["state"], 0),
                    existing["confidence_score"],
                    bool(existing["cpe"]),
                )
                if new_rank > old_rank:
                    seen[key] = record
            else:
                seen[key] = record

    result.ports = sorted(
        seen.values(), key=lambda p: (p["protocol"], p["port"])
    )
    return result


def merge_service_detection(
    ports: list[dict[str, Any]], service_result: NmapParseResult
) -> list[dict[str, Any]]:
    """Merge a service-detection pass into discovery ports without dropping any.

    The port set is defined by ``ports`` (the authoritative discovery result).
    Service metadata is only copied when it is present; a failed or partial
    service pass therefore leaves all discovery ports intact and visible.
    """
    detected = {(p["protocol"], p["port"]): p for p in service_result.ports}
    merged: list[dict[str, Any]] = []
    for port in ports:
        item = dict(port)
        extra = detected.get((item.get("protocol", "tcp"), item.get("port")))
        if extra:
            for field_name in (
                "service", "product", "version", "extrainfo", "ostype", "cpe",
                "reason", "detection_method", "confidence", "confidence_score",
            ):
                value = extra.get(field_name)
                if value not in (None, "", [], 0) or field_name == "confidence_score":
                    item[field_name] = value
            # A service pass may only refine, never invent or remove a state.
            if extra.get("state") == "open" and item.get("state") == "unknown":
                item["state"] = "open"
                item["confirmed_open"] = True
        merged.append(item)
    return merged


class NmapScanEngine:
    """Safe, evidence-preserving Nmap executor."""

    def __init__(self, evidence_dir: Path | str | None = None):
        self.evidence_dir = Path(evidence_dir) if evidence_dir else DEFAULT_EVIDENCE_DIR

    # -- binary discovery ---------------------------------------------------
    @staticmethod
    def find_binary() -> Optional[str]:
        override = os.environ.get("SNMK_NMAP_BINARY", "").strip()
        if override:
            candidate = Path(override)
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
            logger.warning("SNMK_NMAP_BINARY points to a missing or non-executable path")
            return None
        found = shutil.which("nmap")
        if found:
            return found
        for candidate in (
            r"C:\Program Files\Nmap\nmap.exe",
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            "/usr/bin/nmap",
            "/usr/local/bin/nmap",
            "/opt/homebrew/bin/nmap",
        ):
            if Path(candidate).is_file() and os.access(candidate, os.X_OK):
                return candidate
        return None

    # -- command construction ----------------------------------------------
    @staticmethod
    def build_discovery_command(
        binary: str,
        target: str,
        port_spec: str,
        protocol: str,
        syn: bool,
        timing: str,
        xml_path: Path,
    ) -> list[str]:
        if protocol == "udp":
            scan_flag = "-sU"
        elif syn:
            scan_flag = "-sS"  # privileged SYN scan, only when explicitly requested
        else:
            scan_flag = "-sT"  # portable TCP connect scan
        command = [binary, "-Pn", "-n", scan_flag, timing, "--reason", "-oX", str(xml_path)]
        if port_spec == "1-65535":
            command += ["-p-"]
        elif port_spec in ("top100", "top1000"):
            command += ["-F"] if port_spec == "top100" else []
        else:
            command += ["-p", port_spec]
        command.append(target)
        return command

    @staticmethod
    def build_service_command(
        binary: str,
        target: str,
        ports: Iterable[tuple[str, int]],
        timing: str,
        xml_path: Path,
    ) -> list[str | Path]:
        tcp_ports = sorted({port for proto, port in ports if proto != "udp"})
        udp_ports = sorted({port for proto, port in ports if proto == "udp"})
        port_specs: list[str] = []
        if tcp_ports:
            port_specs.append(",".join(str(port) for port in tcp_ports))
        if udp_ports:
            # Nmap treats -p values as TCP unless explicitly marked with U:.
            port_specs.append("U:" + ",".join(str(port) for port in udp_ports))
        command: list[str | Path] = [
            binary, "-Pn", "-n", "-sV", "--version-light", "-p", ",".join(port_specs),
        ]
        if udp_ports:
            command.append("-sU")
        command += [timing, "--reason", "-oX", str(xml_path), target]
        return command

    # -- process handling ---------------------------------------------------
    @staticmethod
    async def _execute(
        command: list[str | Path],
        timeout: float,
        cancellation_event: Optional[asyncio.Event],
    ) -> dict[str, Any]:
        """Run Nmap, returning stdout/stderr/exit code and status flags."""
        proc = await asyncio.create_subprocess_exec(
            *[str(arg) for arg in command],
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        communicate_task = asyncio.ensure_future(proc.communicate())
        waiters = [communicate_task]
        if cancellation_event is not None:
            waiters.append(asyncio.ensure_future(cancellation_event.wait()))

        timed_out = False
        cancelled = False
        stdout = b""
        stderr = b""
        done, pending = await asyncio.wait(waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)

        if not done:
            timed_out = True
        elif communicate_task in done:
            # A finished process takes precedence over a late cancel signal.
            stdout, stderr = communicate_task.result()
        elif cancellation_event is not None and cancellation_event.is_set():
            cancelled = True

        if timed_out or cancelled:
            try:
                proc.terminate()
            except ProcessLookupError:
                # Process has already terminated before SIGTERM was delivered
                pass
            try:
                await asyncio.wait_for(communicate_task, timeout=3.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                try:
                    proc.kill()
                except ProcessLookupError:
                    # Process has already terminated before SIGKILL was delivered
                    pass
                # Drain best-effort so no task is left pending.
                try:
                    await asyncio.wait_for(communicate_task, timeout=1.0)
                except (asyncio.TimeoutError, asyncio.CancelledError, Exception):  # pragma: no cover - defensive drain
                    communicate_task.cancel()

        for task in pending:
            if not task.done():
                task.cancel()

        return {
            "stdout": stdout.decode("utf-8", errors="ignore"),
            "stderr": stderr.decode("utf-8", errors="ignore"),
            "exit_code": proc.returncode,
            "timed_out": timed_out,
            "cancelled": cancelled,
        }

    async def run_scan(
        self,
        target: str,
        *,
        ports: Any = "1-65535",
        protocol: str = "tcp",
        timeout: float | None = None,
        retries: int = 1,
        service_detection: bool = True,
        syn: bool = False,
        timing: str = "-T3",
        scan_id: str | None = None,
        cancellation_event: Optional[asyncio.Event] = None,
        evidence_dir: Path | str | None = None,
    ) -> dict[str, Any]:
        """Public entry point with cancellation-registry lifecycle management."""
        owned_event = False
        if scan_id and cancellation_event is None:
            cancellation_event = asyncio.Event()
            register_cancellation(scan_id, cancellation_event)
            owned_event = True
        try:
            return await self._run_scan_impl(
                target, ports=ports, protocol=protocol, timeout=timeout, retries=retries,
                service_detection=service_detection, syn=syn, timing=timing,
                scan_id=scan_id, cancellation_event=cancellation_event,
                evidence_dir=evidence_dir,
            )
        finally:
            if owned_event:
                unregister_cancellation(scan_id)

    async def _run_scan_impl(
        self,
        target: str,
        *,
        ports: Any,
        protocol: str,
        timeout: float | None,
        retries: int,
        service_detection: bool,
        syn: bool,
        timing: str,
        scan_id: str | None,
        cancellation_event: Optional[asyncio.Event],
        evidence_dir: Path | str | None,
    ) -> dict[str, Any]:
        """Execute a full Nmap discovery scan plus dynamic service detection.

        Returns a dictionary that always contains the keys ``ports``, ``hosts``,
        ``executed``, ``complete``, ``partial``, ``errors`` and ``evidence`` so
        callers can distinguish failure from an empty (but successful) scan.
        """
        started = _utc_now()
        started_monotonic = asyncio.get_running_loop().time()
        result: dict[str, Any] = {
            "tool": "nmap",
            "executed": False,
            "target": target,
            "protocol": protocol,
            "ports": [],
            "services": [],
            "hosts": [],
            "scan_info": {},
            "extraports": [],
            "errors": [],
            "complete": False,
            "partial": False,
            "timed_out": False,
            "cancelled": False,
            "exit_code": None,
            "command": "",
            "evidence": {},
            "duplicate_count": 0,
            "started_at": started,
            "duration_seconds": 0.0,
        }

        try:
            port_spec = normalize_port_spec(ports)
        except (ValueError, TypeError) as exc:
            result["errors"].append(str(exc))
            result["reason"] = str(exc)
            return result

        if protocol not in ("tcp", "udp"):
            result["errors"].append(f"Unsupported protocol: {protocol!r}")
            result["reason"] = "Protocol must be 'tcp' or 'udp'"
            return result

        binary = self.find_binary()
        if not binary:
            result["reason"] = "Nmap binary is not installed or not executable"
            result["install_guide"] = (
                "Install Nmap: 'choco install nmap' (Windows), "
                "'apt install nmap' (Debian/Ubuntu), 'brew install nmap' (macOS), "
                "or set SNMK_NMAP_BINARY to the executable path."
            )
            result["errors"].append(result["reason"])
            return result

        if timeout is None:
            timeout = float(os.environ.get("SNMK_NMAP_TIMEOUT", "300"))
        timeout = max(1.0, float(timeout))
        retries = max(0, min(int(retries), 3))  # bounded retries

        base_str = os.path.normpath(str(Path(evidence_dir) if evidence_dir else self.evidence_dir))
        clean_id = _safe_id(scan_id)
        evidence_str = os.path.normpath(os.path.join(base_str, clean_id))
        if not evidence_str.startswith(base_str):
            raise ValueError("Access Denied: Path traversal detected.")

        try:
            os.makedirs(evidence_str, exist_ok=True)
        except OSError as exc:
            result["errors"].append(f"Cannot create evidence directory: {safe_error('mkdir failed', exc)}")
            return result
        evidence_path = Path(evidence_str)

        stamp = _dt.datetime.now(_dt.UTC).strftime("%Y%m%dT%H%M%S%fZ")
        safe_proto = "tcp" if protocol == "tcp" else "udp"
        disc_filename = f"discovery_{safe_proto}_{stamp}.xml"
        disc_str = os.path.realpath(os.path.join(evidence_str, disc_filename))
        if not disc_str.startswith(base_str + os.sep) or os.path.commonpath([base_str, disc_str]) != base_str:
            raise ValueError("Access Denied: Path traversal detected.")
        discovery_xml = Path(disc_str)

        svc_filename = f"services_{safe_proto}_{stamp}.xml"
        svc_str = os.path.realpath(os.path.join(evidence_str, svc_filename))
        if not svc_str.startswith(base_str + os.sep) or os.path.commonpath([base_str, svc_str]) != base_str:
            raise ValueError("Access Denied: Path traversal detected.")
        service_xml = Path(svc_str)

        result["evidence"]["discovery_xml"] = str(discovery_xml)
        result["evidence"]["directory"] = str(evidence_path)

        command = self.build_discovery_command(
            binary, target, port_spec, protocol, syn, timing, discovery_xml
        )
        result["command"] = " ".join(str(arg) for arg in command)

        parse_result = NmapParseResult()
        attempts = 0
        while attempts <= retries:
            attempts += 1
            if cancellation_event is not None and cancellation_event.is_set():
                result["cancelled"] = True
                result["errors"].append("Scan cancelled before execution")
                break

            run = await self._execute(command, timeout, cancellation_event)
            result["exit_code"] = run["exit_code"]
            result["timed_out"] = run["timed_out"]
            result["cancelled"] = run["cancelled"]
            if run["stderr"].strip():
                # Keep evidence but avoid dumping unbounded/untrusted text.
                result["errors"].append(
                    "Nmap stderr: " + safe_log_text(run["stderr"].strip()[:2000])
                )

            xml_source = ""
            disc_read_str = os.path.realpath(str(discovery_xml))
            if disc_read_str.startswith(base_str + os.sep) and os.path.commonpath([base_str, disc_read_str]) == base_str and discovery_xml.is_file():
                try:
                    xml_source = discovery_xml.read_text(encoding="utf-8", errors="ignore")
                except OSError as exc:
                    result["errors"].append(f"Cannot read scan evidence: {safe_error('read failed', exc)}")
            if not xml_source.strip() and run["stdout"].strip():
                xml_source = run["stdout"]

            parse_result = parse_nmap_xml(xml_source, source="nmap-discovery-xml", scanned_at=started)
            result["errors"].extend(parse_result.errors)
            result["executed"] = True

            if parse_result.ports or parse_result.complete:
                break
            if attempts <= retries and not result["cancelled"]:
                # Bounded exponential backoff; no fabricated results.
                await asyncio.sleep(min(0.25 * (2 ** (attempts - 1)), 1.0))

        result["ports"] = parse_result.ports
        result["hosts"] = parse_result.hosts
        result["scan_info"] = parse_result.scan_info
        result["extraports"] = parse_result.extraports
        result["duplicate_count"] = parse_result.duplicate_count
        result["complete"] = parse_result.complete and not result["timed_out"] and not result["cancelled"]
        result["partial"] = bool(
            parse_result.ports
            and (result["timed_out"] or result["cancelled"] or not parse_result.complete)
        )

        if result["cancelled"]:
            result["reason"] = "Scan cancelled"
            return result
        if result["timed_out"]:
            result["reason"] = f"Nmap timed out after {timeout:g}s"
            return result
        if result["exit_code"] not in (0, None):
            result["reason"] = f"Nmap exited with code {result['exit_code']}"
        if not parse_result.ports and not parse_result.complete:
            result["reason"] = result.get("reason") or "No parseable Nmap results"
            return result

        # -- Phase 2: service/version detection on discovered ports ----------
        if service_detection and result["ports"]:
            candidates = [
                (p.get("protocol", "tcp"), p["port"])
                for p in result["ports"]
                if p.get("state") in ("open", "open|filtered", "unknown")
            ]
            if candidates:
                result["evidence"]["service_xml"] = str(service_xml)
                service_ports: list[dict[str, Any]] = []
                service_errors: list[str] = []
                batches = [
                    candidates[i:i + _SERVICE_BATCH_SIZE]
                    for i in range(0, len(candidates), _SERVICE_BATCH_SIZE)
                ]
                for batch in batches:
                    if cancellation_event is not None and cancellation_event.is_set():
                        service_errors.append("Service detection cancelled")
                        break
                    service_cmd = self.build_service_command(
                        binary, target, batch, timing, service_xml
                    )
                    service_run = await self._execute(service_cmd, timeout, cancellation_event)
                    if service_run["stderr"].strip():
                        service_errors.append(
                            "Nmap service detection stderr: "
                            + safe_log_text(service_run["stderr"].strip()[:1000])
                        )
                    svc_source = ""
                    svc_read_str = os.path.realpath(str(service_xml))
                    if svc_read_str.startswith(base_str + os.sep) and os.path.commonpath([base_str, svc_read_str]) == base_str and service_xml.is_file():
                        try:
                            svc_source = service_xml.read_text(encoding="utf-8", errors="ignore")
                        except OSError:
                            svc_source = ""
                    if not svc_source.strip():
                        svc_source = service_run["stdout"]
                    parsed_services = parse_nmap_xml(
                        svc_source, source="nmap-service-xml", scanned_at=started
                    )
                    service_ports.extend(parsed_services.ports)
                    service_errors.extend(parsed_services.errors)

                merged = merge_service_detection(
                    result["ports"], NmapParseResult(ports=service_ports, errors=service_errors)
                )
                result["ports"] = merged
                result["services"] = [
                    p for p in merged
                    if p.get("service") and p.get("service") != "unknown"
                ]
                # Service phase is best-effort: record its issues but never
                # downgrade a confirmed discovery result.
                if service_errors:
                    result["errors"].extend(service_errors[:20])
                    result["partial"] = True
                    result["complete"] = False

        result["duration_seconds"] = round(
            asyncio.get_running_loop().time() - started_monotonic, 3
        )
        open_count = len([p for p in result["ports"] if p.get("state") == "open"])
        result["raw_summary"] = (
            f"Nmap discovered {len(result['ports'])} ports "
            f"({open_count} open) on {target} via {protocol.upper()}."
        )

        # Evidence integrity: record a SHA-256 manifest of everything this
        # scan wrote, so later tampering is detectable.
        manifest = _write_evidence_manifest(evidence_str)
        if manifest:
            result["evidence"]["manifest"] = manifest["path"]
            result["evidence"]["manifest_files"] = manifest["files"]
        return result


nmap_scan_engine = NmapScanEngine()

# Process-level registry of cancellation handles for in-flight scans.  It is
# intentionally session-scoped (never persisted): a restart cannot "cancel"
# a process that no longer exists.
_ACTIVE_CANCELLATIONS: dict[str, asyncio.Event] = {}


def register_cancellation(scan_id: str, event: asyncio.Event) -> None:
    """Register a cancellation handle for an in-flight Nmap scan."""
    _ACTIVE_CANCELLATIONS[scan_id] = event


def cancel_nmap_scan(scan_id: str) -> bool:
    """Signal cancellation for a running scan. Returns False if none is active."""
    event = _ACTIVE_CANCELLATIONS.get(scan_id)
    if event is None:
        return False
    event.set()
    return True


def unregister_cancellation(scan_id: str) -> None:
    _ACTIVE_CANCELLATIONS.pop(scan_id, None)


__all__ = [
    "NmapScanEngine",
    "NmapParseResult",
    "nmap_scan_engine",
    "parse_nmap_xml",
    "merge_service_detection",
    "normalize_port_spec",
    "register_cancellation",
    "cancel_nmap_scan",
    "unregister_cancellation",
    "CANONICAL_STATES",
]
