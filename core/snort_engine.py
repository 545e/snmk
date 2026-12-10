"""
SNMK - Snort 3 integration (real PCAP analysis and alert parsing)
==================================================================

Runs Snort 3 against an authorized PCAP file (no shell, bounded time and
size) and normalizes its ``alert_json`` output. When Snort is not installed
or has no configuration the result says so explicitly -- no alert is ever
invented.

Active blocking is intentionally not implemented: this is a detection-mode
integration, as required for an IDS.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import time
from datetime import datetime, timezone
from typing import Any

from core.models import Severity, VulnerabilityFinding

__all__ = ["SnortEngine"]

MAX_PCAP_BYTES = 512 * 1024 * 1024
_ALLOWED_SUFFIXES = (".pcap", ".pcapng", ".cap")
_COMMON_CONFIG_PATHS = (
    "/etc/snort/snort.lua",
    "/usr/local/etc/snort/snort.lua",
    r"C:\Snort\etc\snort.lua",
)
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _severity_from_priority(priority: int | None) -> Severity:
    if priority == 1:
        return Severity.HIGH
    if priority == 2:
        return Severity.MEDIUM
    if priority == 3:
        return Severity.LOW
    return Severity.INFO


def _iso_timestamp(value: Any) -> str:
    if value in (None, ""):
        return _utc_now()
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat(timespec="seconds")
    text = str(value).strip()
    try:
        if text.replace(".", "", 1).isdigit():
            return datetime.fromtimestamp(float(text), tz=timezone.utc).isoformat(timespec="seconds")
        return datetime.fromisoformat(text.replace("Z", "+00:00")).isoformat(timespec="seconds")
    except ValueError:
        return _utc_now()


class SnortEngine:
    """Detection, configuration discovery and PCAP analysis through Snort 3."""

    @classmethod
    def _allowed_roots(cls) -> list[str]:
        """Roots an analysis input may live under (``SNORT_ALLOWED_ROOTS``)."""
        raw = os.environ.get("SNORT_ALLOWED_ROOTS", "")
        if raw.strip():
            return [os.path.abspath(item) for item in raw.split(os.pathsep) if item.strip()]
        return [
            PROJECT_ROOT,
            "/etc/snort",
            "/usr/local/etc/snort",
            r"C:\Snort\etc",
        ]

    @classmethod
    def _confined_with_root(cls, path: str) -> tuple[str, str]:
        """Resolves ``path`` and returns ``(resolved, root)`` it lives under.

        Raises ``ValueError`` when the path is outside every allowed root.
        """
        resolved = os.path.normpath(os.path.realpath(path))
        for root in cls._allowed_roots():
            root_resolved = os.path.normpath(os.path.realpath(root))
            if resolved == root_resolved or resolved.startswith(root_resolved + os.sep):
                return resolved, root_resolved
        raise ValueError("Path is outside the allowed Snort roots (set SNORT_ALLOWED_ROOTS).")

    @classmethod
    def _confined(cls, path: str) -> str:
        """Resolves ``path`` and refuses anything outside the allowed roots."""
        return cls._confined_with_root(path)[0]

    @staticmethod
    def find_binary() -> str | None:
        for candidate in ("snort", "snort.exe"):
            bundled = os.path.join(PROJECT_ROOT, "tools", "bin", candidate)
            if os.path.isfile(bundled):
                return bundled
        return shutil.which("snort") or shutil.which("snort.exe")

    @classmethod
    def find_config(cls, explicit: str | None = None) -> str | None:
        candidate = (explicit or os.environ.get("SNORT_CONFIG") or "").strip()
        if candidate:
            try:
                resolved, root = cls._confined_with_root(candidate)
            except ValueError:
                return None
            if not resolved.startswith(root):
                return None
            return resolved if os.path.isfile(resolved) else None
        for path in _COMMON_CONFIG_PATHS:
            if os.path.isfile(path):
                return path
        return None

    @classmethod
    def detect(cls) -> dict[str, Any]:
        binary = cls.find_binary()
        if not binary:
            return {
                "tool_id": "snort",
                "installed": False,
                "connected": False,
                "status": "NOT_INSTALLED",
                "message": "Snort was not found on the host. Install Snort 3 or place the binary in tools/bin.",
                "docs_url": "https://docs.snort.org/",
                "checked_at": _utc_now(),
            }
        config = cls.find_config()
        return {
            "tool_id": "snort",
            "installed": True,
            "binary_path": binary,
            "config_path": config,
            "configured": bool(config),
            "connected": bool(config),
            "status": "READY" if config else "NOT_CONFIGURED",
            "message": "Snort is installed and a configuration file was found."
            if config else "Snort is installed but no snort.lua configuration was found (set SNORT_CONFIG).",
            "mode": "IDS (detection)",
            "docs_url": "https://docs.snort.org/",
            "checked_at": _utc_now(),
        }

    @staticmethod
    def parse_alert_json(output: str) -> list[dict[str, Any]]:
        """Parses Snort 3 ``alert_json`` lines into normalized alerts.

        Non-JSON lines (Snort banners, rule-loading diagnostics) are ignored.
        """
        alerts: list[dict[str, Any]] = []
        for line in (output or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(raw, dict):
                continue
            priority = raw.get("priority")
            try:
                priority_int = int(priority) if priority is not None else None
            except (TypeError, ValueError):
                priority_int = None
            gid, sid, rev = raw.get("gid", 1), raw.get("sid"), raw.get("rev", 1)
            rule_id = f"{gid}:{sid}:{rev}" if sid is not None else str(raw.get("rule_id") or "unknown")
            alerts.append({
                "timestamp": _iso_timestamp(raw.get("timestamp")),
                "src_ip": raw.get("src_addr") or raw.get("src_ip"),
                "dst_ip": raw.get("dst_addr") or raw.get("dst_ip"),
                "src_port": raw.get("src_port"),
                "dst_port": raw.get("dst_port"),
                "protocol": (raw.get("proto") or raw.get("protocol") or "").upper() or None,
                "rule_id": rule_id,
                "gid": gid,
                "sid": sid,
                "rev": rev,
                "message": raw.get("msg") or raw.get("message") or "Snort alert",
                "classification": raw.get("class") or raw.get("classification"),
                "priority": priority_int,
                "action": raw.get("action"),
                "severity": _severity_from_priority(priority_int).value,
                "sensor_id": raw.get("sensor_id") or os.environ.get("SNORT_SENSOR_ID") or "local",
            })
        return alerts

    @staticmethod
    def summarize(alerts: list[dict[str, Any]]) -> dict[str, Any]:
        by_severity: dict[str, int] = {}
        by_protocol: dict[str, int] = {}
        by_src: dict[str, int] = {}
        by_dst: dict[str, int] = {}
        for alert in alerts:
            by_severity[alert["severity"]] = by_severity.get(alert["severity"], 0) + 1
            if alert.get("protocol"):
                by_protocol[alert["protocol"]] = by_protocol.get(alert["protocol"], 0) + 1
            if alert.get("src_ip"):
                by_src[alert["src_ip"]] = by_src.get(alert["src_ip"], 0) + 1
            if alert.get("dst_ip"):
                by_dst[alert["dst_ip"]] = by_dst.get(alert["dst_ip"], 0) + 1

        def _top(mapping: dict[str, int], n: int = 10) -> list[dict[str, Any]]:
            return [{"value": k, "count": v} for k, v in sorted(mapping.items(), key=lambda kv: kv[1], reverse=True)[:n]]

        timeline: dict[str, int] = {}
        for alert in alerts:
            bucket = str(alert["timestamp"])[:13]
            timeline[bucket] = timeline.get(bucket, 0) + 1

        return {
            "total_alerts": len(alerts),
            "high_priority": sum(1 for a in alerts if a.get("priority") == 1),
            "medium_priority": sum(1 for a in alerts if a.get("priority") == 2),
            "low_priority": sum(1 for a in alerts if a.get("priority") == 3),
            "by_severity": by_severity,
            "protocol_distribution": by_protocol,
            "top_source_addresses": _top(by_src),
            "top_destination_addresses": _top(by_dst),
            "timeline": [{"bucket": k, "count": v} for k, v in sorted(timeline.items())],
        }

    @staticmethod
    def _build_command(binary: str, config: str, pcap: str) -> list[str]:
        """Builds the Snort argv (detection mode, JSON alerts)."""
        return [binary, "-c", config, "-r", pcap, "-A", "alert_json", "-q"]

    @classmethod
    async def analyze_pcap(
        cls,
        pcap_path: str,
        *,
        config_path: str | None = None,
        timeout: int = 180,
    ) -> dict[str, Any]:
        """Runs Snort against a PCAP and returns real, parsed alerts."""
        binary = cls.find_binary()
        if not binary:
            return {"status": "UNAVAILABLE", "message": "Snort is not installed on the host.", "alerts": [], "summary": cls.summarize([])}

        resolved, root = cls._confined_with_root(pcap_path)
        if not resolved.startswith(root):
            raise ValueError("Path is outside the allowed Snort roots (set SNORT_ALLOWED_ROOTS).")
        if not os.path.isfile(resolved):
            raise ValueError("PCAP file not found.")
        if not resolved.lower().endswith(_ALLOWED_SUFFIXES):
            raise ValueError("Only .pcap, .pcapng and .cap files are accepted.")
        if os.path.getsize(resolved) > MAX_PCAP_BYTES:
            raise ValueError(f"PCAP exceeds the {MAX_PCAP_BYTES // (1024 * 1024)} MB limit.")

        config = cls.find_config(config_path)
        if not config:
            return {
                "status": "NOT_CONFIGURED",
                "message": "No snort.lua configuration was found. Set SNORT_CONFIG or pass config_path.",
                "alerts": [],
                "summary": cls.summarize([]),
            }

        command = cls._build_command(binary, config, resolved)
        started = time.perf_counter()
        try:
            proc = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=max(10, int(timeout)))
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                return {
                    "status": "TIMEOUT",
                    "message": f"Snort did not finish within {timeout} seconds.",
                    "alerts": [],
                    "summary": cls.summarize([]),
                }
        except OSError as exc:
            return {
                "status": "FAILED",
                "message": f"Could not start Snort: {exc.__class__.__name__}.",
                "alerts": [],
                "summary": cls.summarize([]),
            }

        duration_ms = round((time.perf_counter() - started) * 1000, 1)
        stdout_text = stdout.decode("utf-8", errors="replace")
        stderr_text = stderr.decode("utf-8", errors="replace")
        alerts = cls.parse_alert_json(stdout_text)
        return {
            "status": "COMPLETED" if proc.returncode == 0 else "FAILED",
            "exit_code": proc.returncode,
            "pcap_path": resolved,
            "config_path": config,
            "sensor_id": os.environ.get("SNORT_SENSOR_ID") or "local",
            "duration_ms": duration_ms,
            "alerts": alerts,
            "summary": cls.summarize(alerts),
            "stderr_excerpt": stderr_text.strip()[-800:] or None,
            "mode": "IDS (detection only)",
        }

    @staticmethod
    def to_findings(alerts: list[dict[str, Any]], scan_id: str) -> list[VulnerabilityFinding]:
        """Converts normalized Snort alerts into SNMK's common finding model."""
        findings: list[VulnerabilityFinding] = []
        for alert in alerts:
            endpoint = f"{alert.get('dst_ip') or 'unknown'}:{alert.get('dst_port') or ''}".rstrip(":")
            findings.append(VulnerabilityFinding(
                scan_id=scan_id,
                title=f"Snort IDS: {alert.get('message')}",
                severity=_severity_from_priority(alert.get("priority")),
                endpoint=endpoint,
                method="NETWORK",
                description=(
                    f"Snort 3 sensor '{alert.get('sensor_id')}' raised rule {alert.get('rule_id')} "
                    f"({alert.get('classification') or 'unclassified'}) for "
                    f"{alert.get('src_ip')}:{alert.get('src_port')} -> {alert.get('dst_ip')}:{alert.get('dst_port')} "
                    f"over {alert.get('protocol') or 'unknown'}."
                ),
                request_evidence=json.dumps(alert, default=str)[:4000],
                remediation_advice="Investigate the affected asset, correlate the alert with other telemetry and apply the mitigations recommended for the triggered Snort rule.",
                detection_method="SNORT_IDS",
                affected_asset=alert.get("dst_ip"),
                confidence="HIGH",
                verified=True,
                cve_id=None,
            ))
        return findings
