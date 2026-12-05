"""
Category A: Cybersecurity and Network Plugins
Real adapters for Nmap, Nuclei, OWASP ZAP, Nikto, Subfinder, httpx, testssl.sh,
theHarvester, and Burp Suite using SNMK's scope guard and tool integrations.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
import urllib.parse
from typing import Any

import httpx

from core.error_sanitizer import safe_error
from core.scanner_integrations import ScannerIntegrations
from core.scope_policy import scope_policy, validate_tool_target
from core.time_utils import elapsed_seconds, utc_iso
from core.tls_policy import client_kwargs
from plugins.sdk import (
    BasePlugin,
    PluginContext,
    PluginExecutionResult,
    PluginHealthStatus,
    PluginManifest,
)
from plugins.security import _find_binary

import time


def _reject_if_unsafe_target(plugin_id: str, target: str | None) -> PluginExecutionResult | None:
    raw = (target or "").strip()
    if not raw or raw.startswith("-"):
        return PluginExecutionResult(
            plugin_id=plugin_id,
            status="FAILED",
            success=False,
            executed=False,
            error="Invalid or missing target.",
        )
    scope = validate_tool_target(raw, tool_id=plugin_id)
    if not scope.is_allowed:
        return PluginExecutionResult(
            plugin_id=plugin_id,
            status="DENIED",
            success=False,
            executed=False,
            summary=f"Blocked by SNMK scope policy: {scope.reason}",
            error=f"Scope Refusal ({scope.error_code}): {scope.reason}",
        )
    return None


class CliScannerPlugin(BasePlugin):
    """Parameterizable adapter for CLI security tools backed by ScannerIntegrations."""

    def __init__(self, manifest: PluginManifest, tool_id: str, binary_name: str):
        super().__init__(manifest)
        self.tool_id = tool_id
        self.binary_name = binary_name

    def health_check(self) -> PluginHealthStatus:
        found = _find_binary(self.binary_name)
        inv = ScannerIntegrations.get_tool_inventory().get(self.tool_id, {})
        installed = bool(found or inv.get("installed"))
        bin_path = found or inv.get("binary_path")
        version = inv.get("installed_version")
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=installed,
            status="HEALTHY" if installed else "UNAVAILABLE",
            message=(
                f"{self.manifest.resolved_display_name} available ({version or bin_path})"
                if installed
                else f"Host binary '{self.binary_name}' is not installed on PATH or tools/bin"
            ),
            details={"tool_id": self.tool_id, "binary_path": bin_path, "version": version},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        target = str(request.get("target") or (context.config.get("default_target") if context else "") or "").strip()
        refused = _reject_if_unsafe_target(self.plugin_id, target)
        if refused:
            return refused

        if context:
            context.log(f"Validating host binary and scope for {self.tool_id} against {target}")

        timeout = int(request.get("timeout") or (context.timeout_seconds if context else 30))
        if self.tool_id == "nmap":
            res = await ScannerIntegrations.run_nmap_safe(
                target_host=target,
                ports=request.get("ports", "1-1000"),
                timeout=timeout,
                scan_id=request.get("scan_id"),
            )
            ok = bool(res.get("executed")) and not res.get("errors")
            status = "COMPLETED" if ok else ("UNAVAILABLE" if not res.get("executed") and "not installed" in str(res.get("reason", "")).lower() else "FAILED")
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status=status,
                success=ok,
                executed=bool(res.get("executed", False)),
                summary=res.get("reason") or f"Nmap discovered {len(res.get('ports', []))} port entries",
                data=res,
                error=None if ok else (res.get("reason") or "; ".join(res.get("errors", []))),
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        if self.tool_id == "nuclei":
            findings, meta = await ScannerIntegrations.run_nuclei_safe(target, request.get("scan_id") or "plug_nuclei", timeout=timeout)
            ok = bool(meta.get("executed"))
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED" if ok else "UNAVAILABLE",
                success=ok,
                executed=ok,
                summary=meta.get("reason") or f"Nuclei executed with {len(findings)} finding(s)",
                data=meta,
                findings=[f.model_dump() if hasattr(f, "model_dump") else f for f in findings],
                error=None if ok else meta.get("reason"),
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        res = await ScannerIntegrations.run_scanner_safe(self.tool_id, target, timeout=timeout)
        executed = bool(res.get("executed"))
        status = "COMPLETED" if executed and res.get("exit_code", 0) == 0 else (
            "UNAVAILABLE" if res.get("status") == "NOT_INSTALLED" else "FAILED"
        )
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status=status,
            success=status == "COMPLETED",
            executed=executed,
            summary=res.get("reason") or f"{self.tool_id} exit_code={res.get('exit_code')}",
            data=res,
            error=None if status == "COMPLETED" else res.get("reason"),
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )


class NmapPlugin(CliScannerPlugin):
    def __init__(self, manifest: PluginManifest):
        super().__init__(manifest, tool_id="nmap", binary_name="nmap")


class ZapPlugin(CliScannerPlugin):
    def __init__(self, manifest: PluginManifest):
        super().__init__(manifest, tool_id="owasp_zap", binary_name="zap.bat" if _find_binary("zap.bat") else "zap.sh")


class NucleiPlugin(CliScannerPlugin):
    def __init__(self, manifest: PluginManifest):
        super().__init__(manifest, tool_id="nuclei", binary_name="nuclei")


class NiktoPlugin(CliScannerPlugin):
    def __init__(self, manifest: PluginManifest):
        super().__init__(manifest, tool_id="nikto", binary_name="nikto")


class SubfinderPlugin(BasePlugin):
    """Subdomain enumeration plugin supporting external subfinder binary or SNMK Amass engine."""

    def health_check(self) -> PluginHealthStatus:
        found = _find_binary("subfinder")
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY" if found else "DEGRADED",
            message=(
                f"Subfinder binary ready at {found}"
                if found
                else "Subfinder binary absent; passive SNMK AmassSubdomainEngine adapter active"
            ),
            details={"binary_path": found, "fallback_engine": "agents.amass_engine:AmassSubdomainEngine"},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        target = str(request.get("target") or request.get("domain") or "").strip()
        refused = _reject_if_unsafe_target(self.plugin_id, target)
        if refused:
            return refused

        domain = urllib.parse.urlparse(target).hostname or target.split(":")[0]
        found = _find_binary("subfinder")
        if found:
            proc = await asyncio.create_subprocess_exec(
                found, "-d", domain, "-silent",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=float(context.timeout_seconds if context else 30.0))
            subs = [line.strip() for line in stdout_b.decode("utf-8", errors="replace").splitlines() if line.strip()]
            ok = proc.returncode == 0
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED" if ok else "FAILED",
                success=ok,
                executed=True,
                summary=f"Subfinder enumerated {len(subs)} subdomain(s) for {domain}",
                data={"domain": domain, "subdomains": subs[:500], "source": "subfinder_cli"},
                error=None if ok else stderr_b.decode("utf-8", errors="replace")[:400],
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        from agents.amass_engine import AmassSubdomainEngine
        engine = AmassSubdomainEngine(
            scan_id=str(request.get("scan_id") or "plug_subfinder"),
            base_domain=domain,
            timeout=int(request.get("timeout") or 5),
        )
        detailed_results, takeover_findings = await engine.run()
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED",
            success=True,
            executed=True,
            summary=f"AmassSubdomainEngine returned {len(detailed_results)} record(s) for {domain}",
            data={"domain": domain, "source": "amass_engine", "subdomains": detailed_results[:500]},
            findings=[f.model_dump() if hasattr(f, "model_dump") else f for f in takeover_findings],
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )


class HttpxProbePlugin(BasePlugin):
    """Live HTTP endpoint inspection plugin enforcing scope policy and TLS settings."""

    def health_check(self) -> PluginHealthStatus:
        found = _find_binary("httpx")
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message=f"HTTP probe operational ({'CLI ' + found if found else 'Python httpx AsyncClient'})",
            details={"binary_path": found, "python_httpx": httpx.__version__},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        target = str(request.get("target") or "").strip()
        refused = _reject_if_unsafe_target(self.plugin_id, target)
        if refused:
            return refused

        url = target if target.startswith(("http://", "https://")) else f"http://{target}"
        timeout = min(float(request.get("timeout") or (context.timeout_seconds if context else 8.0)), 15.0)
        try:
            async with httpx.AsyncClient(timeout=timeout, **client_kwargs(follow_redirects=False)) as client:
                resp = await client.get(url, timeout=timeout)
            sec_headers = {
                h: resp.headers.get(h)
                for h in ("Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options")
                if resp.headers.get(h)
            }
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED",
                success=True,
                executed=True,
                summary=f"HTTP {resp.status_code} from {url}",
                data={
                    "url": str(resp.url),
                    "status_code": resp.status_code,
                    "server": resp.headers.get("Server"),
                    "security_headers": sec_headers,
                    "content_length": len(resp.content),
                },
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        except Exception as exc:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=True,
                error=safe_error("HTTP probe failed.", exc),
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )


class TestSslPlugin(BasePlugin):
    """TLS/SSL certificate & cipher audit plugin (testssl.sh CLI or Python ssl socket fallback)."""

    def health_check(self) -> PluginHealthStatus:
        found = _find_binary("testssl.sh") or _find_binary("testssl")
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY" if found else "DEGRADED",
            message=f"testssl CLI found at {found}" if found else "testssl.sh CLI absent; Python ssl TLS inspector active",
            details={"binary_path": found, "openssl_version": ssl.OPENSSL_VERSION},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        target = str(request.get("target") or "").strip()
        refused = _reject_if_unsafe_target(self.plugin_id, target)
        if refused:
            return refused

        parsed = urllib.parse.urlparse(target if "://" in target else f"https://{target}")
        host = parsed.hostname or target
        port = int(request.get("port") or parsed.port or 443)

        def _inspect_tls() -> dict[str, Any]:
            # Explicitly require certificate verification and a modern TLS
            # floor instead of relying on interpreter defaults.
            ctx = ssl.create_default_context()
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            with socket.create_connection((host, port), timeout=5.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    proto = ssock.version()
                    return {
                        "host": host,
                        "port": port,
                        "protocol": proto,
                        "cipher": cipher[0] if cipher else None,
                        "bits": cipher[2] if cipher and len(cipher) > 2 else None,
                        "subject": cert.get("subject") if cert else None,
                        "notAfter": cert.get("notAfter") if cert else None,
                    }

        try:
            tls_info = await asyncio.to_thread(_inspect_tls)
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED",
                success=True,
                executed=True,
                summary=f"TLS {tls_info.get('protocol')} ({tls_info.get('cipher')}) on {host}:{port}",
                data=tls_info,
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        except Exception as exc:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=True,
                error=safe_error("TLS inspection failed.", exc),
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )


class TheHarvesterPlugin(BasePlugin):
    """OSINT harvester plugin (executes real CLI if installed, never fabricates results)."""

    def health_check(self) -> PluginHealthStatus:
        found = _find_binary("theHarvester")
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=bool(found),
            status="HEALTHY" if found else "UNAVAILABLE",
            message=f"theHarvester CLI ready at {found}" if found else "theHarvester binary not installed on host",
            details={"binary_path": found},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        target = str(request.get("target") or "").strip()
        refused = _reject_if_unsafe_target(self.plugin_id, target)
        if refused:
            return refused

        found = _find_binary("theHarvester")
        if not found:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="UNAVAILABLE",
                success=False,
                executed=False,
                summary="theHarvester binary not installed on host",
                error="Install theHarvester or configure CLI path before executing",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        proc = await asyncio.create_subprocess_exec(
            found, "-d", target, "-b", "crtsh",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=30.0)
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED" if proc.returncode == 0 else "FAILED",
            success=proc.returncode == 0,
            executed=True,
            summary=f"theHarvester exit_code={proc.returncode}",
            data={"stdout": stdout_b.decode("utf-8", errors="replace")[:4000]},
            error=None if proc.returncode == 0 else stderr_b.decode("utf-8", errors="replace")[:400],
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )


class BurpSuitePlugin(BasePlugin):
    """Burp Suite Enterprise/REST API connector with SSRF protection and encrypted key."""

    def health_check(self) -> PluginHealthStatus:
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message="Burp Suite REST adapter loaded (requires configured endpoint_url & api_key for live API calls)",
            details={"protocol": "REST HTTP/HTTPS"},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        cfg = (context.config if context else {}) or {}
        endpoint_url = str(request.get("endpoint_url") or cfg.get("endpoint_url") or "").strip()
        api_key = str(cfg.get("api_key") or "").strip()
        if not endpoint_url or not api_key:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="UNAVAILABLE",
                success=False,
                executed=False,
                summary="Burp Suite API endpoint_url or api_key not configured",
                error="Configure endpoint_url and api_key in plugin configuration",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        parsed = urllib.parse.urlsplit(endpoint_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="DENIED",
                success=False,
                executed=False,
                error="Invalid Burp endpoint URL",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        is_restr, reason = scope_policy.is_private_or_restricted(parsed.hostname)
        if is_restr and parsed.hostname not in ("127.0.0.1", "localhost"):
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="DENIED",
                success=False,
                executed=False,
                error=f"SSRF blocked for Burp endpoint: {reason}",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )

        try:
            async with httpx.AsyncClient(timeout=8.0, **client_kwargs()) as client:
                resp = await client.get(
                    f"{endpoint_url.rstrip('/')}/v0.1/knowledge_base/issue_definitions",
                    headers={"Authorization": api_key},
                    timeout=8.0,
                )
            ok = resp.status_code in (200, 204)
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED" if ok else "FAILED",
                success=ok,
                executed=True,
                summary=f"Burp API responded HTTP {resp.status_code}",
                data={"status_code": resp.status_code},
                error=None if ok else f"Burp API HTTP {resp.status_code}",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        except Exception as exc:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=True,
                error=safe_error("Burp API connection failed.", exc),
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
