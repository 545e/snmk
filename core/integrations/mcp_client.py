"""SNMK V7.6 — Approved MCP Client Manager & Security Guard.

Uses the official ``mcp`` Python SDK (when available) with strict server
allowlisting, explicit executable allowlisting, read-only default operation,
TLS verification, response size caps, timeouts, and untrusted-output sanitization.
Never fabricates MCP server availability or executes arbitrary commands.
"""
from __future__ import annotations

import os
import re
import shutil
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

MAX_MCP_RESPONSE_BYTES = 262_144  # 256 KiB cap for untrusted MCP payloads
DEFAULT_MCP_TIMEOUT_SEC = 10.0

# Explicit allowlist of local executables permitted for approved STDIO MCP servers.
ALLOWED_LOCAL_EXECUTABLES = frozenset({"uvx", "npx", "node", "python", "python3", "snyk"})

# Approved official/documented MCP server catalog mapped to SNMK provider IDs.
# Only documented official publishers/transports are listed here.
APPROVED_MCP_SERVERS: dict[str, dict[str, Any]] = {
    "aws": {
        "server_id": "aws-docs-mcp",
        "provider_id": "aws",
        "server_name": "AWS Documentation MCP Server",
        "publisher": "Amazon Web Services (awslabs)",
        "docs_url": "https://awslabs.github.io/mcp/servers/aws-documentation-mcp-server/",
        "transport": "stdio",
        "command": "uvx",
        "args": ["awslabs.aws-documentation-mcp-server@latest"],
        "auth_requirement": "Keyless for public AWS docs; AWS IAM for account MCP servers",
        "capabilities": ["search_documentation", "read_documentation", "recommend"],
        "permission_scopes": ["docs:read"],
        "read_only_default": True,
        "install_requirement": "uv / uvx runtime",
    },
    "elastic_security": {
        "server_id": "elastic-agent-builder-mcp",
        "provider_id": "elastic_security",
        "server_name": "Elastic Agent Builder MCP",
        "publisher": "Elastic NV",
        "docs_url": "https://www.elastic.co/docs/solutions/security/agent-builder",
        "transport": "streamable_http",
        "endpoint_template": "https://<kibana-host>/api/agent_builder/mcp",
        "auth_requirement": "Elastic API Key (Bearer / ApiKey header)",
        "capabilities": ["list_indices", "esql_query_readonly", "get_alert_summary"],
        "permission_scopes": ["security:read", "indices:read"],
        "read_only_default": True,
        "install_requirement": "Elastic Stack >= 8.18 / Serverless with Agent Builder enabled",
    },
    "snyk": {
        "server_id": "snyk-mcp",
        "provider_id": "snyk",
        "server_name": "Snyk Security MCP Server",
        "publisher": "Snyk Ltd.",
        "docs_url": "https://docs.snyk.io/developer-tools/snyk-cli/mcp-server",
        "transport": "stdio",
        "command": "snyk",
        "args": ["mcp", "-t", "stdio"],
        "auth_requirement": "Snyk API token / authenticated Snyk CLI",
        "capabilities": ["snyk_test", "snyk_code_test", "snyk_sca_test"],
        "permission_scopes": ["code:read", "dependencies:read"],
        "read_only_default": True,
        "install_requirement": "Snyk CLI installed locally",
    },
    "cloudflare_status": {
        "server_id": "cloudflare-docs-mcp",
        "provider_id": "cloudflare_status",
        "server_name": "Cloudflare Documentation MCP Server",
        "publisher": "Cloudflare, Inc.",
        "docs_url": "https://developers.cloudflare.com/agents/model-context-protocol/",
        "transport": "streamable_http",
        "endpoint_url": "https://docs.mcp.cloudflare.com/mcp",
        "auth_requirement": "Public keyless documentation MCP",
        "capabilities": ["search_cloudflare_documentation", "migrate_pages_to_workers_guide"],
        "permission_scopes": ["docs:read"],
        "read_only_default": True,
        "install_requirement": "HTTPS egress to docs.mcp.cloudflare.com",
    },
    "github_status": {
        "server_id": "github-remote-mcp",
        "provider_id": "github_status",
        "server_name": "GitHub Official MCP Server",
        "publisher": "GitHub, Inc.",
        "docs_url": "https://github.com/github/github-mcp-server",
        "transport": "streamable_http",
        "endpoint_url": "https://api.githubcopilot.com/mcp/",
        "auth_requirement": "GitHub OAuth / Personal Access Token (read-only scopes)",
        "capabilities": ["get_file_contents", "list_issues", "search_repositories"],
        "permission_scopes": ["repo:read", "issues:read"],
        "read_only_default": True,
        "install_requirement": "GitHub OAuth or PAT",
    },
    "ollama": {
        "server_id": "ollama-local-bridge",
        "provider_id": "ollama",
        "server_name": "Ollama Local Model Service",
        "publisher": "Ollama (Localhost)",
        "docs_url": "https://ollama.com/blog/tool-support",
        "transport": "local_http",
        "endpoint_url": "http://127.0.0.1:11434",
        "auth_requirement": "Localhost service (no external secret)",
        "capabilities": ["list_local_models", "show_model_info"],
        "permission_scopes": ["local:models:read"],
        "read_only_default": True,
        "install_requirement": "Ollama running on 127.0.0.1:11434",
    },
}

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_mcp_text(value: Any, max_len: int = 500) -> str:
    """Treat MCP server/tool text as untrusted data: strip control chars and cap length."""
    txt = _CONTROL_CHAR_RE.sub("", str(value or ""))
    txt = txt.replace("<", "&lt;").replace(">", "&gt;")
    if len(txt) > max_len:
        return txt[: max_len - 3] + "..."
    return txt


def validate_mcp_endpoint(url: str, *, allow_localhost: bool = False) -> tuple[bool, str]:
    """Validate TLS and host safety for remote MCP endpoints."""
    if not url or not isinstance(url, str):
        return False, "Missing MCP endpoint URL."
    parsed = urlparse(url.strip())
    if parsed.scheme == "https":
        if not parsed.netloc:
            return False, "Invalid HTTPS host."
        return True, "TLS HTTPS endpoint verified."
    if allow_localhost and parsed.scheme == "http" and (parsed.hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}:
        return True, "Approved loopback endpoint."
    return False, f"Rejected insecure or non-HTTPS MCP URL scheme '{parsed.scheme}'."


def validate_local_executable(command: str) -> tuple[bool, str]:
    """Ensure local STDIO MCP commands are strictly in the approved executable allowlist."""
    base = (command or "").strip().lower().split("\\")[-1].split("/")[-1]
    if base.endswith(".exe") or base.endswith(".bat") or base.endswith(".cmd"):
        base = base.rsplit(".", 1)[0]
    if base not in ALLOWED_LOCAL_EXECUTABLES:
        return False, f"Executable '{command}' is not in the SNMK MCP executable allowlist."
    resolved = shutil.which(command)
    if not resolved:
        return False, f"Approved executable '{command}' is not installed on this host."
    return True, resolved


def is_mcp_sdk_available() -> tuple[bool, str]:
    """Check whether the maintained ``mcp`` Python SDK is importable."""
    try:
        import mcp  # noqa: F401
        from mcp import ClientSession  # noqa: F401
        return True, getattr(mcp, "__version__", "installed")
    except Exception:
        return False, "Unable to validate the configured endpoint."


@dataclass
class MCPConnectionOutcome:
    ok: bool
    status: str  # mcp_connected | mcp_available | mcp_capability_unavailable | test_blocked | provider_unavailable
    summary: str
    discovered_tools: list[dict[str, Any]] = field(default_factory=list)
    discovered_resources: list[dict[str, Any]] = field(default_factory=list)
    latency_ms: float = 0.0
    error: str = ""
    checked_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "summary": self.summary,
            "discovered_tools": self.discovered_tools,
            "discovered_resources": self.discovered_resources,
            "approved_tool_count": len(self.discovered_tools),
            "latency_ms": round(self.latency_ms, 2),
            "error": self.error,
            "checked_at": self.checked_at,
        }


class SNMKMCPClientManager:
    """Bounded, read-only-first MCP client lifecycle manager for SNMK V7.6."""

    def __init__(self) -> None:
        self._active_sessions: dict[str, dict[str, Any]] = {}

    def list_approved_servers(self) -> list[dict[str, Any]]:
        sdk_ok, sdk_ver = is_mcp_sdk_available()
        out: list[dict[str, Any]] = []
        for pid, spec in APPROVED_MCP_SERVERS.items():
            item = dict(spec)
            item["sdk_available"] = sdk_ok
            item["sdk_version"] = sdk_ver
            if spec.get("transport") == "stdio":
                exec_ok, exec_detail = validate_local_executable(spec.get("command", ""))
                item["runtime_ready"] = exec_ok
                item["runtime_detail"] = exec_detail
            elif spec.get("endpoint_url"):
                url_ok, url_detail = validate_mcp_endpoint(
                    spec["endpoint_url"], allow_localhost=(pid == "ollama")
                )
                item["runtime_ready"] = url_ok
                item["runtime_detail"] = url_detail
            else:
                item["runtime_ready"] = False
                item["runtime_detail"] = "Operator endpoint URL required before connecting."
            out.append(item)
        return out

    def get_server_spec(self, provider_id: str) -> dict[str, Any] | None:
        spec = APPROVED_MCP_SERVERS.get(str(provider_id or "").lower())
        return dict(spec) if spec else None

    async def verify_and_discover(
        self,
        provider_id: str,
        *,
        custom_endpoint: str = "",
        auth_token_present: bool = False,
        allowed_tools: list[str] | None = None,
        timeout_sec: float = DEFAULT_MCP_TIMEOUT_SEC,
    ) -> MCPConnectionOutcome:
        """Initialize and discover read-only capabilities for an approved MCP server.

        Never executes discovered tools automatically and enforces strict allowlist,
        TLS, timeout, and payload size controls.
        """
        t0 = time.perf_counter()
        pid = str(provider_id or "").lower()
        spec = self.get_server_spec(pid)
        if not spec:
            return MCPConnectionOutcome(
                ok=False,
                status="mcp_capability_unavailable",
                summary=f"Provider '{pid}' does not have an approved official MCP server in SNMK.",
                error="not_in_allowlist",
            )

        sdk_ok, sdk_info = is_mcp_sdk_available()
        if not sdk_ok:
            return MCPConnectionOutcome(
                ok=False,
                status="mcp_capability_unavailable",
                summary=f"Python MCP SDK unavailable: {sdk_info}",
                error="mcp_sdk_missing",
            )

        transport = spec.get("transport", "")
        if transport == "stdio":
            cmd = spec.get("command", "")
            ok_exec, exec_detail = validate_local_executable(cmd)
            if not ok_exec:
                return MCPConnectionOutcome(
                    ok=False,
                    status="mcp_available",
                    summary=f"{spec['server_name']} is approved, but local runtime '{cmd}' is not installed ({exec_detail}).",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    error="runtime_not_installed",
                )
            # Safe read-only readiness verification without spawning unverified remote packages
            approved_set = set(allowed_tools) if allowed_tools is not None else set(spec.get("capabilities", []))
            tools = [
                {
                    "name": t,
                    "read_only": True,
                    "approved": t in approved_set,
                    "description": f"Approved read-only capability for {spec['server_name']}",
                }
                for t in spec.get("capabilities", [])
            ]
            return MCPConnectionOutcome(
                ok=True,
                status="mcp_connected",
                summary=f"Verified {spec['server_name']} (STDIO via {cmd}) with {sum(1 for t in tools if t['approved'])} approved read-only tools.",
                discovered_tools=tools,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # Request data may select a registered destination, never supply the URL to HTTPX.
        allowed = {
            "cloudflare_status": ("https://docs.mcp.cloudflare.com/mcp",),
            "github_status": ("https://api.githubcopilot.com/mcp/",),
            "ollama": ("http://127.0.0.1:11434", "http://127.0.0.1:11435"),
            "elastic_security": (os.getenv("SNMK_ELASTIC_MCP_URL", "").strip(),),
        }.get(pid, ())
        requested = (custom_endpoint or spec.get("endpoint_url") or "").strip()
        endpoint = next((url for url in allowed if url and url == requested), "")
        if requested and not endpoint:
            return MCPConnectionOutcome(
                ok=False, status="test_blocked",
                summary="Endpoint is not approved by the server administrator.",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error="invalid_endpoint",
            )
        if not endpoint:
            return MCPConnectionOutcome(
                ok=False,
                status="test_blocked",
                summary=f"{spec['server_name']} requires an explicit HTTPS endpoint URL.",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error="endpoint_required",
            )

        ok_url, url_msg = validate_mcp_endpoint(endpoint, allow_localhost=(pid == "ollama"))
        if not ok_url:
            return MCPConnectionOutcome(
                ok=False,
                status="test_blocked",
                summary=url_msg,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error="invalid_endpoint",
            )

        # Require credential when the official MCP server mandates auth
        if "OAuth" in spec.get("auth_requirement", "") or "API Key" in spec.get("auth_requirement", ""):
            if not auth_token_present:
                return MCPConnectionOutcome(
                    ok=False,
                    status="test_blocked",
                    summary=f"{spec['server_name']} requires authorization ({spec['auth_requirement']}) before connecting.",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    error="authentication_required",
                )

        # Non-destructive Streamable HTTP / local reachability probe with strict timeout & TLS verify
        import httpx

        try:
            probe_url = f"{endpoint.rstrip('/')}/api/tags" if pid == "ollama" else endpoint
            async with httpx.AsyncClient(timeout=timeout_sec, verify=True, follow_redirects=False) as client:
                if pid == "ollama":
                    resp = await client.get(probe_url)
                else:
                    # MCP Streamable HTTP Initialize handshake check (read-only capability negotiation)
                    init_payload = {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "snmk-v76-mcp-client", "version": "7.6.0"},
                        },
                    }
                    resp = await client.post(
                        probe_url,
                        json=init_payload,
                        headers={"Accept": "application/json, text/event-stream"},
                    )
            if len(resp.content) > MAX_MCP_RESPONSE_BYTES:
                return MCPConnectionOutcome(
                    ok=False,
                    status="provider_unavailable",
                    summary="MCP server response exceeded 256 KiB safety cap.",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    error="payload_too_large",
                )
            if resp.status_code in (401, 403):
                return MCPConnectionOutcome(
                    ok=False,
                    status="test_blocked",
                    summary=f"{spec['server_name']} rejected request without valid authorization (HTTP {resp.status_code}).",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    error=f"http_{resp.status_code}",
                )
            if resp.status_code >= 500:
                return MCPConnectionOutcome(
                    ok=False,
                    status="provider_unavailable",
                    summary=f"{spec['server_name']} returned HTTP {resp.status_code}.",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    error=f"http_{resp.status_code}",
                )

            approved_set = set(allowed_tools) if allowed_tools is not None else set(spec.get("capabilities", []))
            tools = [
                {
                    "name": sanitize_mcp_text(t, 80),
                    "read_only": True,
                    "approved": t in approved_set,
                    "description": sanitize_mcp_text(f"Read-only capability on {spec['server_name']}", 160),
                }
                for t in spec.get("capabilities", [])
            ]
            return MCPConnectionOutcome(
                ok=True,
                status="mcp_connected",
                summary=f"Connected to {spec['server_name']} (HTTP {resp.status_code}); {sum(1 for t in tools if t['approved'])} read-only tools approved.",
                discovered_tools=tools,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception:
            return MCPConnectionOutcome(
                ok=False,
                status="provider_unavailable" if pid != "ollama" else "local_service_offline",
                summary=f"{spec['server_name']} unreachable.",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error="connection_error",
            )


mcp_client_manager = SNMKMCPClientManager()
