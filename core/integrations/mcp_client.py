"""SNMK V7.6 — Approved MCP Client Manager & Security Guard.

Uses the official ``mcp`` Python SDK (when available) with strict server
allowlisting, explicit executable allowlisting, read-only default operation,
TLS verification, response size caps, timeouts, and untrusted-output sanitization.
Never fabricates MCP server availability or executes arbitrary commands.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import sys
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
    try:
        parsed = urlparse(url.strip())
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return False, "Invalid MCP URL."
    if not host or parsed.username or parsed.password or parsed.query or parsed.fragment:
        return False, "MCP endpoints must not contain credentials, queries or fragments."
    if parsed.scheme == "https":
        if port not in (None, 443) or host.lower() == "localhost":
            return False, "Rejected non-standard or local HTTPS endpoint."
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None and not address.is_global:
            return False, "Rejected non-public MCP endpoint."
        return True, "HTTPS endpoint syntax accepted."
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
    if sys.version_info < (3, 11):
        return False, "MCP verification requires Python 3.11 or newer."
    try:
        import mcp  # noqa: F401
        from mcp import ClientSession  # noqa: F401
        return True, getattr(mcp, "__version__", "installed")
    except Exception as exc:
        return False, str(exc)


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
            "approved_tool_count": sum(bool(t.get("approved")) for t in self.discovered_tools),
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

    async def _discover_session(self, session: Any, spec: dict[str, Any], allowed_tools: list[str] | None) -> list[dict[str, Any]]:
        """Discover actual protocol tools, not static catalog entries. Never invoke tools."""
        await session.initialize()
        catalog = set(spec.get("capabilities", []))
        approved = catalog.intersection(allowed_tools if allowed_tools is not None else catalog)
        discovered = []
        cursor = None
        seen_cursors = set()
        total_bytes = 0
        for _ in range(5):
            page = await session.list_tools(cursor=cursor)
            total_bytes += len(page.model_dump_json().encode("utf-8"))
            if total_bytes > MAX_MCP_RESPONSE_BYTES:
                raise ValueError("MCP discovery payload exceeded safety cap.")
            for tool in page.tools:
                if len(discovered) >= 100:
                    raise ValueError("MCP discovery exceeded 100 tools.")
                ann = tool.annotations
                read_only = tool.name in catalog and not (
                    ann and (ann.readOnlyHint is False or ann.destructiveHint is True)
                )
                discovered.append({
                    "name": sanitize_mcp_text(tool.name, 80),
                    "description": sanitize_mcp_text(tool.description, 500),
                    "read_only": read_only,
                    "approved": read_only and tool.name in approved,
                    "input_schema": sanitize_mcp_text(json.dumps(tool.inputSchema, ensure_ascii=True), 3000),
                    "source": "mcp_protocol",
                })
            cursor = page.nextCursor
            if not cursor:
                return discovered
            if cursor in seen_cursors:
                raise ValueError("Repeated MCP pagination cursor.")
            seen_cursors.add(cursor)
        raise ValueError("MCP discovery exceeded page limit.")

    async def verify_and_discover(
        self,
        provider_id: str,
        *,
        custom_endpoint: str = "",
        auth_token_present: bool = False,
        auth_token: str = "",
        allowed_tools: list[str] | None = None,
        timeout_sec: float = DEFAULT_MCP_TIMEOUT_SEC,
    ) -> MCPConnectionOutcome:
        """Connect and verify actual MCP metadata; never call discovered tools."""
        t0 = time.perf_counter()
        pid = str(provider_id or "").lower()
        spec = self.get_server_spec(pid)

        def outcome(ok: bool, status: str, summary: str, error: str = "", tools: list | None = None) -> MCPConnectionOutcome:
            return MCPConnectionOutcome(ok=ok, status=status, summary=summary, error=error,
                                        discovered_tools=tools or [], latency_ms=(time.perf_counter()-t0)*1000)

        if not spec:
            return outcome(False, "mcp_capability_unavailable", "No approved MCP server.", "not_in_allowlist")
        transport = spec["transport"]
        endpoint = str(spec.get("endpoint_url") or "").strip()
        if pid == "elastic_security":
            endpoint = os.environ.get("SNMK_MCP_ELASTIC_ENDPOINT", "").strip()
        # Browser input cannot redirect an authenticated request to another origin.
        if custom_endpoint and custom_endpoint.strip().rstrip("/") != endpoint.rstrip("/"):
            return outcome(False, "test_blocked", "Endpoint must match the approved server-side configuration.", "endpoint_not_approved")
        if transport != "stdio":
            valid, reason = validate_mcp_endpoint(endpoint, allow_localhost=(pid == "ollama"))
            if not valid:
                return outcome(False, "test_blocked", reason, "invalid_endpoint")
        if pid in {"github_status", "elastic_security"} and not auth_token:
            return outcome(False, "test_blocked", "A real provider credential is required for MCP.", "authentication_required")
        if sys.version_info < (3, 11):
            return outcome(False, "mcp_capability_unavailable", "Connection verification requires Python 3.11 or newer.", "unsupported_python")
        if transport != "local_http":
            sdk_ok, _ = is_mcp_sdk_available()
            if not sdk_ok:
                return outcome(False, "mcp_capability_unavailable", "Python MCP SDK unavailable.", "mcp_sdk_missing")

        import httpx

        try:
            async with asyncio.timeout(min(max(timeout_sec, 1), 30)):
                if transport == "local_http":
                    # Ollama REST is not an MCP server. Never label it MCP connected.
                    async with httpx.AsyncClient(timeout=timeout_sec, follow_redirects=False, trust_env=False) as client:
                        async with client.stream("GET", endpoint.rstrip("/") + "/api/tags") as response:
                            response.raise_for_status()
                            body = bytearray()
                            async for chunk in response.aiter_bytes():
                                body.extend(chunk)
                                if len(body) > MAX_MCP_RESPONSE_BYTES:
                                    raise ValueError("Local response exceeded safety cap.")
                    data = json.loads(body)
                    if not isinstance(data, dict) or not isinstance(data.get("models"), list):
                        raise ValueError("Invalid Ollama models response.")
                    return outcome(True, "local_connected", "Verified local Ollama REST service; not an MCP server.")

                from mcp import ClientSession, StdioServerParameters

                if transport == "stdio":
                    command = spec.get("command", "")
                    ready, resolved = validate_local_executable(command)
                    if not ready:
                        return outcome(False, "mcp_available", "Approved local runtime is not installed.", "runtime_not_installed")
                    # Never download or execute unpinned packages from a connection test.
                    if pid != "snyk":
                        return outcome(False, "mcp_available", "Install and pin an approved local MCP server before verifying.", "pinned_server_required")
                    from mcp.client.stdio import stdio_client
                    import io
                    env = {"SNYK_TOKEN": auth_token} if auth_token else {}
                    params = StdioServerParameters(command=resolved, args=spec["args"], env=env)
                    async with stdio_client(params, errlog=io.StringIO()) as (read, write):
                        async with ClientSession(read, write) as session:
                            tools = await self._discover_session(session, spec, allowed_tools)
                else:
                    from core.integrations.endpoint_policy import validate_integration_endpoint
                    from mcp.client.streamable_http import streamable_http_client
                    # Resolve and reject restricted addresses before opening a remote session.
                    await asyncio.to_thread(validate_integration_endpoint, endpoint, pid)
                    headers = {}
                    if auth_token:
                        prefix = "ApiKey" if pid == "elastic_security" else "Bearer"
                        headers["Authorization"] = f"{prefix} {auth_token}"
                    async with httpx.AsyncClient(headers=headers, timeout=timeout_sec, verify=True,
                                                 follow_redirects=False, trust_env=False) as client:
                        async with streamable_http_client(endpoint, http_client=client) as (read, write, _):
                            async with ClientSession(read, write) as session:
                                tools = await self._discover_session(session, spec, allowed_tools)
                approved_count = sum(bool(t["approved"]) for t in tools)
                return outcome(True, "mcp_connected",
                               f"MCP protocol verified: {len(tools)} discovered; {approved_count} approved read-only tools.", tools=tools)
        except TimeoutError:
            return outcome(False, "provider_unavailable", "MCP verification timed out.", "timeout")
        except Exception:
            # SDK and HTTP errors may contain headers or token-bearing server responses.
            # Do not expose raw exceptions to logs, the DB or the browser.
            return outcome(False, "provider_unavailable" if pid != "ollama" else "local_service_offline",
                           "Connection or protocol verification failed; check authorization, endpoint and service.", "verification_failed")


mcp_client_manager = SNMKMCPClientManager()
