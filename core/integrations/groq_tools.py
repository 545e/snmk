"""Groq configuration, read-only function calling, and structured-output helpers.

Security posture (Sections 83/90/91/97 of the Groq integration spec):
- Env config is validated and clamped; credentials never leave server side.
- Function calling is an explicit read-only allowlist. Arguments are
  treated as untrusted, strictly schema-validated, role- and
  workspace-checked, time- and size-bounded. No shell/SQL/filesystem/
  credential/network functions exist here.
- Remote MCP is disabled by default and no MCP server is registered by
  this module.
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any

DEFAULT_BASE_URL = "https://api.groq.com/openai/v1"

READ_ONLY_ROLES = frozenset({"admin", "operator"})


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(int(os.getenv(name, "") or default), hi))
    except (TypeError, ValueError):
        return default


def groq_config() -> dict[str, Any]:
    """Validated GROQ_* environment configuration (no secrets included)."""
    base_url = (os.getenv("GROQ_BASE_URL") or DEFAULT_BASE_URL).strip().rstrip("/")
    return {
        "enabled": _env_bool("GROQ_ENABLED", False),
        "base_url": base_url or DEFAULT_BASE_URL,
        "default_model": (os.getenv("GROQ_DEFAULT_MODEL") or "").strip(),
        "timeout_seconds": _env_int("GROQ_TIMEOUT_SECONDS", 45, 5, 120),
        "max_retries": _env_int("GROQ_MAX_RETRIES", 2, 0, 5),
        "streaming_enabled": _env_bool("GROQ_STREAMING_ENABLED", True),
        "tool_calling_enabled": _env_bool("GROQ_TOOL_CALLING_ENABLED", False),
        "remote_mcp_enabled": _env_bool("GROQ_REMOTE_MCP_ENABLED", False),
        "external_data_enabled": _env_bool("GROQ_EXTERNAL_DATA_ENABLED", False),
        "auto_fallback_enabled": _env_bool("GROQ_AUTO_FALLBACK_ENABLED", False),
        "api_key_present": bool((os.getenv("GROQ_API_KEY") or "").strip()),
    }


# --------------------------------------------------------------------------
# Read-only function calling (explicit allowlist)
# --------------------------------------------------------------------------
TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "get_model_status": {"type": "object", "properties": {}, "additionalProperties": False},
    "get_tool_availability": {"type": "object", "properties": {}, "additionalProperties": False},
    "get_application_health": {"type": "object", "properties": {}, "additionalProperties": False},
    "get_selected_project_summary": {
        "type": "object",
        "properties": {"workspace": {"type": "string", "maxLength": 64}},
        "additionalProperties": False,
    },
    "get_existing_assessment_summary": {
        "type": "object",
        "properties": {"workspace": {"type": "string", "maxLength": 64}},
        "additionalProperties": False,
    },
    "get_redacted_findings_summary": {
        "type": "object",
        "properties": {"workspace": {"type": "string", "maxLength": 64}},
        "additionalProperties": False,
    },
    "get_report_summary": {
        "type": "object",
        "properties": {"workspace": {"type": "string", "maxLength": 64}},
        "additionalProperties": False,
    },
    "get_forensic_metadata_summary": {
        "type": "object",
        "properties": {"workspace": {"type": "string", "maxLength": 64}},
        "additionalProperties": False,
    },
    "get_application_documentation": {
        "type": "object",
        "properties": {"topic": {"type": "string", "maxLength": 80, "enum": ["providers", "routing", "privacy", "forensics", "malware"]}},
        "additionalProperties": False,
    },
}

TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": name,
            "description": f"Read-only SNMK application function: {name}.",
            "parameters": schema,
        },
    }
    for name, schema in TOOL_SCHEMAS.items()
]

_DOCS = {
    "providers": "Ollama is local/private. GroqCloud and other cloud providers run only when explicitly configured and selected; credentials stay server-side in the encrypted vault.",
    "routing": "Modes: LOCAL_PRIVATE (Ollama/heuristic), GROQ_CLOUD (explicit Groq selection), MANUAL (operator picks a model), APPROVED_AUTOMATIC (only explicitly configured preferences). No silent external fallback.",
    "privacy": "Cloud providers receive only the minimized prompt the operator submits. Evidence files, credentials, GPS and personal data are never transmitted automatically.",
    "forensics": "Digital Forensics is local-first: AI may explain redacted metadata summaries only; originals never leave the machine automatically. AI text is labelled and reviewable.",
    "malware": "Malware explanations cover sanitized, existing analysis results only. Samples are never uploaded automatically and AI text never replaces a detection verdict.",
}


class ToolRejected(ValueError):
    """Raised when a model-requested tool call is not permitted."""


def _check_args(name: str, args: Any, workspace: str | None) -> dict[str, Any]:
    if name not in TOOL_SCHEMAS:
        raise ToolRejected(f"Function '{name}' is not in the read-only allowlist.")
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise ToolRejected("Tool arguments must be a JSON object.")
    schema = TOOL_SCHEMAS[name]
    allowed = set(schema.get("properties", {}))
    extra = set(args) - allowed
    if extra:
        raise ToolRejected(f"Unexpected argument(s): {sorted(extra)}")
    for key, value in args.items():
        spec = schema["properties"][key]
        if spec.get("type") == "string":
            if not isinstance(value, str) or len(value) > spec.get("maxLength", 64):
                raise ToolRejected(f"Argument '{key}' failed validation.")
            if "enum" in spec and value not in spec["enum"]:
                raise ToolRejected(f"Argument '{key}' is not an accepted value.")
    # Workspace boundary: a tool may only describe the caller's workspace.
    if "workspace" in args and workspace is not None and args["workspace"] != workspace:
        raise ToolRejected("Workspace mismatch: cross-workspace reads are denied.")
    return args


async def execute_readonly_tool(
    name: str,
    args: Any,
    *,
    role: str,
    workspace: str | None = None,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Execute one allowlisted read-only function with strict validation."""
    if role not in READ_ONLY_ROLES:
        raise ToolRejected("Read-only AI tools require an admin or operator role.")
    checked = _check_args(name, args, workspace)

    async def _run() -> dict[str, Any]:
        if name == "get_model_status":
            from core.integrations.registry import integration_registry

            summary = integration_registry.get_integrations_summary()
            return {
                "groq_configured": any(
                    str(i.get("provider_id", "")).lower() == "groq"
                    for i in integration_registry.list_configured_integrations()
                ),
                "ai_provider": integration_registry.get_default_ai_provider()
                and integration_registry.get_default_ai_provider().get("provider_id"),
                "connected_count": summary.get("connected"),
            }
        if name == "get_tool_availability":
            from core.scanner_integrations import ScannerIntegrations

            inv = await asyncio.to_thread(ScannerIntegrations.get_tool_inventory)
            return {"tools": {tid: bool(m.get("installed")) for tid, m in inv.items()}}
        if name == "get_application_health":
            from core.database import db as _db
            from core.integrations.registry import integration_registry

            state = await asyncio.to_thread(_db.check_health)
            summary = integration_registry.get_integrations_summary()
            return {
                "database": str(state.get("status", "unknown")).lower(),
                "providers_connected": summary.get("connected"),
                "providers_attention": summary.get("attention_required"),
            }
        if name == "get_application_documentation":
            topic = checked.get("topic", "providers")
            return {"topic": topic, "text": _DOCS.get(topic, _DOCS["providers"])}
        # Remaining allowlisted summaries are count-only (no evidence content,
        # endpoints, titles with payloads, or personal data leaves the server).
        from core.database import db as _db

        findings = await asyncio.to_thread(_db.list_findings)
        by_severity: dict[str, int] = {}
        for f in findings or []:
            sev = getattr(f.severity, "value", str(getattr(f, "severity", "unknown")))
            by_severity[str(sev).upper()] = by_severity.get(str(sev).upper(), 0) + 1
        if name == "get_redacted_findings_summary":
            return {"total_findings": len(findings or []), "by_severity": by_severity}
        if name == "get_forensic_metadata_summary":
            return {
                "note": "Local-first: no evidence files are transmitted. Counts only.",
                "total_findings": len(findings or []),
                "by_severity": by_severity,
            }
        if name in ("get_selected_project_summary", "get_existing_assessment_summary", "get_report_summary"):
            return {
                "workspace": checked.get("workspace"),
                "total_findings": len(findings or []),
                "by_severity": by_severity,
                "critical_high": by_severity.get("CRITICAL", 0) + by_severity.get("HIGH", 0),
            }
        raise ToolRejected(f"Function '{name}' is not in the read-only allowlist.")

    try:
        result = await asyncio.wait_for(_run(), timeout=max(1.0, min(float(timeout_seconds), 30.0)))
    except asyncio.TimeoutError:
        raise ToolRejected("Read-only tool timed out.") from None
    # Hard output bound: serialize and truncate defensively.
    encoded = json.dumps(result, default=str)
    if len(encoded) > 8000:
        return {"truncated": True, "preview": encoded[:8000]}
    return result


def validate_structured_output(raw: Any, schema_model: Any) -> Any:
    """Parse + validate model JSON against a pydantic schema model.

    Returns the validated model instance. Raises ValueError on malformed
    output — callers must reject it safely and never execute it.
    """
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed JSON in structured model output.") from exc
    else:
        data = raw
    if not isinstance(data, dict):
        raise ValueError("Structured model output must be a JSON object.")
    try:
        return schema_model.model_validate(data)
    except Exception as exc:
        raise ValueError("Structured model output failed schema validation.") from exc
