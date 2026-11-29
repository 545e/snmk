"""
SNMK Plugin SDK & Standardized Developer Interface
Defines the canonical plugin contract, manifest model, lifecycle states,
permission metadata, and execution result schemas for all SNMK plugins.
"""

from __future__ import annotations

import inspect
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from pydantic import BaseModel, Field, field_validator

from core.time_utils import utc_iso


class PluginCategory(str, Enum):
    """Supported SNMK plugin categories."""

    OWASP = "owasp"
    SECURITY = "security"
    NETWORK = "network"
    AI = "ai"
    DATABASE = "database"
    REPORTING = "reporting"
    API = "api"
    AUTOMATION = "automation"
    AUTH = "auth"
    NOTIFICATION = "notification"


class PluginState(str, Enum):
    """Lifecycle states for managed plugins."""

    DISCOVERED = "discovered"
    VALIDATING = "validating"
    INSTALLED = "installed"
    REGISTERED = "registered"
    DISABLED = "disabled"
    ENABLED = "enabled"
    RUNNING = "running"
    FAILED = "failed"
    UPDATING = "updating"
    UNINSTALLED = "uninstalled"


PERMISSION_METADATA: dict[str, dict[str, str]] = {
    "scan.execute": {"risk": "high", "description": "Execute authorized target scans and probes"},
    "results.read": {"risk": "low", "description": "Read scan findings and telemetry"},
    "network.connect": {"risk": "high", "description": "Open outbound network connections via SNMK scope guard"},
    "filesystem.read_workspace": {"risk": "medium", "description": "Read non-secret files under workspace evidence dirs"},
    "database.read": {"risk": "low", "description": "Read database health and non-secret metadata"},
    "database.write": {"risk": "high", "description": "Perform database backup, validation, or restore operations"},
    "ai.invoke": {"risk": "medium", "description": "Invoke configured LLM providers or reasoning pipelines"},
    "report.generate": {"risk": "low", "description": "Generate structured security reports in supported formats"},
    "notification.send": {"risk": "medium", "description": "Send outbound alerts to configured channels"},
    "automation.trigger": {"risk": "high", "description": "Trigger automated workflow steps subject to approval gates"},
    "config.read": {"risk": "low", "description": "Read sanitized plugin configuration parameters"},
    "process.exec_tool": {"risk": "high", "description": "Execute verified security tool binaries via argument arrays"},
}

ALLOWED_PERMISSIONS = frozenset(PERMISSION_METADATA.keys())
FORBIDDEN_PERMISSIONS = frozenset({
    "*",
    "env.read",
    "secrets.raw",
    "shell.unrestricted",
    "filesystem.root",
    "auth.bypass",
})

_PLUGIN_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9_.-]+)?$")


def parse_semver(version_str: str) -> tuple[int, int, int]:
    """Parse MAJOR.MINOR.PATCH from a version string."""
    match = _SEMVER_RE.match((version_str or "").strip())
    if not match:
        raise ValueError(f"Invalid semantic version: {version_str!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def compare_semver(left: str, right: str) -> int:
    """Return -1, 0, or 1 comparing two semantic versions."""
    l_ver = parse_semver(left)
    r_ver = parse_semver(right)
    if l_ver < r_ver:
        return -1
    if l_ver > r_ver:
        return 1
    return 0


def version_satisfies(installed_version: str, spec: str | None) -> bool:
    """Evaluate simple version constraint expressions like '>= 1.2.0', '== 2.0.0', or '1.0.0'."""
    if not spec or not spec.strip():
        return True
    clauses = [c.strip() for c in spec.split(",") if c.strip()]
    for clause in clauses:
        matched = re.match(r"^(>=|<=|==|!=|>|<)?\s*([0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9_.-]+)?)$", clause)
        if not matched:
            return False
        op = matched.group(1) or ">="
        target_ver = matched.group(2)
        cmp_val = compare_semver(installed_version, target_ver)
        checks = {
            ">=": cmp_val >= 0,
            "<=": cmp_val <= 0,
            "==": cmp_val == 0,
            "!=": cmp_val != 0,
            ">": cmp_val > 0,
            "<": cmp_val < 0,
        }
        if not checks[op]:
            return False
    return True


class PluginManifest(BaseModel):
    """Validated manifest schema for plugin.json / plugin.yaml packages."""

    plugin_id: str | None = Field(default=None, description="Unique identifier; falls back to name when omitted")
    name: str
    display_name: str | None = None
    version: str
    description: str
    category: PluginCategory
    entry_point: str
    minimum_snmk_version: str = "1.0.0"
    permissions: list[str] = Field(default_factory=list)
    configuration_schema: dict[str, Any] = Field(default_factory=dict)
    dependencies: list[str] = Field(default_factory=list)
    binary_dependencies: list[str] = Field(default_factory=list)
    plugin_dependencies: list[str] = Field(default_factory=list)
    enabled_by_default: bool = False
    isolation_mode: str = "inprocess"  # "inprocess" | "subprocess"
    trust_level: str = "builtin"       # "builtin" | "third_party"
    requires_approval: bool = False
    timeout_seconds: float = Field(default=30.0, ge=1.0, le=300.0)
    checksum_sha256: str | None = None
    author: str = "SNMK Engineering"
    homepage: str | None = None

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        clean = (v or "").strip()
        if not _PLUGIN_ID_RE.match(clean):
            raise ValueError(
                f"Invalid plugin name {v!r}: must start with lowercase letter and match ^[a-z][a-z0-9_.-]{{1,63}}$"
            )
        return clean

    @field_validator("plugin_id")
    @classmethod
    def _validate_plugin_id(cls, v: str | None) -> str | None:
        if v is None:
            return None
        clean = v.strip()
        if not _PLUGIN_ID_RE.match(clean):
            raise ValueError(
                f"Invalid plugin_id {v!r}: must start with lowercase letter and match ^[a-z][a-z0-9_.-]{{1,63}}$"
            )
        return clean

    @field_validator("version", "minimum_snmk_version")
    @classmethod
    def _validate_semver(cls, v: str) -> str:
        parse_semver(v)
        return v.strip()

    @field_validator("isolation_mode")
    @classmethod
    def _validate_isolation(cls, v: str) -> str:
        clean = (v or "inprocess").strip().lower()
        if clean not in {"inprocess", "subprocess"}:
            raise ValueError("isolation_mode must be 'inprocess' or 'subprocess'")
        return clean

    @field_validator("trust_level")
    @classmethod
    def _validate_trust(cls, v: str) -> str:
        clean = (v or "builtin").strip().lower()
        if clean not in {"builtin", "third_party"}:
            raise ValueError("trust_level must be 'builtin' or 'third_party'")
        return clean

    @property
    def resolved_id(self) -> str:
        return self.plugin_id or self.name

    @property
    def resolved_display_name(self) -> str:
        return self.display_name or self.name.replace("_", " ").title()


class PluginHealthStatus(BaseModel):
    """Standardized plugin health check output."""

    plugin_id: str
    healthy: bool
    status: str  # HEALTHY | DEGRADED | UNAVAILABLE | MISCONFIGURED | DISABLED
    message: str
    checked_at: str = Field(default_factory=utc_iso)
    details: dict[str, Any] = Field(default_factory=dict)


class PluginExecutionResult(BaseModel):
    """Standardized execution output across all SNMK plugin categories."""

    execution_id: str = ""
    plugin_id: str
    status: str  # COMPLETED | FAILED | DENIED | UNAVAILABLE | DEGRADED
    success: bool
    executed: bool = True
    summary: str = ""
    data: dict[str, Any] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    artifacts: list[dict[str, Any]] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None
    duration_ms: float = 0.0
    started_at: str = Field(default_factory=utc_iso)
    completed_at: str = Field(default_factory=utc_iso)


@dataclass
class PluginContext:
    """Scoped execution context passed to plugins (never exposes raw .env or global secrets)."""

    plugin_id: str
    manifest: PluginManifest
    config: dict[str, Any] = field(default_factory=dict)
    granted_permissions: frozenset[str] = field(default_factory=frozenset)
    workdir: Path | None = None
    timeout_seconds: float = 30.0
    execution_id: str = ""
    actor: str = "system"
    _log_sink: Callable[[str, str], None] | None = None

    def has_permission(self, permission: str) -> bool:
        return permission in self.granted_permissions

    def log(self, message: str, level: str = "INFO") -> None:
        if self._log_sink is not None:
            self._log_sink(level.upper(), message)


def validate_config_against_schema(
    config: dict[str, Any] | None,
    schema: dict[str, Any] | None,
) -> tuple[bool, list[str]]:
    """Validate configuration dict against a JSON-Schema-like configuration_schema."""
    cfg = config or {}
    if not isinstance(cfg, dict):
        return False, ["Configuration payload must be a JSON object"]

    sch = schema or {}
    properties = sch.get("properties") if isinstance(sch, dict) else None
    if not isinstance(properties, dict):
        properties = {}
    required = sch.get("required") if isinstance(sch, dict) else []
    if not isinstance(required, list):
        required = []

    errors: list[str] = []
    for req_key in required:
        val = cfg.get(req_key)
        if val is None or (isinstance(val, str) and not val.strip()):
            errors.append(f"Missing required configuration field: '{req_key}'")

    type_map: dict[str, tuple[type, ...]] = {
        "string": (str,),
        "integer": (int,),
        "number": (int, float),
        "boolean": (bool,),
        "array": (list,),
        "object": (dict,),
    }
    for key, value in cfg.items():
        if value is None:
            continue
        prop_spec = properties.get(key)
        if not prop_spec and sch.get("additionalProperties") is False:
            errors.append(f"Unknown configuration field: '{key}'")
            continue
        if isinstance(prop_spec, dict):
            expected_type = prop_spec.get("type")
            if expected_type == "integer" and isinstance(value, bool):
                errors.append(f"Field '{key}' must be an integer, not boolean")
                continue
            if expected_type in type_map and not isinstance(value, type_map[expected_type]):
                errors.append(f"Field '{key}' must be of type '{expected_type}'")
                continue
            enum_vals = prop_spec.get("enum")
            if isinstance(enum_vals, list) and value not in enum_vals:
                errors.append(f"Field '{key}' must be one of {enum_vals}")
            min_val = prop_spec.get("minimum")
            max_val = prop_spec.get("maximum")
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if min_val is not None and value < min_val:
                    errors.append(f"Field '{key}' must be >= {min_val}")
                if max_val is not None and value > max_val:
                    errors.append(f"Field '{key}' must be <= {max_val}")

    return len(errors) == 0, errors


class BasePlugin(ABC):
    """Canonical SNMK extensible plugin interface."""

    def __init__(self, manifest: PluginManifest):
        self.manifest = manifest
        self.context: PluginContext | None = None
        self.initialized = False

    @property
    def plugin_id(self) -> str:
        return self.manifest.resolved_id

    def initialize(self, context: PluginContext) -> None:
        self.context = context
        self.initialized = True

    def validate_config(self, config: dict[str, Any]) -> tuple[bool, list[str]]:
        return validate_config_against_schema(config, self.manifest.configuration_schema)

    @abstractmethod
    def health_check(self) -> PluginHealthStatus:
        """Verify dependencies, binary/provider readiness, and configuration."""

    @abstractmethod
    async def execute(
        self,
        request: dict[str, Any],
        context: PluginContext | None = None,
    ) -> PluginExecutionResult:
        """Execute plugin behavior and return a standardized PluginExecutionResult."""

    def shutdown(self) -> None:
        self.initialized = False


async def invoke_plugin_execute(
    plugin: BasePlugin,
    request: dict[str, Any],
    context: PluginContext,
) -> PluginExecutionResult:
    """Invoke either sync or async execute() cleanly."""
    fn = plugin.execute
    if inspect.iscoroutinefunction(fn):
        result = await fn(request, context)
    else:
        result = fn(request, context)
        if inspect.isawaitable(result):
            result = await result
    if isinstance(result, PluginExecutionResult):
        return result
    if isinstance(result, dict):
        return PluginExecutionResult(
            plugin_id=plugin.plugin_id,
            status=str(result.get("status", "COMPLETED")),
            success=bool(result.get("success", result.get("status", "COMPLETED") == "COMPLETED")),
            executed=bool(result.get("executed", True)),
            summary=str(result.get("summary", "")),
            data=result.get("data", result),
            findings=result.get("findings", []),
        )
    raise TypeError(f"Plugin '{plugin.plugin_id}' returned unsupported result type: {type(result).__name__}")


PLUGIN_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS plugins (
    plugin_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    version TEXT NOT NULL,
    category TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'builtin',
    state TEXT NOT NULL DEFAULT 'discovered',
    installed INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 0,
    compatible INTEGER NOT NULL DEFAULT 1,
    approved INTEGER NOT NULL DEFAULT 1,
    trust_level TEXT NOT NULL DEFAULT 'builtin',
    isolation_mode TEXT NOT NULL DEFAULT 'inprocess',
    checksum_sha256 TEXT,
    manifest_json TEXT NOT NULL,
    installed_at TEXT,
    updated_at TEXT NOT NULL,
    last_executed_at TEXT,
    last_status TEXT,
    last_duration_ms REAL,
    last_error TEXT,
    health_status TEXT NOT NULL DEFAULT 'UNKNOWN'
);

CREATE TABLE IF NOT EXISTS plugin_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plugin_id TEXT NOT NULL,
    version TEXT NOT NULL,
    checksum_sha256 TEXT,
    manifest_json TEXT NOT NULL,
    released_at TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    UNIQUE (plugin_id, version)
);

CREATE TABLE IF NOT EXISTS plugin_configurations (
    plugin_id TEXT PRIMARY KEY,
    config_json TEXT NOT NULL DEFAULT '{}',
    encrypted_secrets_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS plugin_dependencies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plugin_id TEXT NOT NULL,
    dependency_name TEXT NOT NULL,
    version_spec TEXT NOT NULL,
    dep_type TEXT NOT NULL,
    satisfied INTEGER NOT NULL DEFAULT 0,
    resolved_version TEXT,
    detail TEXT,
    UNIQUE (plugin_id, dependency_name, dep_type)
);

CREATE TABLE IF NOT EXISTS plugin_permissions (
    plugin_id TEXT NOT NULL,
    permission TEXT NOT NULL,
    granted INTEGER NOT NULL DEFAULT 1,
    granted_by TEXT NOT NULL DEFAULT 'system',
    granted_at TEXT NOT NULL,
    PRIMARY KEY (plugin_id, permission)
);

CREATE TABLE IF NOT EXISTS plugin_executions (
    execution_id TEXT PRIMARY KEY,
    plugin_id TEXT NOT NULL,
    trigger_type TEXT NOT NULL DEFAULT 'manual',
    actor TEXT NOT NULL DEFAULT 'system',
    target TEXT,
    status TEXT NOT NULL,
    executed INTEGER NOT NULL DEFAULT 1,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    duration_ms REAL DEFAULT 0.0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT
);

CREATE INDEX IF NOT EXISTS idx_plugin_exec_pid_time
    ON plugin_executions (plugin_id, started_at DESC);

CREATE TABLE IF NOT EXISTS plugin_execution_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    execution_id TEXT NOT NULL,
    plugin_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_plugin_logs_pid_time
    ON plugin_execution_logs (plugin_id, id DESC);

CREATE TABLE IF NOT EXISTS plugin_installation_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plugin_id TEXT NOT NULL,
    action TEXT NOT NULL,
    from_version TEXT,
    to_version TEXT,
    actor TEXT NOT NULL DEFAULT 'system',
    status TEXT NOT NULL DEFAULT 'OK',
    detail TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_plugin_hist_pid_time
    ON plugin_installation_history (plugin_id, id DESC);
"""

