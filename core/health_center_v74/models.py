"""Typed models, enums, version snapshots, and secret redaction for SNMK V7.4 Health Center."""

from __future__ import annotations

import datetime
import hashlib
import re
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from pydantic import BaseModel, ConfigDict, Field

from core.app_security import redact_sensitive_evidence
from core.version import __version__ as APP_VERSION
from core.version import git_info

REGISTRY_VERSION = "7.4.0"
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


class CheckStatus(str, Enum):
    IDLE = "idle"
    PENDING = "pending"
    RUNNING = "running"
    PASSED = "passed"
    WARNING = "warning"
    FAILED = "failed"
    PAUSED = "paused"
    BLOCKED = "blocked"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"
    UNAVAILABLE = "unavailable"
    STALE = "stale"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class CostClass(str, Enum):
    FREE = "free"
    LOCAL_CPU = "local_cpu"
    RATE_LIMITED = "rate_limited"
    PAID_OPTIONAL = "paid_optional"


class SafetyClass(str, Enum):
    READ_ONLY = "read_only"
    SYNTHETIC_FIXTURE = "synthetic_fixture"
    LOCAL_PROBE = "local_probe"
    STATE_CHANGING_ISOLATED = "state_changing_isolated"


class StartupCondition(str, Enum):
    HEALTHY = "Healthy"
    OPERATIONAL_WITH_WARNINGS = "Operational with warnings"
    DEGRADED = "Degraded"
    CRITICAL_UNAVAILABLE = "Critical dependency unavailable"
    INCOMPLETE = "Startup verification incomplete"


class ExecutionMode(str, Enum):
    STARTUP = "startup"
    QUICK = "quick"
    COMPLETE = "complete"
    COMPONENT = "component"
    RECHECK_FAILED = "recheck_failed"
    RECHECK_WARNINGS = "recheck_warnings"
    CUSTOM = "custom"
    POST_UPDATE = "post_update"


def utc_now_iso() -> str:
    """UTC ISO-8601 timestamp with explicit +00:00 timezone offset."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


# Extra secret patterns beyond core.app_security.redact_sensitive_evidence
_EXTRA_SECRET_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bgsk_[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_GROQ_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?bearer\s+)[A-Za-z0-9_\-\.]{10,}"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(x-api-key[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9_\-\.]{8,}"), r"\1[REDACTED_KEY]"),
    (re.compile(r"(?i)(hibp-api-key[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9_\-\.]{8,}"), r"\1[REDACTED_KEY]"),
    (re.compile(r"(?i)(password|passwd|secret_key|encryption_key|master_key|api_key|api_token|client_secret)(\s*[:=]\s*[\"']?)([^\"'\s,;]{4,})"), r"\1\2[REDACTED]"),
]

_SENSITIVE_KEY_SUBSTRINGS = (
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "private_key", "cookie", "authorization", "credential", "master_key",
    "encryption_key", "hibp_key", "passcode", "totp",
)


def redact_text(value: str | None, limit: int = 2000) -> str:
    """Redact credentials/tokens from free text and cap length."""
    if value is None:
        return ""
    cleaned = str(value)
    base_cleaned = redact_sensitive_evidence(cleaned)
    cleaned = base_cleaned if isinstance(base_cleaned, str) else cleaned
    for pat, repl in _EXTRA_SECRET_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned[:limit]


def redact_dict(data: Any, depth: int = 0) -> Any:
    """Recursively redact sensitive keys and string patterns in structured payloads."""
    if depth > 6:
        return "[TRUNCATED]"
    if isinstance(data, dict):
        out: dict[str, Any] = {}
        for k, v in data.items():
            key_s = str(k)
            lower = key_s.lower()
            if any(tok in lower for tok in _SENSITIVE_KEY_SUBSTRINGS) and lower not in (
                "credential_source", "credential_requirement", "credential_available",
                "credentials_configured", "token_count", "max_tokens", "auth_type",
                "auth_required", "auth_enabled", "secret_redaction_active",
                "missing_credentials", "optional_credentials", "has_credentials",
                "password_hashing", "credential_status",
            ):
                if isinstance(v, (bool, int, float)) or v is None:
                    out[key_s] = v
                else:
                    out[key_s] = "[REDACTED]"
            else:
                out[key_s] = redact_dict(v, depth + 1)
        return out
    if isinstance(data, (list, tuple)):
        return [redact_dict(item, depth + 1) for item in data[:200]]
    if isinstance(data, str):
        return redact_text(data)
    if isinstance(data, (bool, int, float)) or data is None:
        return data
    return redact_text(str(data), 500)


class DiagnosticComponentMeta(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    name: str
    icon_key: str
    description: str
    order: int = 100
    category: str = "platform"


class DiagnosticCheckDefinition(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True, extra="forbid")
    id: str
    name: str
    component_id: str
    description: str
    severity: Severity = Severity.MEDIUM
    required_permissions: list[str] = Field(default_factory=lambda: ["admin", "operator", "auditor"])
    execution_method: str = "in_process"
    supported_env: list[str] = Field(default_factory=lambda: ["windows", "linux", "darwin"])
    timeout_sec: float = 15.0
    dependencies: list[str] = Field(default_factory=list)
    cost_class: CostClass = CostClass.FREE
    safety_class: SafetyClass = SafetyClass.READ_ONLY
    evidence_type: str = "runtime_observation"
    repair_id: str | None = None
    doc_ref: str = "docs/FEATURE_PRESERVATION.md"
    tags: list[str] = Field(default_factory=list)
    startup_eligible: bool = False
    quick_eligible: bool = True
    registry_version: str = REGISTRY_VERSION
    optional_config: bool = False
    # Runtime callable is stored separately inside the registry dict, never serialized.


class DiagnosticResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_id: str
    check_id: str
    component_id: str
    check_name: str = ""
    status: CheckStatus
    severity: Severity = Severity.INFO
    summary: str = ""
    expected_result: str = ""
    observed_result: str = ""
    sanitized_details: dict[str, Any] = Field(default_factory=dict)
    started_at: str
    finished_at: str
    duration_ms: float = 0.0
    evidence_reference: str = ""
    error_category: str = ""
    remediation: str = ""
    repair_available: bool = False
    repair_id: str | None = None
    retry_available: bool = True
    source: str = "live"
    application_version: str = APP_VERSION
    verification_status: str = "verified"
    blocked_by: list[str] = Field(default_factory=list)
    optional_config: bool = False
    affected_modules: list[str] = Field(default_factory=list)


class DiagnosticRunRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_id: str
    workspace_id: str = "ws_default"
    mode: str
    status: str  # running | paused | completed | completed_with_warnings | failed | cancelled
    actor: str = "system"
    started_at: str
    finished_at: str | None = None
    duration_ms: float = 0.0
    total_checks: int = 0
    completed_checks: int = 0
    passed: int = 0
    warnings: int = 0
    failed: int = 0
    blocked: int = 0
    skipped: int = 0
    cancelled: int = 0
    unavailable: int = 0
    pending: int = 0
    current_phase: str = "idle"
    current_component: str = ""
    current_check: str = ""
    target_components: list[str] = Field(default_factory=list)
    target_checks: list[str] = Field(default_factory=list)
    application_version: str = APP_VERSION
    git_commit: str = ""
    git_branch: str = ""
    registry_version: str = REGISTRY_VERSION
    frontend_build_id: str = ""
    db_schema_version: str = ""
    dependency_manifest_hash: str = ""
    startup_condition: str = ""
    is_startup: bool = False


class VersionSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")
    application_version: str
    git_commit: str
    git_branch: str
    registry_version: str
    frontend_build_id: str
    db_schema_version: str
    dependency_manifest_hash: str
    captured_at: str


class RepairActionMeta(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repair_id: str
    title: str
    description: str
    category: str
    risk_level: str  # low | medium
    impact_explanation: str
    rollback_guidance: str
    required_permissions: list[str] = Field(default_factory=lambda: ["admin", "operator"])
    target_checks: list[str] = Field(default_factory=list)
    is_allowlisted: bool = True


class RepairPreview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    preview_id: str
    confirm_token: str
    repair_id: str
    check_id: str
    title: str
    description: str
    impact_explanation: str
    rollback_guidance: str
    before_state: dict[str, Any] = Field(default_factory=dict)
    eligible: bool = True
    ineligible_reason: str = ""
    expires_at: str


class RepairExecutionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repair_exec_id: str
    workspace_id: str = "ws_default"
    repair_id: str
    check_id: str
    actor: str
    status: str  # succeeded | failed | ineligible
    before_state: dict[str, Any] = Field(default_factory=dict)
    after_state: dict[str, Any] = Field(default_factory=dict)
    recheck_run_id: str = ""
    recheck_status: str = ""
    summary: str = ""
    started_at: str
    finished_at: str
    duration_ms: float = 0.0


def _sha256_file_short(path: Path) -> str:
    try:
        if not path.is_file():
            return "missing"
        h = hashlib.sha256()
        h.update(path.read_bytes())
        return h.hexdigest()[:16]
    except OSError:
        return "unreadable"


def compute_frontend_build_id() -> str:
    """Stable short digest over core shipped frontend assets."""
    static_dir = PROJECT_ROOT / "web" / "static"
    targets = [
        "index.html",
        "app.js",
        "health-center-v74.js",
        "health-center-v74.css",
        "health-center-icons.js",
        "api-connections-v63.js",
        "api-provider-icons.js",
    ]
    h = hashlib.sha256()
    found = 0
    for name in targets:
        p = static_dir / name
        if p.is_file():
            try:
                st = p.stat()
                h.update(f"{name}:{st.st_size}:{int(st.st_mtime)}".encode("utf-8"))
                found += 1
            except OSError:
                continue
    if found == 0:
        return "unavailable"
    return f"v74-{h.hexdigest()[:12]}"


def get_version_snapshot(db_schema_version: str = "") -> VersionSnapshot:
    gi = git_info()
    req_hash = _sha256_file_short(PROJECT_ROOT / "requirements.txt")
    return VersionSnapshot(
        application_version=APP_VERSION,
        git_commit=gi.get("commit", "unknown"),
        git_branch=gi.get("branch", "unknown"),
        registry_version=REGISTRY_VERSION,
        frontend_build_id=compute_frontend_build_id(),
        db_schema_version=db_schema_version or "unknown",
        dependency_manifest_hash=req_hash,
        captured_at=utc_now_iso(),
    )


CheckCallable = Callable[[dict[str, Any]], Any]
