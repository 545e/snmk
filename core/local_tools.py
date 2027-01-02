"""SNMK — Offline Defensive Local Tools (Zero External API Calls).

Provides honest, redacted, offline-capable defensive utilities that work even
when external API keys are unavailable. Clearly discloses reduced coverage vs.
commercial threat-intelligence or cloud-CSPM platforms.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

LOCAL_TOOLS_CATALOG: list[dict[str, Any]] = [
    {
        "id": "security_headers",
        "name": "Security Headers Analyzer",
        "route": "web_security_headers",
        "replaces": ["securityheaders"],
        "requires_api_key": False,
        "offline": True,
        "description": "Offline HTTP response-header analyzer (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) with secret redaction.",
        "limitations": "Analyzes headers only; does not prove exploitability or render pages.",
    },
    {
        "id": "file_forensics",
        "name": "File Forensics",
        "route": "forensics",
        "replaces": ["virustotal", "metadefender", "hybrid_analysis"],
        "requires_api_key": False,
        "offline": True,
        "description": "Static hashes, metadata, file-type identification, and evidence summaries without executing uploaded files.",
        "limitations": "No cloud multi-engine AV reputation or dynamic sandbox detonation.",
    },
    {
        "id": "log_analyzer",
        "name": "Log Analyzer",
        "route": "forensics",
        "replaces": ["splunk", "elastic_security", "ms_sentinel", "wazuh"],
        "requires_api_key": False,
        "offline": True,
        "description": "Reviews imported security logs and summarizes auth failures, HTTP error spikes, and defensive observations.",
        "limitations": "Single-file offline analysis; no centralized SIEM ingestion or live correlation rules.",
    },
    {
        "id": "cloud_config_review",
        "name": "Cloud Configuration Review",
        "route": "api_keys",
        "replaces": ["aws", "azure", "gcp"],
        "requires_api_key": False,
        "offline": True,
        "description": "Reviews user-exported AWS, Azure, and GCP JSON configs with credentials redacted before storage or display.",
        "limitations": "Reviews exported snapshots only; no live cloud inventory or IAM simulation.",
    },
    {
        "id": "threat_intel_viewer",
        "name": "Threat Intelligence Viewer",
        "route": "api_keys",
        "replaces": ["abuseipdb", "alienvault_otx", "urlhaus", "shodan", "censys"],
        "requires_api_key": False,
        "offline": True,
        "description": "Organizes previously obtained indicator reports by source, date, confidence, and verdict.",
        "limitations": "Does not query live external threat feeds or emulate proprietary scores.",
    },
    {
        "id": "ip_info_viewer",
        "name": "IP Information Viewer",
        "route": "map",
        "replaces": ["ipinfo", "ip2location", "ipinfodb"],
        "requires_api_key": False,
        "offline": True,
        "description": "Uses licensed local datasets / public numbering metadata when available. Never claims precise device location.",
        "limitations": "IP metadata represents approximate network region only, never device GPS.",
    },
    {
        "id": "local_ai_assistant",
        "name": "Local AI Assistant (Ollama)",
        "route": "ai_models",
        "replaces": ["openai", "anthropic", "gemini", "groq", "openrouter"],
        "requires_api_key": False,
        "offline": True,
        "description": "Uses locally installed Ollama/Ministral models for explanations and remediation from saved, sanitized evidence.",
        "limitations": "Smaller local models may have lower reasoning depth than frontier cloud models.",
    },
]

_SECRET_KV_RE = re.compile(
    r'((?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|'
    r'private[_-]?key|authorization|bearer|connection[_-]?string|aws_secret_access_key|sas_token|token)'
    r'["\']?\s*[:=]\s*["\']?)([^"\'\s,;}\n]+)',
    re.IGNORECASE,
)
_HTTP_STATUS_RE = re.compile(r'\b(401|403|404|429|500|502|503|504)\b')
_AUTH_FAIL_RE = re.compile(r'(failed password|authentication failed|invalid credentials|unauthorized|access denied|login failed)', re.IGNORECASE)
_PRIVATE_KEY_BLOCK_RE = re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----')


def redact_secrets(text: str) -> tuple[str, int]:
    """Redact common secret values, bearer tokens, and PEM private keys from text."""
    count = 0
    def _pk_sub(_m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "[REDACTED_PRIVATE_KEY]"
    out = _PRIVATE_KEY_BLOCK_RE.sub(_pk_sub, text or "")

    def _kv_sub(m: re.Match[str]) -> str:
        nonlocal count
        val = m.group(2)
        if val == "[REDACTED]":
            return m.group(0)
        count += 1
        return f"{m.group(1)}[REDACTED]"
    out = _SECRET_KV_RE.sub(_kv_sub, out)
    return out, count


def analyze_security_logs(raw_text: str) -> dict[str, Any]:
    """Offline defensive log summary with secret redaction."""
    if not (raw_text or "").strip():
        return {
            "empty": True,
            "source": "local_log_analyzer",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "line_count": 0,
            "status": "UNKNOWN",
            "observations": [],
            "limitations": "No log lines supplied.",
        }
    redacted, redacted_count = redact_secrets(raw_text)
    lines = [ln.strip() for ln in redacted.splitlines() if ln.strip()]
    status_counts: Counter[str] = Counter()
    auth_failures = 0
    errors = 0
    warnings = 0

    for ln in lines:
        low = ln.lower()
        if _AUTH_FAIL_RE.search(ln):
            auth_failures += 1
        if any(tok in low for tok in ("error", "critical", "fatal", "exception", "panic")):
            errors += 1
        elif "warn" in low:
            warnings += 1
        for m in _HTTP_STATUS_RE.finditer(ln):
            status_counts[m.group(1)] += 1

    observations: list[dict[str, str]] = []
    if auth_failures:
        observations.append({
            "severity": "HIGH" if auth_failures >= 5 else "MEDIUM",
            "finding": f"Detected {auth_failures} authentication failure event(s).",
            "recommendation": "Review source accounts, enable MFA, and verify lockout/rate-limiting rules.",
        })
    if status_counts.get("500", 0) + status_counts.get("502", 0) + status_counts.get("503", 0):
        total_5xx = status_counts.get("500", 0) + status_counts.get("502", 0) + status_counts.get("503", 0)
        observations.append({
            "severity": "MEDIUM",
            "finding": f"Observed {total_5xx} HTTP 5xx server error response(s).",
            "recommendation": "Inspect application error handlers and upstream health before exposure.",
        })
    if status_counts.get("429", 0):
        observations.append({
            "severity": "LOW",
            "finding": f"Observed {status_counts['429']} HTTP 429 rate-limit event(s).",
            "recommendation": "Confirm rate-limit thresholds align with expected traffic patterns.",
        })
    if not observations:
        observations.append({
            "severity": "INFO",
            "finding": "No high-signal defensive anomalies matched offline heuristics.",
            "recommendation": "Manually review raw context; heuristic review does not guarantee absence of threats.",
        })

    return {
        "empty": False,
        "source": "local_log_analyzer",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "line_count": len(lines),
        "auth_failures": auth_failures,
        "error_lines": errors,
        "warning_lines": warnings,
        "http_status_counts": dict(status_counts),
        "redacted_count": redacted_count,
        "status": "CONFIRMED_LOCAL_ANALYSIS",
        "observations": observations,
        "evidence_sha256": hashlib.sha256(redacted.encode("utf-8")).hexdigest(),
        "limitations": "Offline heuristic summary only; no external SIEM correlation or live threat feeds.",
    }


def review_cloud_config(raw_text: str, cloud_provider: str = "auto") -> dict[str, Any]:
    """Offline review of user-exported AWS/Azure/GCP JSON config with secret redaction."""
    if not (raw_text or "").strip():
        return {
            "empty": True,
            "source": "local_cloud_config_review",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cloud_provider": cloud_provider,
            "status": "UNKNOWN",
            "findings": [],
            "limitations": "No configuration document supplied.",
        }

    redacted, redacted_count = redact_secrets(raw_text)
    parse_error = None
    parsed: Any = None
    try:
        parsed = json.loads(redacted)
    except json.JSONDecodeError as exc:
        parse_error = f"Malformed JSON at line {exc.lineno}, col {exc.colno}."

    low = redacted.lower()
    detected = cloud_provider.lower()
    if detected == "auto":
        if "statement" in low or "cidr" in low or "arn:aws" in low:
            detected = "aws"
        elif "microsoft." in low or "azure" in low or "networksecuritygroup" in low:
            detected = "azure"
        elif "bindings" in low or "gcp" in low or "google" in low:
            detected = "gcp"
        else:
            detected = "unknown"

    findings: list[dict[str, str]] = []
    if '"0.0.0.0/0"' in redacted or '"::/0"' in redacted:
        findings.append({
            "severity": "HIGH",
            "title": "Unrestricted ingress CIDR (0.0.0.0/0 or ::/0)",
            "recommendation": "Restrict network ingress to explicit trusted IP ranges or private subnets.",
        })
    if '"action": "*"' in low or '"action":"*"' in low or '"*"' in low and '"principal"' in low:
        findings.append({
            "severity": "HIGH",
            "title": "Wildcard IAM permission or principal detected",
            "recommendation": "Apply least-privilege actions and explicit resource/principal ARNs.",
        })
    if any(tok in low for tok in ('"public": true', '"allowpublicaccess": true', '"allusers"', '"allauthenticatedusers"')):
        findings.append({
            "severity": "HIGH",
            "title": "Potential public storage or resource exposure",
            "recommendation": "Disable public access unless explicitly required and document business justification.",
        })
    if any(tok in low for tok in ('"encrypted": false', '"encryption": false', '"httpsonly": false', '"enablehttpsonly": false')):
        findings.append({
            "severity": "MEDIUM",
            "title": "Encryption or HTTPS-only flag disabled",
            "recommendation": "Enable encryption at rest and enforce TLS-only transport.",
        })
    if parse_error:
        findings.append({
            "severity": "INFO",
            "title": "Configuration is not valid JSON (partial text scan performed)",
            "recommendation": f"Fix export syntax: {parse_error}",
        })

    return {
        "empty": False,
        "source": "local_cloud_config_review",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cloud_provider": detected,
        "valid_json": parsed is not None,
        "parse_error": parse_error,
        "redacted_count": redacted_count,
        "status": "CONFIRMED_LOCAL_ANALYSIS" if parsed is not None else "PARTIAL_TEXT_ANALYSIS",
        "findings": findings,
        "evidence_sha256": hashlib.sha256(redacted.encode("utf-8")).hexdigest(),
        "limitations": "Offline snapshot review only; does not query live AWS/Azure/GCP APIs or evaluate effective IAM inheritance.",
    }


def organize_threat_intel_reports(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Organize previously obtained threat-intel reports cleanly with source/date/confidence."""
    if not items:
        return {
            "empty": True,
            "source": "local_threat_intel_viewer",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total": 0,
            "reports": [],
            "by_confidence": {},
            "limitations": "No previously obtained reports supplied.",
        }
    allowed_conf = {"high", "medium", "low", "unknown"}
    normalized: list[dict[str, Any]] = []
    conf_counts: Counter[str] = Counter()
    for raw in items:
        if not isinstance(raw, dict):
            continue
        indicator = str(raw.get("indicator") or "").strip()
        if not indicator:
            continue
        source = str(raw.get("source") or "unknown").strip()
        date = str(raw.get("date") or "unknown").strip()
        conf = str(raw.get("confidence") or "unknown").strip().lower()
        if conf not in allowed_conf:
            conf = "unknown"
        verdict = str(raw.get("verdict") or "unknown").strip().lower()
        notes, _ = redact_secrets(str(raw.get("notes") or ""))
        conf_counts[conf] += 1
        normalized.append({
            "indicator": indicator[:256],
            "source": source[:120],
            "date": date[:40],
            "confidence": conf,
            "verdict": verdict[:40],
            "notes": notes[:500],
        })

    normalized.sort(key=lambda r: r["date"], reverse=True)
    return {
        "empty": len(normalized) == 0,
        "source": "local_threat_intel_viewer",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total": len(normalized),
        "by_confidence": dict(conf_counts),
        "reports": normalized,
        "limitations": "Organizes user-supplied historical reports only; does not query live threat-intelligence providers.",
    }
