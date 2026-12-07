"""
SNMK Evidence Store
===================
Turns finding evidence into addressable, integrity-checked records.

Rules:
* Every record is redacted BEFORE it is stored or displayed.
* Each record carries the SHA-256 of the stored (already redacted) content.
  That hash proves the stored content has not changed since collection; it
  does NOT prove that the evidence is truthful.
* Records are attributed to their finding/scan/endpoint and never overwrite
  each other (one row per observation).
"""

from __future__ import annotations

import datetime
import hashlib
import uuid
from typing import Any

from pydantic import BaseModel, Field

from core.app_security import redact_sensitive_evidence

EVIDENCE_TYPES = ("REQUEST", "RESPONSE", "POC", "SCANNER_OUTPUT")
MAX_CONTENT_CHARS = 20000


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha256_text(text: str) -> str:
    """Hash of exactly what is stored (UTF-8, replacement for bad bytes)."""
    return hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest()


class EvidenceRecord(BaseModel):
    id: str = Field(default_factory=lambda: f"ev_{uuid.uuid4().hex[:12]}")
    finding_id: str
    scan_id: str | None = None
    asset: str | None = None
    endpoint: str | None = None
    http_method: str | None = None
    http_status_code: int | None = None
    response_time_ms: float | None = None
    evidence_type: str = "SCANNER_OUTPUT"
    source: str = "SNMK"
    source_version: str | None = None
    collected_at: str = Field(default_factory=_utc_now)
    content: str = ""
    content_sha256: str = ""
    collection_status: str = "COLLECTED"  # COLLECTED, REDACTED, EMPTY, FAILED
    integrity_verified: bool | None = None


def _field(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def build_evidence_from_finding(finding: Any, source: str = "SNMK") -> list[EvidenceRecord]:
    """Creates redacted evidence records from a finding's stored evidence."""
    finding_id = str(_field(finding, "id") or "")
    scan_id = _field(finding, "scan_id")
    endpoint = _field(finding, "endpoint")
    method = _field(finding, "method")
    status = _field(finding, "http_status") or _field(finding, "status_code")
    asset = _field(finding, "affected_asset") or _field(finding, "target_url")

    records: list[EvidenceRecord] = []
    candidates = (
        ("REQUEST", _field(finding, "request_evidence")),
        ("RESPONSE", _field(finding, "response_evidence")),
        ("POC", _field(finding, "poc_curl")),
    )
    for evidence_type, raw in candidates:
        if not raw:
            continue
        original = str(raw)
        redacted = redact_sensitive_evidence(original) or ""
        truncated = len(redacted) > MAX_CONTENT_CHARS
        content = redacted[:MAX_CONTENT_CHARS]
        records.append(EvidenceRecord(
            finding_id=finding_id,
            scan_id=scan_id,
            asset=asset,
            endpoint=endpoint,
            http_method=method,
            http_status_code=int(status) if status not in (None, "") else None,
            evidence_type=evidence_type,
            source=source,
            content=content,
            content_sha256=sha256_text(content),
            collection_status="REDACTED" if truncated else "COLLECTED",
        ))
    if not records:
        records.append(EvidenceRecord(
            finding_id=finding_id,
            scan_id=scan_id,
            asset=asset,
            endpoint=endpoint,
            http_method=method,
            evidence_type="SCANNER_OUTPUT",
            source=source,
            content="",
            content_sha256=sha256_text(""),
            collection_status="EMPTY",
        ))
    return records


def verify_integrity(record: dict[str, Any]) -> bool:
    """True when the stored content still matches its recorded hash."""
    return sha256_text(record.get("content") or "") == record.get("content_sha256")
