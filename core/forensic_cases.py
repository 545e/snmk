"""
SNMK Forensic Case & Evidence Management (Autopsy-compatible)
==============================================================
Autopsy/Sleuth Kit performs the forensic ingest; SNMK receives its results.
Autopsy is not embedded or imitated:

* ``detect_autopsy()`` reports the real executable state (or NOT INSTALLED);
* results are imported from an Autopsy-generated export (manual workflow);
* every recovered file is re-hashed by SNMK (the provided hash is only
  compared, never trusted), validated and analyzed with ExifTool;
* recovered GPS stays attached to the recovered file record and is never
  written into network-origin / device tables;
* every action is recorded in an audit log.

Nothing here claims a recovered file exists unless it was actually imported.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
import uuid
from pathlib import Path
from typing import Any

from core.error_sanitizer import safe_log_text

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FORENSIC_ROOT = PROJECT_ROOT / "data" / "forensics_cases"

RECOVERY_TYPES = ("Existing File", "Deleted File Recovered", "Carved File", "Imported Evidence")


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Autopsy detection (truthful, never assumed)
# ---------------------------------------------------------------------------

def detect_autopsy(executable_path: str | None = None) -> dict[str, Any]:
    """Reports whether an Autopsy executable is actually available."""
    configured = (executable_path or os.environ.get("AUTOPSY_EXECUTABLE_PATH") or "").strip()
    candidates: list[str] = []
    if configured:
        candidates.append(configured)
    for pattern_root in (r"C:\Program Files", r"C:\Program Files (x86)"):
        root = Path(pattern_root)
        if root.is_dir():
            for child in sorted(root.glob("Autopsy*")):
                for exe in ("autopsy64.exe", "autopsy.exe"):
                    candidate = child / "bin" / exe
                    if candidate.is_file():
                        candidates.append(str(candidate))

    for candidate in candidates:
        if os.path.isfile(candidate):
            return {
                "installed": True,
                "executable": candidate,
                "version": "detected (Autopsy desktop application)",
                "source": "configured" if candidate == configured else "auto-detected",
                "error": None,
            }

    return {
        "installed": False,
        "executable": configured or None,
        "version": None,
        "source": "configured" if configured else "not configured",
        "error": "AUTOPSY_NOT_INSTALLED",
        "message": (
            "Autopsy was not found. Set AUTOPSY_EXECUTABLE_PATH to autopsy64.exe, "
            "or use the manual result import workflow (Import Results) with an "
            "Autopsy-generated report."
        ),
    }


# ---------------------------------------------------------------------------
# Case management
# ---------------------------------------------------------------------------

def create_case(
    case_name: str,
    examiner: str = "Unassigned",
    assessment_id: str | None = None,
    description: str = "",
    source_reference: str | None = None,
    source_sha256: str | None = None,
) -> dict[str, Any]:
    """Creates a forensic case (evidence stays outside the database)."""
    from core.database import db

    case = {
        "id": f"fc_{uuid.uuid4().hex[:12]}",
        "case_name": case_name.strip() or "Untitled forensic case",
        "examiner": examiner or "Unassigned",
        "assessment_id": assessment_id,
        "description": description or "",
        "source_reference": source_reference,
        "source_sha256": source_sha256,
        "status": "OPEN",
        "ingest_status": "NOT_STARTED",
        "created_at": _utc_now(),
        "updated_at": _utc_now(),
    }
    db.save_forensic_case(case)
    record_audit(case["id"], "CASE_CREATED", examiner, {"case_name": case["case_name"]})
    return case


def record_audit(case_id: str, action: str, actor: str, details: dict[str, Any] | None = None) -> None:
    from core.database import db

    db.add_forensic_audit({
        "id": f"fa_{uuid.uuid4().hex[:12]}",
        "case_id": case_id,
        "action": action,
        "actor": actor or "system",
        "details": json.dumps(details or {}, default=str),
        "created_at": _utc_now(),
    })


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Manual result import (Autopsy export + recovered files)
# ---------------------------------------------------------------------------

SOURCE_TOOL_LABELS = {
    "autopsy": "Autopsy performs the ingest; SNMK only imports and validates its results.",
    "dumpster": "Dumpster exposes no documented public API; files exported from the app are imported manually and re-hashed by SNMK.",
    "photorec": "PhotoRec is signature-based; filenames and directory structure may not be preserved. SNMK re-hashes every recovered file.",
    "manual": "Files were imported manually from an examiner-selected source.",
}


def import_recovered_files(
    case_id: str,
    upload_dir: Path,
    manifest_entries: list[dict[str, Any]],
    actor: str = "Forensic Examiner",
    source_tool: str = "autopsy",
) -> dict[str, Any]:
    """Validates, hashes, analyzes and stores imported recovered files.

    ``upload_dir`` holds the uploaded files; ``manifest_entries`` describes
    each one (never trusted blindly). ``source_tool`` records provenance
    (Autopsy export, Dumpster manual export, PhotoRec output or manual).
    """
    from core.database import db
    from core.metadata_engine import MetadataError, extract_metadata, validate_image

    if source_tool not in SOURCE_TOOL_LABELS:
        raise ValueError(f"Unsupported source tool '{source_tool}'.")

    case = db.get_forensic_case(case_id)
    if not case:
        raise ValueError(f"Forensic case {case_id} not found.")

    root = Path(upload_dir).resolve()
    forensic_root_str = os.path.normpath(os.path.realpath(str(FORENSIC_ROOT)))
    case_dir_str = os.path.normpath(os.path.realpath(str(FORENSIC_ROOT / case_id / "recovered")))
    if not case_dir_str.startswith(forensic_root_str + os.sep):
        raise ValueError("Case directory escapes the forensic root.")
    case_dir = Path(case_dir_str)
    os.makedirs(case_dir_str, exist_ok=True)

    imported: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for entry in manifest_entries or []:
        filename = os.path.basename(str(entry.get("filename") or ""))
        if not filename:
            errors.append({"filename": "", "error": "missing filename"})
            continue
        root_str = os.path.normpath(os.path.realpath(str(root)))
        source_str = os.path.normpath(os.path.realpath(str(root / filename)))
        if not source_str.startswith(root_str + os.sep) or not os.path.isfile(source_str):
            errors.append({"filename": filename, "error": "file not found in the import directory"})
            continue
        source = Path(source_str)

        stored_name = f"{uuid.uuid4().hex[:10]}_{filename}"
        forensic_root_str = os.path.normpath(os.path.realpath(str(FORENSIC_ROOT)))
        stored_str = os.path.normpath(os.path.realpath(str(case_dir / stored_name)))
        if not stored_str.startswith(forensic_root_str + os.sep):
            errors.append({"filename": filename, "error": "destination escapes the forensic root"})
            continue
        stored_path = Path(stored_str)
        shutil.copy2(source, stored_path)

        computed_hash = _sha256(stored_path)
        provided_hash = (entry.get("provided_sha256") or "").strip().lower() or None
        hash_match = None if provided_hash is None else (provided_hash == computed_hash)
        if hash_match is False:
            record_audit(case_id, "HASH_MISMATCH", actor, {"file": filename, "provided": provided_hash, "computed": computed_hash})

        recovery_type = entry.get("recovery_type") or "Imported Evidence"
        if recovery_type not in RECOVERY_TYPES:
            recovery_type = "Imported Evidence"

        file_format = None
        exif_status = "NOT_ANALYZED"
        gps_status = "NOT_APPLICABLE"
        metadata_summary: dict[str, Any] = {}
        recovery_status = "RECOVERED"
        try:
            info = validate_image(str(stored_path), allowed_root=str(FORENSIC_ROOT))
            file_format = info["format"]
            metadata = extract_metadata(str(stored_path), allowed_root=str(FORENSIC_ROOT))
            gps = metadata.get("gps") or {}
            exif_status = "AVAILABLE" if metadata.get("entries") else "NO_METADATA"
            gps_status = "FOUND" if gps.get("valid") else ("INVALID" if gps.get("found") else "NOT_FOUND")
            metadata_summary = {
                "engine": (metadata.get("engine") or {}).get("engine"),
                "entries": len(metadata.get("entries") or []),
                "categories": metadata.get("counts") or {},
                "gps": {
                    "found": bool(gps.get("found")),
                    "valid": bool(gps.get("valid")),
                    "latitude": gps.get("latitude"),
                    "longitude": gps.get("longitude"),
                },
            }
            recovery_status = "VALIDATED"
        except MetadataError as exc:
            exif_status = "NOT_IMAGE" if exc.code in ("METADATA_INVALID_FILE", "METADATA_FORMAT_UNSUPPORTED") else "FAILED"
            recovery_status = "PARTIALLY_CORRUPTED" if exc.code == "METADATA_INVALID_FILE" else "RECOVERED"
            metadata_summary = {"error": exc.code}
        except Exception as exc:  # noqa: BLE001
            exif_status = "FAILED"
            metadata_summary = {"error": safe_log_text(exc)[:200]}

        record = {
            "id": f"rf_{uuid.uuid4().hex[:12]}",
            "case_id": case_id,
            "filename": filename,
            "original_path": entry.get("original_path"),
            "recovery_type": recovery_type,
            "file_format": file_format,
            "file_size": stored_path.stat().st_size,
            "sha256": computed_hash,
            "provided_sha256": provided_hash,
            "hash_match": None if hash_match is None else (1 if hash_match else 0),
            "exif_status": exif_status,
            "gps_status": gps_status,
            "metadata_summary": json.dumps(metadata_summary, default=str),
            "stored_path": str(stored_path),
            "source_reference": entry.get("source_reference") or case.get("source_reference"),
            "recovery_status": recovery_status,
            "imported_at": _utc_now(),
        }
        db.save_recovered_file(record)
        imported.append(record)
        record_audit(case_id, "FILE_IMPORTED", actor, {"file": filename, "sha256": computed_hash, "recovery_status": recovery_status, "source_tool": source_tool})

    ingest_status = "IMPORTED" if imported and not errors else ("PARTIAL" if imported else "FAILED")
    db.update_forensic_case(case_id, {
        "ingest_status": ingest_status,
        "status": "COMPLETED" if ingest_status == "IMPORTED" else "OPEN",
        "updated_at": _utc_now(),
    })
    return {
        "success": bool(imported) and not errors,
        "case_id": case_id,
        "imported": len(imported),
        "errors": errors,
        "ingest_status": ingest_status,
        "files": [
            {k: item[k] for k in ("id", "filename", "file_format", "sha256", "exif_status", "gps_status", "recovery_status")}
            for item in imported
        ],
        "note": (
            f"{SOURCE_TOOL_LABELS[source_tool]} "
            "Hashes are recomputed by SNMK, not trusted from the report."
        ),
    }


# ---------------------------------------------------------------------------
# Re-analysis and reporting
# ---------------------------------------------------------------------------

def analyze_recovered_file(file_id: str) -> dict[str, Any]:
    """Runs the ExifTool analysis again on a stored recovered image."""
    from core.database import db
    from core.metadata_engine import extract_metadata

    record = db.get_recovered_file(file_id)
    if not record:
        raise ValueError(f"Recovered file {file_id} not found.")
    path = record.get("stored_path")
    if not path or not os.path.isfile(path):
        raise ValueError("Stored recovered file is missing from disk.")
    real_path = os.path.normpath(os.path.realpath(path))
    root = os.path.normpath(os.path.realpath(str(FORENSIC_ROOT)))
    if not real_path.startswith(root + os.sep):
        raise ValueError("Stored recovered file is outside the forensic root.")
    metadata = extract_metadata(real_path, allowed_root=str(FORENSIC_ROOT))
    record_audit(record["case_id"], "FILE_ANALYZED", "Forensic Examiner", {"file_id": file_id})
    return {
        "file": {
            "id": record["id"], "filename": record["filename"], "sha256": record["sha256"],
            "recovery_type": record["recovery_type"], "original_path": record["original_path"],
            "recovery_status": record["recovery_status"],
        },
        "metadata": metadata,
        "gps": metadata.get("gps") or {"found": False, "valid": False},
        "source_attribution": "AUTOPSY_RESULT (file) + EXIFTOOL_RESULT (metadata)",
    }


def build_case_report(case_id: str) -> dict[str, Any]:
    """Combined forensic metadata report for one case."""
    from core.database import db

    case = db.get_forensic_case(case_id)
    if not case:
        raise ValueError(f"Forensic case {case_id} not found.")
    files = db.list_recovered_files(case_id=case_id)
    audit = db.list_forensic_audit(case_id)

    with_exif = sum(1 for f in files if f.get("exif_status") == "AVAILABLE")
    with_gps = sum(1 for f in files if f.get("gps_status") == "FOUND")
    not_images = sum(1 for f in files if f.get("exif_status") == "NOT_IMAGE")
    hash_mismatch = sum(1 for f in files if f.get("hash_match") == 0)

    return {
        "success": True,
        "case": case,
        "summary": {
            "recovered_files": len(files),
            "images_with_exif": with_exif,
            "images_with_gps": with_gps,
            "non_image_files": not_images,
            "hash_mismatches": hash_mismatch,
        },
        "recovered_files": files,
        "evidence_actions": audit,
        "autopsy": detect_autopsy(),
        "limitations": [
            "Autopsy performs the ingest; SNMK imports and validates its results.",
            "A hash proves the stored content matches the recorded hash, not its origin.",
            "Deleted-file recovery depends on unallocated data and is never guaranteed.",
            "Image GPS is kept with the recovered file record only; it is not network intelligence.",
        ],
        "generated_at": _utc_now(),
    }


def render_case_report_html(report: dict[str, Any]) -> str:
    import html

    case = report.get("case") or {}
    summary = report.get("summary") or {}
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(f.get('filename')))}</td>"
        f"<td>{html.escape(str(f.get('recovery_type')))}</td>"
        f"<td>{html.escape(str(f.get('file_format') or 'n/a'))}</td>"
        f"<td>{html.escape(str(f.get('sha256')))}</td>"
        f"<td>{html.escape(str(f.get('exif_status')))}</td>"
        f"<td>{html.escape(str(f.get('gps_status')))}</td>"
        "</tr>"
        for f in report.get("recovered_files", [])
    )
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>SNMK Forensic Metadata Report</title>
<style>body{{font-family:Arial,sans-serif;background:#0b0f17;color:#e6edf3;padding:24px}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #334155;padding:6px 8px;font-size:12.5px;text-align:left}}
th{{background:#1e293b}}</style></head>
<body>
<h1>SNMK Forensic Metadata Report</h1>
<p>Case: <b>{html.escape(str(case.get('case_name')))}</b> ({html.escape(str(case.get('id')))}) &middot; Examiner: {html.escape(str(case.get('examiner')))} &middot; Generated: {html.escape(str(report.get('generated_at')))}</p>
<p>Recovered files: <b>{summary.get('recovered_files', 0)}</b> &middot; With EXIF: {summary.get('images_with_exif', 0)} &middot; With GPS: {summary.get('images_with_gps', 0)} &middot; Hash mismatches: {summary.get('hash_mismatches', 0)}</p>
<table><thead><tr><th>File</th><th>Recovery type</th><th>Format</th><th>SHA-256</th><th>EXIF</th><th>GPS</th></tr></thead>
<tbody>{rows}</tbody></table>
<h2>Limitations</h2>
<ul>{''.join(f'<li>{html.escape(item)}</li>' for item in report.get('limitations', []))}</ul>
</body></html>"""
