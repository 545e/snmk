"""SNMK V7.8 — Assessment Integrity, Scope, Deduplication & Analyst Review API."""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field

from core.app_security import require_role
from core.assessment_integrity import (
    CONFIDENCE_STATES,
    audit_database_integrity,
    build_integrity_review,
    get_latest_reviews,
    record_analyst_review,
)
from core.database import db

router = APIRouter(
    prefix="/api/v1",
    tags=["Assessment Integrity"],
    dependencies=[Depends(require_role(["admin", "operator"]))],
)


class AnalystReviewRequest(BaseModel):
    updated_status: str = Field(min_length=3, max_length=40)
    justification: str = Field(min_length=3, max_length=2000)
    evidence_reference: str = Field(default="", max_length=500)
    reviewer: str = Field(default="analyst", max_length=120)


@router.get("/integrity/database")
async def get_database_integrity() -> dict[str, Any]:
    with db.get_connection() as conn:
        return audit_database_integrity(conn)


@router.get("/assessments/{scan_id}/integrity")
async def get_assessment_integrity(scan_id: str) -> dict[str, Any]:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Assessment not found")
    findings = db.list_findings(scan_id)
    http_txns = db.list_http_transactions(scan_id=scan_id, limit=500)
    ev_dir = os.path.join("data", "scan_evidence", scan_id)
    ev_files = sorted(os.listdir(ev_dir)) if os.path.isdir(ev_dir) else []
    with db.get_connection() as conn:
        reviews = get_latest_reviews(conn, scan_id)
    return build_integrity_review(
        scan=scan,
        findings=findings,
        http_txns=http_txns,
        evidence_files=ev_files,
        latest_reviews=reviews,
    )


@router.post("/assessments/{scan_id}/findings/{finding_id}/review")
async def submit_finding_review(scan_id: str, finding_id: str, body: AnalystReviewRequest) -> dict[str, Any]:
    if body.updated_status not in CONFIDENCE_STATES:
        raise HTTPException(status_code=400, detail=f"Invalid confidence status: {body.updated_status}")
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Assessment not found")
    findings = db.list_findings(scan_id)
    target_finding = next((f for f in findings if str(f.id) == str(finding_id)), None)
    if not target_finding:
        raise HTTPException(status_code=404, detail="Finding not found in assessment")
    orig_status = getattr(target_finding, "poc_verification_state", None) or "NEEDS_REVIEW"
    with db.get_connection() as conn:
        rec = record_analyst_review(
            conn=conn,
            scan_id=scan_id,
            finding_id=finding_id,
            reviewer=body.reviewer,
            original_status=str(orig_status),
            updated_status=body.updated_status,
            justification=body.justification,
            evidence_reference=body.evidence_reference,
        )
    return {"status": "recorded", "review": rec}


@router.get("/assessments/{scan_id}/integrity-review.pdf")
async def download_integrity_review_pdf(scan_id: str) -> Response:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Assessment not found")
    findings = db.list_findings(scan_id)
    http_txns = db.list_http_transactions(scan_id=scan_id, limit=500)
    ev_dir = os.path.join("data", "scan_evidence", scan_id)
    ev_files = sorted(os.listdir(ev_dir)) if os.path.isdir(ev_dir) else []
    with db.get_connection() as conn:
        reviews = get_latest_reviews(conn, scan_id)
    review = build_integrity_review(scan, findings, http_txns, ev_files, reviews)
    pdf_bytes = render_integrity_review_pdf(review)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=SNMK-{scan_id}-Integrity-Review.pdf"},
    )


def render_integrity_review_pdf(review: dict[str, Any]) -> bytes:
    """Render a clean, valid PDF integrity review using PyMuPDF (fitz) with deterministic content."""
    import fitz

    doc = fitz.open()
    page = doc.new_page(width=595, height=842)
    y = 48

    def write_line(text: str, size: int = 10, bold: bool = False, color=(0.1, 0.15, 0.25)):
        nonlocal page, y
        if y > 790:
            page = doc.new_page(width=595, height=842)
            y = 48
        font = "helv" if not bold else "hebo"
        page.insert_text((44, y), text[:108], fontsize=size, fontname=font, color=color)
        y += size + 6

    write_line("SNMK V7.8 — ASSESSMENT INTEGRITY & RECONCILIATION REVIEW", 14, True, (0.02, 0.25, 0.55))
    write_line(f"Assessment ID: {review['scan_id']}   |   Target: {review['target_url']}", 10, True)
    posture = review["posture_reconciliation"]
    write_line(
        f"Raw Findings: {review['raw_findings_count']}  |  Unique: {review['unique_findings_count']}  |  "
        f"Eligible: {posture['eligible_unique_findings']}  |  Reconciled Score: {posture['final_score']}/100 ({posture['grade']})",
        10,
        False,
    )
    write_line(
        f"Auth Context: {review['authentication_context']['state']}  |  HTTP Txns: {review['http_transactions_count']}  |  "
        f"Out-of-Scope Subdomains: {review['out_of_scope_subdomains_count']}",
        10,
        False,
    )
    y += 6
    write_line("1. Duplicate Groups", 12, True, (0.02, 0.25, 0.55))
    if not review["duplicate_groups"]:
        write_line("No duplicate groups detected.", 9)
    else:
        for dg in review["duplicate_groups"]:
            write_line(f"- Primary {dg['primary_finding_id']}: {dg['primary_title']} (duplicates: {', '.join(dg['supporting_finding_ids'])})", 9)

    y += 6
    write_line("2. Scope & Confidence Classification", 12, True, (0.02, 0.25, 0.55))
    for item in review["classified_findings"]:
        cvss = item["cvss"]
        write_line(
            f"[{item['severity']}] {item['id']} | Scope={item['scope_status']} | Conf={item['confidence_status']} | CVSS={cvss['cvss_numeric_score']} ({cvss['cvss_severity']})",
            9,
            True,
        )
        write_line(f"   Endpoint: {item['endpoint']} — {item['title']}", 8)
        write_line(f"   Note: {item['scope_reason']} | {item['confidence_justification']}", 8)

    y += 6
    write_line("3. Score Reconciliation Breakdown", 12, True, (0.02, 0.25, 0.55))
    write_line(
        f"Algorithm: {posture['algorithm_version']} | Base={posture['base_score']} | Total Deduction=-{posture['total_deduction']} | "
        f"Dup Excl={posture['duplicate_exclusions']} | OOS Excl={posture['out_of_scope_exclusions']}",
        9,
    )

    y += 6
    write_line("4. Subdomain Discovery Scope Review", 12, True, (0.02, 0.25, 0.55))
    if not review["subdomain_scope_review"]:
        write_line("No subdomain records.", 9)
    else:
        for sd in review["subdomain_scope_review"]:
            write_line(f"- {sd['subdomain']} -> {sd['scope_status']} ({sd['reason']})", 8)

    return doc.tobytes()
