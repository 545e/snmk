"""
SWA AI Enterprise Report Generator
Produces industry-standard SARIF 2.1.0, Markdown penetration test reports,
RFC 4180 CSV spreadsheets, JSON exports, and executive HTML security assessment reports
with print-to-PDF formatting.
"""

import json
import csv
import io
import html as _html
import xml.etree.ElementTree as ET
from typing import List, Dict, Any
from urllib.parse import urlparse
from core.models import ScanJob, VulnerabilityFinding, Severity
from core.time_utils import format_dual_timestamp
from core.app_security import redact_sensitive_evidence
from reports.discovery import NOTE, discovery_summary, discovery_tables, report_url

_SNMK_SHIELD_SVG = (
    '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">'
    '<path d="M12 2L3 7V12C3 17.52 6.84 22.74 12 24C17.16 22.74 21 17.52 21 12V7L12 2Z" fill="#17223B" stroke="#3478F6" stroke-width="2"/>'
    '<circle cx="12" cy="12" r="4" fill="#00D2FF"/>'
    '<circle cx="12" cy="12" r="1.8" fill="#FFFFFF"/>'
    '</svg>'
)

class ReportGenerator:
    def __init__(self, scan: ScanJob, findings: List[VulnerabilityFinding]):
        self.scan = scan
        # Reports must show every detection the platform made.  A finding that
        # is not PoC-verified is still a real observation and is labelled as
        # such in the report; dropping it made an exported report claim "zero
        # vulnerabilities" while the dashboard listed ten.
        self.findings = list(findings)

        # Autonomous Zero False Positive heuristic:
        # HTTP 401/403 on an "exposed file" style finding is usually access
        # denial rather than exposure.  It is presented as a likely false
        # positive, never silently deleted.
        self.likely_false_positive_ids: set[str] = set()
        for f in self.findings:
            desc = (f.description or "").lower()
            expl = (f.poc_explanation or "").lower()
            evid = (f.response_evidence or "").lower()
            title = (f.title or "").lower()
            is_403_fp = any(term in desc or term in expl or term in evid for term in ["403", "http 403", "status 403", "returning http 403", "401", "http 401"]) and any(k in title for k in ["fuzzed", "exposed", "environment", "git", "subversion", "backup", ".env", "config"])
            if is_403_fp:
                self.likely_false_positive_ids.add(f.id)

    def _compute_posture(self) -> Dict[str, Any]:
        """Compute the canonical security grade and score for these findings."""
        from core.scoring import compute_posture

        posture = compute_posture(self.findings)
        return {
            "score": posture["score"],
            "grade": posture["grade"],
            "grade_color": posture["grade_color"],
            "risk": posture["risk"],
        }

    REPORT_SCHEMA_VERSION = "1.1"
    REPORT_VERSION = "1.1.0"

    def _report_finding_ids(self) -> dict[str, str]:
        """Stable SNMK-VULN-000N identifiers ordered by finding fingerprint.

        The order does not depend on input order, so regenerating a report from
        the same snapshot yields the same identifiers.
        """
        from core.assessment_comparison import finding_fingerprint

        ordered = sorted(
            self.findings,
            key=lambda f: (finding_fingerprint(f), str(getattr(f, "id", ""))),
        )
        return {str(f.id): f"SNMK-VULN-{index:04d}" for index, f in enumerate(ordered, 1)}

    def generate_csv(self) -> str:
        """RFC 4180 compliant CSV export for spreadsheet triage / Jira imports."""
        finding_ids = self._report_finding_ids()
        output = io.StringIO()
        writer = csv.writer(output, quoting=csv.QUOTE_ALL)
        writer.writerow([
            "Finding ID",
            "Report ID",
            "Date Detected",
            "Severity",
            "CVSS Score",
            "OWASP Category",
            "CWE ID",
            "Title",
            "Endpoint",
            "Method",
            "Description",
            "Proof of Concept (cURL)",
            "Technical Verification",
            "Remediation Guidance",
            "HTTP Status",
            "Verification Status",
            "Remediation Status",
            "Last Observed",
        ])

        for f in self.findings:
            http_status = getattr(f, "http_status", None)
            if http_status is None:
                http_status = getattr(f, "status_code", None)
            verification = getattr(f, "poc_verification_state", None) or (
                "PoC Verified" if getattr(f, "verified", False) else "Scanner Detected - Not Verified"
            )
            writer.writerow([
                f.id,
                finding_ids.get(str(f.id), ""),
                f.created_at or format_dual_timestamp()["utc"],
                f.severity.value,
                f.cvss_score,
                f.owasp_category or "N/A",
                f.cwe_id or "N/A",
                f.title,
                f.endpoint,
                f.method,
                f.description,
                f.poc_curl or "",
                f.poc_explanation or "",
                f.remediation_advice or "",
                "Not Captured" if http_status is None else http_status,
                verification,
                getattr(f, "remediation_status", None) or "Open",
                getattr(f, "updated_at", None) or f.created_at or "",
            ])

        return output.getvalue()

    def generate_json(self) -> str:
        posture = self._compute_posture()
        ts_info = format_dual_timestamp()
        finding_ids = self._report_finding_ids()
        exported_findings = []
        for finding in self.findings:
            item = finding.model_dump()
            item["report_id"] = finding_ids.get(str(finding.id))
            exported_findings.append(item)
        data = {
            "snmk_version": "2.4.0",
            "swa_version": "2.4.0-autonomous",
            "report_meta": {
                "schema_version": self.REPORT_SCHEMA_VERSION,
                "report_version": self.REPORT_VERSION,
                "report_id": f"SNMK-RPT-{self.scan.id}",
                "generated_at": ts_info["combined"],
            },
            "generated_at": ts_info,
            "scan_id": self.scan.id,
            "target": self.scan.target_url,
            "profile": self.scan.profile.value,
            "started_at": self.scan.started_at,
            "completed_at": self.scan.completed_at,
            "duration_seconds": self.scan.duration_seconds,
            "security_posture": posture,
            "summary": {
                "total": len(self.findings),
                "critical": sum(1 for f in self.findings if f.severity == Severity.CRITICAL),
                "high": sum(1 for f in self.findings if f.severity == Severity.HIGH),
                "medium": sum(1 for f in self.findings if f.severity == Severity.MEDIUM),
                "low": sum(1 for f in self.findings if f.severity == Severity.LOW),
                "info": sum(1 for f in self.findings if f.severity == Severity.INFO),
            },
            "findings": exported_findings,
            "reconnaissance": self.scan.recon_data.model_dump() if self.scan.recon_data else {}
        }
        return json.dumps(data, indent=2)

    def generate_sarif(self) -> str:
        """SARIF 2.1.0 output compatible with GitHub Advanced Security and DefectDojo."""
        rules = []
        results = []
        rule_index_map = {}

        for f in self.findings:
            rule_id = f.cwe_id or f"SWA-{f.id[:6].upper()}"
            if rule_id not in rule_index_map:
                rule_index = len(rules)
                rule_index_map[rule_id] = rule_index
                rules.append({
                    "id": rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "defaultConfiguration": {
                        "level": "error" if f.severity in [Severity.CRITICAL, Severity.HIGH] else (
                            "warning" if f.severity == Severity.MEDIUM else "note"
                        )
                    },
                    "properties": {
                        "cvssScore": f.cvss_score,
                        "owasp": f.owasp_category or "A05:2021"
                    }
                })
            else:
                rule_index = rule_index_map[rule_id]

            parsed_url = urlparse(f.endpoint)
            artifact_uri = parsed_url.path if parsed_url.path else "/"

            results.append({
                "ruleId": rule_id,
                "ruleIndex": rule_index,
                "level": "error" if f.severity in [Severity.CRITICAL, Severity.HIGH] else (
                    "warning" if f.severity == Severity.MEDIUM else "note"
                ),
                "message": {"text": f"{f.title}: {f.description}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {"startLine": 1}
                    }
                }],
                "properties": {
                    "method": f.method,
                    "endpoint": f.endpoint,
                    "remediation": f.remediation_advice,
                    "poc_curl": f.poc_curl
                }
            })

        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "SNMK Autonomous Security Auditor",
                        "semanticVersion": "2.4.0",
                        "informationUri": "https://github.com/545e/snmk",
                        "rules": rules
                    }
                },
                "results": results
            }]
        }
        return json.dumps(sarif_doc, indent=2)

    def generate_xml(self) -> str:
        """Structured UTF-8 XML export containing scan metadata, ports, and verified findings."""
        ts_info = format_dual_timestamp()
        root = ET.Element("snmk_report", version="2.4.0", generated_utc=ts_info["utc"], generated_ist=ts_info["local"])
        scan_el = ET.SubElement(
            root,
            "scan",
            id=str(self.scan.id),
            target=str(self.scan.target_url),
            profile=str(self.scan.profile.value),
            status=str(getattr(self.scan.status, "value", self.scan.status)),
            duration_seconds=str(self.scan.duration_seconds or 0),
        )
        posture = self._compute_posture()
        ET.SubElement(scan_el, "posture", grade=str(posture["grade"]), score=str(posture["score"]), risk=str(posture["risk"]))
        ports_el = ET.SubElement(scan_el, "open_ports")
        for p in (self.scan.recon_data.open_ports if self.scan.recon_data else []) or []:
            if isinstance(p, dict):
                ET.SubElement(
                    ports_el,
                    "port",
                    number=str(p.get("port", "")),
                    protocol=str(p.get("protocol", "tcp")),
                    state=str(p.get("state", "open")),
                    service=str(p.get("service", "")),
                )
        findings_el = ET.SubElement(scan_el, "findings", count=str(len(self.findings)))
        for f in self.findings:
            f_el = ET.SubElement(
                findings_el,
                "finding",
                id=str(f.id),
                severity=str(f.severity.value),
                cvss=str(f.cvss_score),
                cwe=str(f.cwe_id or ""),
                owasp=str(f.owasp_category or ""),
                verified=str(bool(f.verified)).lower(),
            )
            ET.SubElement(f_el, "title").text = str(f.title or "")
            ET.SubElement(f_el, "endpoint", method=str(f.method or "GET")).text = str(f.endpoint or "")
            ET.SubElement(f_el, "description").text = str(f.description or "")
            ET.SubElement(f_el, "poc_curl").text = str(f.poc_curl or "")
            ET.SubElement(f_el, "remediation").text = str(f.remediation_advice or "")
        return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode")

    def generate_markdown(self, mode: str = "technical") -> str:
        show_details, _ = self._normalize_mode(mode)
        s = self.scan
        posture = self._compute_posture()
        ts_info = format_dual_timestamp()
        lines = [
            "# SNMK Autonomous Cybersecurity Penetration Test Report",
            f"**Target:** `{report_url(s.target_url)}`  ",
            f"**Scan ID:** `{s.id}`  ",
            f"**Generated:** `{ts_info['combined']}`  ",
            f"**Security Grade:** `{posture['grade']}` ({posture['score']}/100) — {posture['risk']}  ",
            f"**Profile:** `{s.profile.value}`  ",
            f"**Duration:** `{s.duration_seconds or 0}s`  ",
            f"**Completed At:** `{s.completed_at or 'In Progress'}`  ",
            "",
            "## Executive Summary",
            f"This assessment recorded **{len(self.findings)}** findings.",
            "",
            "| Severity | Count |",
            "| :--- | :--- |",
            f"| 🔴 Critical | {sum(1 for f in self.findings if f.severity == Severity.CRITICAL)} |",
            f"| 🟠 High | {sum(1 for f in self.findings if f.severity == Severity.HIGH)} |",
            f"| 🟡 Medium | {sum(1 for f in self.findings if f.severity == Severity.MEDIUM)} |",
            f"| 🔵 Low | {sum(1 for f in self.findings if f.severity == Severity.LOW)} |",
            f"| ⚪ Info | {sum(1 for f in self.findings if f.severity == Severity.INFO)} |",
            "",
            "---"
        ]

        tables = discovery_tables(s.recon_data)
        lines.extend(["## Discovery summary", "", discovery_summary(tables), "", NOTE, ""])
        if not show_details:
            return "\n".join(lines)
        escapes = str.maketrans({char: f"&#{ord(char)};" for char in "|`[]*_"})
        for table in tables:
            if not table.rows:
                continue
            lines.extend([f"### {table.title} ({len(table.rows)})", "",
                          "| " + " | ".join(table.headers) + " |",
                          "| " + " | ".join([":---"] * len(table.headers)) + " |"])
            for row in table.rows:
                cells = [_html.escape(value).translate(escapes) for value in row]
                lines.append("| " + " | ".join(cells) + " |")
            lines.append("")

        lines.extend([
            "## Detailed Vulnerability Findings",
            ""
        ])

        for i, f in enumerate(self.findings, 1):
            lines.extend([
                f"### {i}. [{f.severity.value}] {f.title}",
                f"- **Detected Date:** `{f.created_at or format_dual_timestamp()['utc']}`",
                f"- **Endpoint:** `{f.method} {report_url(f.endpoint)}`",
                f"- **CVSS v3.1 Score:** `{f.cvss_score}` ({f.cvss_vector or 'N/A'})",
                f"- **CWE:** `{f.cwe_id or 'CWE-Unknown'}` | **OWASP:** `{f.owasp_category or 'N/A'}`",
                f"- **Status:** `{'Verified PoC' if f.verified else 'Candidate'}`",
                "",
                f"**Description:**  \n{f.description}",
                "",
                "**Proof of Concept (cURL):**",
                "```bash",
                f.poc_curl or 'No reproduction command recorded.',
                "```",
                "",
                f"**PoC Technical Verification:**  \n{f.poc_explanation}",
                "",
                "**Remediation Guidance:**  \n" + f.remediation_advice,
                ""
            ])
            if f.remediation_patch:
                lines.extend([
                    "**Remediation Patch / Fix:**",
                    "```",
                    f.remediation_patch,
                    "```",
                    ""
                ])
            lines.append("---")

        return "\n".join(lines)

    def _http_observations(self) -> list[dict[str, Any]]:
        """HTTP transactions persisted for this assessment (newest first)."""
        try:
            from core.database import db as _db

            return _db.list_http_transactions(scan_id=self.scan.id, limit=1000)
        except Exception:  # noqa: BLE001
            return []

    @staticmethod
    def _http_distribution(observations: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
        families: dict[str, int] = {}
        codes: dict[str, int] = {}
        for item in observations:
            raw = item.get("http_status_code")
            if raw is None:
                label = "NO RESPONSE"
                families[label] = families.get(label, 0) + 1
            else:
                code = int(raw)
                label = str(code)
                family = f"{code // 100}xx"
                families[family] = families.get(family, 0) + 1
            codes[label] = codes.get(label, 0) + 1
        return {"families": families, "codes": codes}

    @staticmethod
    def _http_status_label(item: dict[str, Any]) -> str:
        return "NO RESPONSE" if item.get("http_status_code") is None else str(item.get("http_status_code"))

    @staticmethod
    def _http_time_label(item: dict[str, Any]) -> str:
        value = item.get("response_time_ms")
        return "" if value is None else f"{float(value):.0f} ms"

    def _http_analysis_html(self) -> str:
        observations = self._http_observations()
        if not observations:
            return """
            <div class="report-section">
                <h2>HTTP Response Analysis</h2>
                <p>No HTTP observations were recorded for this assessment.</p>
            </div>"""
        dist = self._http_distribution(observations)
        family_text = " · ".join(f"{name}: {count}" for name, count in sorted(dist["families"].items()))
        code_text = " · ".join(f"{name}: {count}" for name, count in sorted(dist["codes"].items()))
        rows = "".join(
            "<tr>"
            f"<td><code>{_html.escape(report_url(o.get('endpoint_path') or ''))}</code></td>"
            f"<td>{_html.escape(str(o.get('request_method') or ''))}</td>"
            f"<td>{_html.escape(self._http_status_label(o))}</td>"
            f"<td>{_html.escape(self._http_time_label(o))}</td>"
            f"<td>{_html.escape(str(o.get('content_type') or ''))}</td>"
            "</tr>"
            for o in observations[:50]
        )
        more = f"<p>Showing 50 of {len(observations)} observations.</p>" if len(observations) > 50 else ""
        return f"""
        <div class="report-section">
            <h2>HTTP Response Analysis</h2>
            <p><strong>Status families:</strong> {_html.escape(family_text)}</p>
            <p><strong>Observed codes:</strong> {_html.escape(code_text)}</p>
            <table class="report-table">
                <thead><tr><th>Endpoint</th><th>Method</th><th>Status</th><th>Response Time</th><th>Content Type</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
            {more}
            <p style="font-size: 12px; color: var(--text-muted);">A status code alone is not proof of a vulnerability; redirect responses and final responses are listed as separate observations.</p>
        </div>"""

    @staticmethod
    def _normalize_mode(mode: str) -> tuple[bool, bool]:
        """Returns (show_details, show_executive) for a report mode."""
        mode = (mode or "technical").lower()
        if mode not in ("executive", "technical", "combined"):
            mode = "technical"
        return mode in ("technical", "combined"), mode in ("executive", "combined")

    def generate_html(self, auto_print: bool = False, mode: str = "technical") -> str:
        show_details, show_executive = self._normalize_mode(mode)

        s = self.scan
        posture = self._compute_posture()
        crit = sum(1 for f in self.findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in self.findings if f.severity == Severity.HIGH)
        med = sum(1 for f in self.findings if f.severity == Severity.MEDIUM)
        low = sum(1 for f in self.findings if f.severity == Severity.LOW)
        info = sum(1 for f in self.findings if f.severity == Severity.INFO)

        tables = discovery_tables(s.recon_data)
        recon_html = (
            '<div class="report-section"><h2>Discovery summary</h2>'
            f"<p>{discovery_summary(tables)}</p><p>{NOTE}</p></div>"
        )
        if show_details and s.recon_data:
            for table in tables:
                if not table.rows:
                    continue
                headings = "".join(f'<th scope="col">{h}</th>' for h in table.headers)
                rows = "".join(
                    "<tr>" + "".join(f"<td>{_html.escape(cell)}</td>" for cell in row) + "</tr>"
                    for row in table.rows
                )
                recon_html += (
                    f'<h3>{table.title} ({len(table.rows)})</h3>'
                    f'<table class="report-table" style="overflow-wrap:anywhere"><thead><tr>{headings}</tr>'
                    f'</thead><tbody>{rows}</tbody></table>'
                )
            recon = s.recon_data
            for label, values in (
                ("IP addresses", recon.ip_addresses),
                ("Open ports", [p.get("port") for p in recon.open_ports]),
                ("Technologies", [t.get("name") for t in recon.technologies]),
            ):
                recorded = ", ".join(_html.escape(str(v)) for v in values if v)
                if recorded:
                    recon_html += f"<p><strong>{label}</strong> {recorded}</p>"

        # Executive summary + business risk heatmap (same snapshot as technical).
        exec_html = ""
        if show_executive:
            from core.risk_heatmap import build_heatmap

            heatmap = build_heatmap(self.findings)
            risk_counts = heatmap["risk_counts"]
            heat_rows = ""
            for impact in ("High", "Medium", "Low"):
                cells = ""
                for likelihood in ("Low", "Medium", "High"):
                    cell = next(
                        c for c in heatmap["cells"]
                        if c["likelihood"] == likelihood and c["impact"] == impact
                    )
                    cells += (
                        f"<td style='text-align:center;'><strong>{len(cell['findings'])}</strong>"
                        f"<br><span style='font-size:10px;color:#64748b;'>{cell['risk']}</span></td>"
                    )
                heat_rows += f"<tr><th>{impact}</th>{cells}</tr>"

            top_findings = sorted(
                self.findings, key=lambda f: float(getattr(f, "cvss_score", 0) or 0), reverse=True
            )[:5]
            top_rows = "".join(
                "<tr>"
                f"<td>{i}</td><td>{_html.escape(str(f.title))}</td>"
                f"<td>{f.severity.value}</td><td>{float(getattr(f, 'cvss_score', 0) or 0):.1f}</td>"
                f"<td><code>{_html.escape(report_url(f.endpoint or ''))}</code></td>"
                "</tr>"
                for i, f in enumerate(top_findings, 1)
            )
            exec_html = f"""
            <div class="report-section" id="executive-summary">
                <h2>Executive Summary</h2>
                <p>This assessment of <strong>{_html.escape(report_url(s.target_url))}</strong> identified
                   <strong>{len(self.findings)}</strong> findings. The overall security posture is
                   <strong>Grade {posture['grade']} ({posture['score']}/100)</strong>.</p>
                <div class="meta-grid">
                    <div><strong>Business risk:</strong> Critical {risk_counts['Critical']} · High {risk_counts['High']} · Medium {risk_counts['Medium']} · Low {risk_counts['Low']}</div>
                    <div><strong>Technical severity:</strong> Critical {crit} · High {high} · Medium {med} · Low {low} · Info {info}</div>
                    <div><strong>Unclassified (insufficient data):</strong> {heatmap['unclassified_count']}</div>
                </div>
                <h4>Business Risk Heatmap (likelihood x impact)</h4>
                <table class="report-table">
                    <thead><tr><th>Impact \\ Likelihood</th><th>Low</th><th>Medium</th><th>High</th></tr></thead>
                    <tbody>{heat_rows}</tbody>
                </table>
                <p style="font-size:12px; color: var(--text-muted);">Technical CVSS severity and business risk are separate measurements; the heatmap uses documented likelihood and impact rules.</p>
                <h4>Highest-scoring findings</h4>
                <table class="report-table">
                    <thead><tr><th>#</th><th>Finding</th><th>Severity</th><th>CVSS</th><th>Endpoint</th></tr></thead>
                    <tbody>{top_rows}</tbody>
                </table>
            </div>
            """

        # Build Findings HTML (technical/combined only; the executive report
        # intentionally excludes raw evidence).
        findings_html = ""
        finding_ids = self._report_finding_ids()
        for i, f in enumerate(self.findings if show_details else [], 1):
            report_id = finding_ids.get(str(f.id), "")
            badge_color = {
                Severity.CRITICAL: "#ef4444",
                Severity.HIGH: "#f97316",
                Severity.MEDIUM: "#eab308",
                Severity.LOW: "#3b82f6",
                Severity.INFO: "#94a3b8"
            }.get(f.severity, "#94a3b8")

            # Finding fields come from scanned targets, so they are untrusted:
            # everything is escaped before it enters the report HTML.
            search_blob = _html.escape(
                f"{f.title} {report_url(f.endpoint)} {f.severity.value} {f.cwe_id or ''} {f.owasp_category or ''}".lower(),
                quote=True,
            )
            poc_html = _html.escape(str(f.poc_curl or 'No reproduction command recorded.'))
            patch_html = (
                f'<pre class="code-box patch"><code>{_html.escape(str(f.remediation_patch))}</code></pre>'
                if f.remediation_patch else ""
            )
            findings_html += f"""
            <div class="finding-card" data-search="{search_blob}">
                <div class="finding-header">
                    <span class="badge" style="background: {badge_color}; color: #fff;">{_html.escape(f.severity.value)}</span>
                    <span class="cvss">CVSS {_html.escape(str(f.cvss_score))}</span>
                    <h3 style="margin: 0; display: inline-block;">{i}. {_html.escape(str(f.title))}</h3>
                </div>
                <div class="finding-meta">
                    <strong>Finding ID:</strong> <code>{_html.escape(report_id)}</code> (internal ref <code>{_html.escape(str(f.id))}</code>) |
                    <strong>Endpoint:</strong> <code>{_html.escape(str(f.method))} {_html.escape(report_url(f.endpoint))}</code> |
                    <strong>OWASP:</strong> {_html.escape(str(f.owasp_category or 'N/A'))} | 
                    <strong>CWE:</strong> {_html.escape(str(f.cwe_id or 'N/A'))} | 
                    <strong>Detected:</strong> {_html.escape(str(f.created_at or format_dual_timestamp()['utc']))}
                </div>
                <p>{_html.escape(str(f.description or ''))}</p>
                
                <h4>Proof of Concept (cURL)</h4>
                <pre class="code-box"><code>{poc_html}</code></pre>

                <h4>Technical Verification</h4>
                <p>{_html.escape(str(f.poc_explanation or 'No validation notes recorded.'))}</p>

                <h4>Remediation Guidance</h4>
                <p>{_html.escape(str(f.remediation_advice or ''))}</p>
                {patch_html}
            </div>
            """

        # Client-side search over the rendered findings (technical/combined).
        search_toolbar = ""
        search_script = ""
        if show_details and self.findings:
            search_toolbar = """
            <div class="report-section" style="padding: 12px 0;">
                <input id="findingSearch" type="search" placeholder="Search findings by title, endpoint, severity, CWE..."
                       aria-label="Search findings"
                       style="width: 100%; padding: 10px 12px; background: #f8fafc; color: #0f172a; border: 1px solid #e2e8f0; border-radius: 8px; font-size: 13px;">
                <div id="findingSearchCount" style="margin-top: 6px; font-size: 12px; color: #64748b;"></div>
            </div>"""
            search_script = """
<script>
(function () {
    var input = document.getElementById('findingSearch');
    if (!input) { return; }
    var cards = Array.prototype.slice.call(document.querySelectorAll('.finding-card[data-search]'));
    var count = document.getElementById('findingSearchCount');
    function applyFilter() {
        var query = input.value.toLowerCase().trim();
        var visible = 0;
        cards.forEach(function (card) {
            var match = !query || card.getAttribute('data-search').indexOf(query) !== -1;
            card.style.display = match ? '' : 'none';
            if (match) { visible += 1; }
        });
        if (count) { count.textContent = visible + ' of ' + cards.length + ' findings shown'; }
    }
    input.addEventListener('input', applyFilter);
    applyFilter();
})();
</script>
"""

        if show_details:
            empty_note = '<p>No findings were saved for this assessment.</p>'
            findings_section = (
                '<div class="report-section">'
                f"<h2>Detailed Penetration Test Findings ({len(self.findings)})</h2>"
                f"{findings_html if self.findings else empty_note}"
                "</div>"
            )
        else:
            findings_section = ""

        # Auto print script if requested
        print_script = "<script>window.onload = function() { window.print(); };</script>" if auto_print else ""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SNMK Assessment - {_html.escape(report_url(s.target_url))}</title>
    <style>
        :root {{
            --bg-page: #0d1117;
            --bg-card: #161b22;
            --bg-subtle: #21262d;
            --border: #30363d;
            --text-title: #f0f6fc;
            --text-body: #c9d1d9;
            --text-muted: #8b949e;
            --brand: #6366f1;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background: var(--bg-page);
            color: var(--text-body);
            line-height: 1.6;
            padding: 30px 20px;
        }}
        .container {{
            max-width: 1040px;
            margin: 0 auto;
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 40px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.5);
        }}
        .header {{
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            border-bottom: 1px solid var(--border);
            padding-bottom: 24px;
            margin-bottom: 30px;
            flex-wrap: wrap;
            gap: 20px;
        }}
        .brand-title {{
            font-size: 26px;
            font-weight: 800;
            color: var(--text-title);
            display: flex;
            align-items: center;
            gap: 10px;
        }}
        .brand-tag {{
            font-size: 11px;
            font-weight: 700;
            padding: 3px 8px;
            border-radius: 6px;
            background: rgba(99,102,241,0.2);
            color: #a5b4fc;
            text-transform: uppercase;
        }}
        .target-sub {{
            font-size: 14px;
            color: var(--text-muted);
            margin-top: 6px;
        }}
        .actions-bar {{
            display: flex;
            gap: 10px;
        }}
        .btn-action {{
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 8px 16px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            border: 1px solid var(--border);
            background: var(--bg-subtle);
            color: var(--text-title);
            text-decoration: none;
            transition: all 0.2s;
        }}
        .btn-action:hover {{
            background: rgba(255,255,255,0.06);
            border-color: #58a6ff;
        }}
        .btn-print-primary {{
            background: var(--brand);
            border-color: var(--brand);
            color: #fff;
        }}
        .btn-print-primary:hover {{
            background: #4f46e5;
        }}
        .posture-card {{
            background: var(--bg-subtle);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 24px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 28px;
            flex-wrap: wrap;
            gap: 20px;
        }}
        .posture-grade-badge {{
            width: 72px; height: 72px;
            border-radius: 16px;
            display: flex; align-items: center; justify-content: center;
            font-size: 38px; font-weight: 800;
            color: #fff;
            flex-shrink: 0;
            box-shadow: 0 4px 20px rgba(0,0,0,0.3);
        }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
            gap: 12px;
            margin-bottom: 32px;
        }}
        .stat-card {{
            background: var(--bg-subtle);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 16px;
            text-align: center;
        }}
        .stat-card .num {{
            font-size: 28px;
            font-weight: 800;
            line-height: 1.1;
        }}
        .stat-card .label {{
            font-size: 12px;
            color: var(--text-muted);
            margin-top: 4px;
            font-weight: 600;
            text-transform: uppercase;
        }}
        .report-section {{
            margin-bottom: 36px;
        }}
        h2 {{
            color: var(--text-title);
            font-size: 18px;
            margin-bottom: 14px;
            padding-bottom: 8px;
            border-bottom: 1px solid var(--border);
        }}
        .meta-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 12px;
            margin-bottom: 16px;
            font-size: 13px;
        }}
        .report-table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 12.5px;
            margin-top: 10px;
        }}
        .report-table th, .report-table td {{
            padding: 10px 12px;
            text-align: left;
            border-bottom: 1px solid var(--border);
        }}
        .report-table th {{
            background: var(--bg-subtle);
            color: var(--text-muted);
            font-weight: 700;
            font-size: 11px;
            text-transform: uppercase;
        }}
        .finding-card {{
            background: var(--bg-subtle);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 20px;
            page-break-inside: avoid;
        }}
        .finding-header {{
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 10px;
            flex-wrap: wrap;
        }}
        .badge {{
            padding: 4px 10px;
            border-radius: 6px;
            font-weight: 700;
            font-size: 11px;
            letter-spacing: 0.5px;
        }}
        .cvss {{
            background: rgba(255,255,255,0.06);
            border: 1px solid var(--border);
            padding: 3px 8px;
            border-radius: 6px;
            font-size: 11px;
            font-weight: 600;
            color: var(--text-muted);
        }}
        .finding-meta {{
            font-size: 12.5px;
            color: var(--text-muted);
            margin-bottom: 14px;
        }}
        h4 {{
            margin: 16px 0 6px 0;
            font-size: 12.5px;
            color: var(--text-title);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        .code-box {{
            background: #090d13;
            border: 1px solid var(--border);
            padding: 12px 14px;
            border-radius: 8px;
            font-family: 'JetBrains Mono', Consolas, monospace;
            font-size: 12px;
            color: #7dd3fc;
            overflow-x: auto;
            white-space: pre-wrap;
            word-break: break-all;
        }}
        .code-box.patch {{
            color: #86efac;
        }}
        code {{
            font-family: 'JetBrains Mono', Consolas, monospace;
            font-size: 12px;
            background: rgba(255,255,255,0.05);
            padding: 2px 5px;
            border-radius: 4px;
            color: #93c5fd;
        }}

        /* Print-to-PDF Specific Styling */
        @media print {{
            body {{
                background: #ffffff !important;
                color: #111827 !important;
                padding: 0 !important;
            }}
            .container {{
                max-width: 100% !important;
                border: none !important;
                box-shadow: none !important;
                padding: 10px !important;
                background: #ffffff !important;
            }}
            .actions-bar {{
                display: none !important;
            }}
            .brand-title, h1, h2, h3, h4 {{
                color: #111827 !important;
            }}
            .target-sub, .finding-meta, .stat-card .label {{
                color: #4b5563 !important;
            }}
            .posture-card, .stat-card, .finding-card {{
                background: #f9fafb !important;
                border: 1px solid #e5e7eb !important;
                box-shadow: none !important;
            }}
            .code-box {{
                background: #f3f4f6 !important;
                color: #1f2937 !important;
                border: 1px solid #d1d5db !important;
            }}
            .finding-card {{
                page-break-inside: avoid !important;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        
        <div class="header">
            <div>
                <div class="brand-title">
                    {_SNMK_SHIELD_SVG}
                    <span>SNMK</span>
                    <span class="brand-tag">Cybersecurity Audit Report</span>
                </div>
                <div class="target-sub">
                    Target: <strong>{_html.escape(report_url(s.target_url))}</strong> | Audit ID: <code>{_html.escape(str(s.id))}</code> | Generated: {format_dual_timestamp()['combined']}
                </div>
            </div>
            <div class="actions-bar">
                <button onclick="window.print()" class="btn-action btn-print-primary">🖨️ Print / Save as PDF</button>
                <a href="/api/scans/{s.id}/report?format=csv" class="btn-action">📊 Download CSV</a>
                <a href="/api/scans/{s.id}/report?format=json" class="btn-action">⚡ Download JSON</a>
            </div>
        </div>

        <div class="posture-card">
            <div style="display: flex; align-items: center; gap: 18px;">
                <div class="posture-grade-badge" style="background: {posture['grade_color']};">
                    {posture['grade']}
                </div>
                <div>
                    <h3 style="font-size: 20px; color: var(--text-title); margin-bottom: 4px;">Security Posture: {posture['score']}/100</h3>
                    <p style="color: {posture['grade_color']}; font-weight: 700; font-size: 13.5px;">{posture['risk']}</p>
                </div>
            </div>
            <div style="font-size: 13px; color: var(--text-muted); text-align: right;">
                <div>Profile: <strong>{s.profile.value}</strong></div>
                <div>Total Findings: <strong>{len(self.findings)}</strong></div>
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-card"><div class="num" style="color: #ef4444;">{crit}</div><div class="label">Critical</div></div>
            <div class="stat-card"><div class="num" style="color: #f97316;">{high}</div><div class="label">High</div></div>
            <div class="stat-card"><div class="num" style="color: #eab308;">{med}</div><div class="label">Medium</div></div>
            <div class="stat-card"><div class="num" style="color: #3b82f6;">{low}</div><div class="label">Low</div></div>
            <div class="stat-card"><div class="num" style="color: #94a3b8;">{info}</div><div class="label">Info</div></div>
        </div>

        {exec_html}

        {self._http_analysis_html()}

        {recon_html}

        {search_toolbar}

        {findings_section}

        {search_script}

    </div>
    {print_script}
</body>
</html>
"""

    def generate_docx(self, mode: str = "technical") -> bytes:
        """Generates a professional executive penetration testing report in Microsoft Word (.docx) format."""
        show_details, show_executive = self._normalize_mode(mode)
        import io
        try:
            import docx
            from docx.shared import Inches, Pt, RGBColor
            from docx.enum.text import WD_ALIGN_PARAGRAPH
            from docx.enum.table import WD_TABLE_ALIGNMENT
            from docx.oxml import OxmlElement
            from docx.oxml.ns import qn
        except ImportError:
            # Fallback if python-docx unavailable: return empty bytes
            return b""

        doc = docx.Document()
        
        # Page Margins (0.75 in)
        for section in doc.sections:
            section.top_margin = Inches(0.75)
            section.bottom_margin = Inches(0.75)
            section.left_margin = Inches(0.75)
            section.right_margin = Inches(0.75)

        # Helper to set cell shading
        def set_cell_background(cell, hex_color):
            tc_pr = cell._tc.get_or_add_tcPr()
            shd = OxmlElement('w:shd')
            shd.set(qn('w:val'), 'clear')
            shd.set(qn('w:color'), 'auto')
            shd.set(qn('w:fill'), hex_color)
            tc_pr.append(shd)

        s = self.scan
        posture = self._compute_posture()
        now_str = format_dual_timestamp()["combined"]

        # 1. Header / Title
        title_p = doc.add_paragraph()
        title_p.paragraph_format.space_before = Pt(0)
        title_p.paragraph_format.space_after = Pt(6)
        run_title = title_p.add_run("SNMK — CYBERSECURITY AUDIT & PENETRATION TEST REPORT")
        run_title.font.name = "Arial"
        run_title.font.size = Pt(18)
        run_title.font.bold = True
        run_title.font.color.rgb = RGBColor(15, 23, 42)

        sub_p = doc.add_paragraph()
        sub_p.paragraph_format.space_after = Pt(14)
        run_sub = sub_p.add_run("Autonomous Multi-Agent Penetration Testing & Vulnerability Assessment")
        run_sub.font.name = "Arial"
        run_sub.font.size = Pt(11)
        run_sub.font.italic = True
        run_sub.font.color.rgb = RGBColor(100, 116, 139)

        # 2. Executive Overview Table
        doc.add_heading("1. Executive Assessment Overview", level=1)
        
        meta_table = doc.add_table(rows=5, cols=2)
        meta_table.alignment = WD_TABLE_ALIGNMENT.CENTER
        meta_table.autofit = False
        meta_table.columns[0].width = Inches(2.2)
        meta_table.columns[1].width = Inches(4.8)

        meta_rows = [
            ("Target URL / Host:", report_url(s.target_url)),
            ("Assessment ID:", s.id),
            ("Scan Profile & Mode:", s.profile.value.upper()),
            ("Audit Generated At:", now_str),
            ("Security Posture Grade:", f"Grade {posture['grade']} ({posture['score']}/100) — {posture['risk']}")
        ]
        for i, (k, v) in enumerate(meta_rows):
            cell_k = meta_table.cell(i, 0)
            cell_v = meta_table.cell(i, 1)
            cell_k.text = k
            cell_k.paragraphs[0].runs[0].font.bold = True
            cell_k.paragraphs[0].runs[0].font.size = Pt(9.5)
            set_cell_background(cell_k, "F1F5F9")
            cell_v.text = v
            cell_v.paragraphs[0].runs[0].font.size = Pt(9.5)

        doc.add_paragraph().paragraph_format.space_after = Pt(10)

        # 3. Severity Distribution
        doc.add_heading("2. Vulnerability Severity Breakdown", level=1)
        crit = sum(1 for f in self.findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in self.findings if f.severity == Severity.HIGH)
        med = sum(1 for f in self.findings if f.severity == Severity.MEDIUM)
        low = sum(1 for f in self.findings if f.severity == Severity.LOW)
        info = sum(1 for f in self.findings if f.severity == Severity.INFO)

        stats_table = doc.add_table(rows=2, cols=6)
        stats_table.alignment = WD_TABLE_ALIGNMENT.CENTER
        headers = ["Total Findings", "Critical", "High", "Medium", "Low", "Info"]
        counts = [str(len(self.findings)), str(crit), str(high), str(med), str(low), str(info)]
        colors = ["0F172A", "EF4444", "F97316", "EAB308", "3B82F6", "94A3B8"]

        for col_idx, (hdr, cnt, col_hex) in enumerate(zip(headers, counts, colors)):
            c_hdr = stats_table.cell(0, col_idx)
            c_hdr.text = hdr
            c_hdr.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
            c_hdr.paragraphs[0].runs[0].font.bold = True
            c_hdr.paragraphs[0].runs[0].font.size = Pt(9)
            set_cell_background(c_hdr, "1E293B")
            c_hdr.paragraphs[0].runs[0].font.color.rgb = RGBColor(255, 255, 255)

            c_cnt = stats_table.cell(1, col_idx)
            c_cnt.text = cnt
            c_cnt.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
            r_cnt = c_cnt.paragraphs[0].runs[0]
            r_cnt.font.bold = True
            r_cnt.font.size = Pt(14)
            set_cell_background(c_cnt, "F8FAFC")

        doc.add_paragraph().paragraph_format.space_after = Pt(12)

        # 3b. Executive summary + business risk heatmap
        if show_executive:
            from core.risk_heatmap import build_heatmap

            heatmap = build_heatmap(self.findings)
            rc = heatmap["risk_counts"]
            doc.add_heading("Executive Summary", level=1)
            doc.add_paragraph(
                f"This assessment identified {len(self.findings)} findings. "
                f"Business risk: Critical {rc['Critical']}, High {rc['High']}, "
                f"Medium {rc['Medium']}, Low {rc['Low']}; "
                f"{heatmap['unclassified_count']} unclassified (insufficient data). "
                "Technical CVSS severity and business risk are separate measurements."
            )
            heat_table = doc.add_table(rows=4, cols=4)
            heat_table.alignment = WD_TABLE_ALIGNMENT.CENTER
            heat_table.cell(0, 0).text = "Impact \\ Likelihood"
            for col, likelihood in enumerate(("Low", "Medium", "High"), 1):
                heat_table.cell(0, col).text = likelihood
            for row, impact in enumerate(("High", "Medium", "Low"), 1):
                heat_table.cell(row, 0).text = impact
                for col, likelihood in enumerate(("Low", "Medium", "High"), 1):
                    cell = next(c for c in heatmap["cells"]
                                if c["likelihood"] == likelihood and c["impact"] == impact)
                    heat_table.cell(row, col).text = f"{len(cell['findings'])} ({cell['risk']})"
            doc.add_paragraph().paragraph_format.space_after = Pt(12)

        # HTTP Response Analysis: actual observed status codes.
        observations = self._http_observations()
        doc.add_heading("HTTP Response Analysis", level=1)
        if not observations:
            doc.add_paragraph("No HTTP observations were recorded for this assessment.")
        else:
            dist = self._http_distribution(observations)
            doc.add_paragraph(
                "Status families: " + " · ".join(f"{k}: {v}" for k, v in sorted(dist["families"].items()))
            )
            http_table = doc.add_table(rows=1, cols=5)
            http_table.alignment = WD_TABLE_ALIGNMENT.CENTER
            for idx, header in enumerate(("Endpoint", "Method", "Status", "Response Time", "Content Type")):
                cell = http_table.cell(0, idx)
                cell.text = header
                cell.paragraphs[0].runs[0].font.bold = True
                cell.paragraphs[0].runs[0].font.size = Pt(8.5)
            for observation in observations[:50]:
                cells = http_table.add_row().cells
                cells[0].text = report_url(observation.get("endpoint_path") or "")
                cells[1].text = str(observation.get("request_method") or "")
                cells[2].text = self._http_status_label(observation)
                cells[3].text = self._http_time_label(observation)
                cells[4].text = str(observation.get("content_type") or "")
        doc.add_paragraph().paragraph_format.space_after = Pt(8)

        tables = discovery_tables(s.recon_data)
        doc.add_heading("Discovery summary", level=1)
        doc.add_paragraph(discovery_summary(tables))
        doc.add_paragraph(NOTE)
        if show_details:
            for group in tables:
                if not group.rows:
                    continue
                doc.add_heading(f"{group.title} ({len(group.rows)})", level=2)
                table = doc.add_table(rows=0, cols=len(group.headers))
                table.style = "Light Shading Accent 1"
                for index, values in enumerate([group.headers, *group.rows]):
                    row = table.add_row()
                    if index == 0:
                        row._tr.get_or_add_trPr().append(OxmlElement("w:tblHeader"))
                    for cell, value in zip(row.cells, values):
                        cell.paragraphs[0].add_run(value).font.size = Pt(9)

        # 4. Detailed Vulnerabilities (technical/combined only)
        if show_details:
            doc.add_heading(f"3. Detailed Technical Findings ({len(self.findings)})", level=1)
        if not self.findings and show_details:
            p = doc.add_paragraph("No findings were saved for this assessment.")
            p.runs[0].font.color.rgb = RGBColor(16, 185, 129)
        elif show_details:
            finding_ids = self._report_finding_ids()
            for idx, f in enumerate(self.findings, 1):
                sev_str = f.severity.value
                report_id = finding_ids.get(str(f.id), "")
                doc.add_heading(f"#{idx} [{sev_str}] {report_id} {f.title}", level=2)

                if getattr(f, "verified", False):
                    verification = "PoC VERIFIED"
                else:
                    verification = "SCANNER DETECTED - not PoC verified"
                if f.id in self.likely_false_positive_ids:
                    verification += " (likely false positive: 401/403 evidence)"

                fields = [
                    ("Severity & CVSS:", f"{sev_str} | CVSS {f.cvss_score} ({f.cvss_vector or 'CVSS:3.1'})"),
                    ("Verification Status:", verification),
                    ("OWASP & CWE:", f"{f.owasp_category or 'OWASP Top 10'} | {f.cwe_id or 'CWE-Unknown'}"),
                    ("Endpoint & Method:", f"{f.method or ''} {report_url(f.endpoint or s.target_url)}"),
                    ("Technical Description:", f.description or "Automated probe observed the asset."),
                    ("Proof of Concept (cURL):", f.poc_curl or 'No reproduction command recorded.'),
                    ("Remediation Guidance:", f.remediation_advice or "Review access control rules and sanitize user inputs.")
                ]
                f_table = doc.add_table(rows=len(fields), cols=2)
                f_table.alignment = WD_TABLE_ALIGNMENT.CENTER
                f_table.columns[0].width = Inches(1.8)
                f_table.columns[1].width = Inches(5.2)
                for r_idx, (k, v) in enumerate(fields):
                    c0 = f_table.cell(r_idx, 0)
                    c1 = f_table.cell(r_idx, 1)
                    c0.text = k
                    c0.paragraphs[0].runs[0].font.bold = True
                    c0.paragraphs[0].runs[0].font.size = Pt(8.5)
                    set_cell_background(c0, "F1F5F9")
                    c1.text = v
                    c1.paragraphs[0].runs[0].font.size = Pt(8.5)

                doc.add_paragraph().paragraph_format.space_after = Pt(8)

        doc.add_heading("4. Assessment limitations", level=1)
        doc.add_paragraph(
            "This report describes the records saved for the selected assessment. "
            "Review each finding's verification status and supporting evidence before remediation."
        )

        buf = io.BytesIO()
        doc.save(buf)
        return buf.getvalue()

    def generate_pdf(self, mode: str = "technical") -> bytes:
        """Generates a high-resolution, enterprise penetration testing report in true binary PDF format."""
        show_details, show_executive = self._normalize_mode(mode)
        import io
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.platypus import (
                HRFlowable,
                KeepTogether,
                PageBreak,
                Paragraph,
                SimpleDocTemplate,
                Spacer,
                Table,
                TableStyle,
            )
            from reportlab.platypus.tableofcontents import TableOfContents
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib import colors
        except ImportError:
            # Fallback if reportlab unavailable: return empty bytes
            return b""

        class _TocDocTemplate(SimpleDocTemplate):
            """Registers PDF outline bookmarks and TOC entries for H1/H2."""

            def beforeDocument(self):
                self._toc_key = 0

            def afterFlowable(self, flowable):
                if not isinstance(flowable, Paragraph):
                    return
                level = {"H1": 0, "H2": 1}.get(getattr(flowable.style, "name", ""))
                if level is None:
                    return
                text = flowable.getPlainText()
                self._toc_key += 1
                key = f"toc-{self._toc_key}"
                self.canv.bookmarkPage(key)
                self.canv.addOutlineEntry(text, key, level=level, closed=False)
                self.notify("TOCEntry", (level, text, self.page, key))

        buf = io.BytesIO()
        doc = _TocDocTemplate(
            buf,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        
        # Custom Typography Styles
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Title'],
            fontSize=18,
            leading=22,
            textColor=colors.HexColor('#0f172a'),
            alignment=0,
            spaceAfter=4
        )
        sub_style = ParagraphStyle(
            'ReportSub',
            parent=styles['Normal'],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor('#64748b'),
            spaceAfter=14
        )
        h1_style = ParagraphStyle(
            'H1',
            parent=styles['Heading1'],
            fontSize=13,
            leading=16,
            textColor=colors.HexColor('#1e293b'),
            spaceBefore=12,
            spaceAfter=6
        )
        h2_style = ParagraphStyle(
            'H2',
            parent=styles['Heading2'],
            fontSize=10.5,
            leading=13,
            textColor=colors.HexColor('#0f172a'),
            spaceBefore=8,
            spaceAfter=4
        )
        body_style = ParagraphStyle(
            'ReportBody',
            parent=styles['Normal'],
            fontSize=8.5,
            leading=12,
            textColor=colors.HexColor('#334155')
        )
        code_style = ParagraphStyle(
            'ReportCode',
            parent=styles['Code'],
            fontSize=7.5,
            leading=10,
            textColor=colors.HexColor('#6366f1'),
            fontName='Courier'
        )

        story = []
        s = self.scan
        posture = self._compute_posture()
        now_str = format_dual_timestamp()["combined"]

        tables = discovery_tables(s.recon_data)
        report_type = "Combined" if show_details and show_executive else ("Technical" if show_details else "Executive")
        doc.title = f"SNMK | {report_type} assessment report"
        doc.author = "SNMK"
        cover_heading = ParagraphStyle("CoverHeading", parent=h1_style, spaceBefore=20)

        def safe_text(value):
            return _html.escape(redact_sensitive_evidence(str(value)), quote=False)

        story.append(Paragraph(f"SNMK  /  VAPT     &bull;     {report_type.upper()} REPORT", sub_style))
        story.append(Paragraph("Vulnerability assessment and penetration test", title_style))
        story.append(Paragraph(safe_text(report_url(s.target_url)), ParagraphStyle('CoverTarget', parent=body_style, fontSize=12, leading=16, spaceAfter=8)))
        story.append(Paragraph(f"Generated {now_str}", sub_style))
        story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#2563eb'), spaceAfter=12))
        story.append(Paragraph(f"Assessment {safe_text(s.id)}   |   {s.profile.value.upper()}   |   {s.status.value}", body_style))
        story.append(Paragraph("Discovery summary", cover_heading))
        if tables:
            summary_rows = [[group.title for group in tables], [str(len(group.rows)) for group in tables]]
            summary = Table(summary_rows, colWidths=[176] * 3)
            summary.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#eff6ff")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#1e3a8a")),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 16),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, 0), 9),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
            ]))
            story.extend([summary, Spacer(1, 8)])
            story.append(Paragraph("Zero means no records were saved for that category. " + NOTE, body_style))
        else:
            story.append(Paragraph(discovery_summary(tables), body_style))
        if s.status.value != "COMPLETED":
            story.append(Paragraph("Assessment incomplete. Results may be partial.", cover_heading))

        # Automatic table of contents: multiBuild fills the page numbers,
        # and _TocDocTemplate adds the matching PDF bookmarks.
        toc = TableOfContents()
        toc.levelStyles = [
            ParagraphStyle('TOC1', parent=body_style, fontSize=10, leading=14, leftIndent=0),
            ParagraphStyle('TOC2', parent=body_style, fontSize=8.5, leading=12, leftIndent=14),
        ]
        story.append(Paragraph("Table of Contents", cover_heading))
        story.append(toc)
        story.append(PageBreak())

        # 2. Executive Overview Table
        story.append(Paragraph("1. Executive Assessment Overview", h1_style))
        overview_data = [
            [Paragraph("<b>Target URL / System:</b>", body_style), Paragraph(safe_text(report_url(s.target_url)), body_style)],
            [Paragraph("<b>Assessment ID:</b>", body_style), Paragraph(f"<font color='#6366f1'><b>{safe_text(s.id)}</b></font>", body_style)],
            [Paragraph("<b>Scan Profile:</b>", body_style), Paragraph(s.profile.value.upper(), body_style)],
            [Paragraph("<b>Security Posture Score:</b>", body_style), Paragraph(f"<b>Grade {posture['grade']} ({posture['score']}/100)</b> — {posture['risk']}", body_style)],
            [Paragraph("<b>Total Findings:</b>", body_style), Paragraph(f"<b>{len(self.findings)} findings</b>", body_style)]
        ]
        ov_table = Table(overview_data, colWidths=[150, 390])
        ov_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (0,-1), colors.HexColor('#f8fafc')),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 8),
            ('RIGHTPADDING', (0,0), (-1,-1), 8),
        ]))
        story.append(ov_table)
        story.append(Spacer(1, 14))

        # 3. Severity Distribution
        crit = sum(1 for f in self.findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in self.findings if f.severity == Severity.HIGH)
        med = sum(1 for f in self.findings if f.severity == Severity.MEDIUM)
        low = sum(1 for f in self.findings if f.severity == Severity.LOW)
        info = sum(1 for f in self.findings if f.severity == Severity.INFO)

        story.append(Paragraph("2. Threat Severity Breakdown", h1_style))
        stats_data = [
            ["Critical", "High", "Medium", "Low", "Info", "Total"],
            [str(crit), str(high), str(med), str(low), str(info), str(len(self.findings))]
        ]
        stats_table = Table(stats_data, colWidths=[90, 90, 90, 90, 90, 90])
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1e293b')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,0), 8.5),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
            ('BACKGROUND', (0,1), (-1,1), colors.HexColor('#f8fafc')),
            ('FONTNAME', (0,1), (-1,1), 'Helvetica-Bold'),
            ('FONTSIZE', (0,1), (-1,1), 13),
            ('TEXTCOLOR', (0,1), (0,1), colors.HexColor('#ef4444')),
            ('TEXTCOLOR', (1,1), (1,1), colors.HexColor('#f97316')),
            ('TEXTCOLOR', (2,1), (2,1), colors.HexColor('#eab308')),
            ('TEXTCOLOR', (3,1), (3,1), colors.HexColor('#3b82f6')),
            ('TEXTCOLOR', (4,1), (4,1), colors.HexColor('#64748b')),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
            ('TOPPADDING', (0,0), (-1,-1), 5),
            ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ]))
        story.append(stats_table)
        story.append(Spacer(1, 14))

        # 2b. HTTP Response Analysis: actual observed status codes.
        story.append(Paragraph("HTTP Response Analysis", h1_style))
        observations = self._http_observations()
        if not observations:
            story.append(Paragraph("No separate HTTP transaction records are available. Discovery responses are listed independently.", body_style))
        else:
            from xml.sax.saxutils import escape as _xml_escape

            dist = self._http_distribution(observations)
            story.append(Paragraph(
                "Status families: " + " &middot; ".join(
                    f"{_xml_escape(k)}: {v}" for k, v in sorted(dist["families"].items())
                ),
                body_style,
            ))
            http_rows = [["Endpoint", "Method", "Status", "Time"]]
            for observation in observations[:30]:
                http_rows.append([
                    Paragraph(safe_text(report_url(observation.get("endpoint_path") or "")), body_style),
                    Paragraph(safe_text(observation.get("request_method") or "-"), body_style),
                    self._http_status_label(observation),
                    self._http_time_label(observation),
                ])
            http_table = Table(http_rows, colWidths=[230, 60, 80, 70], repeatRows=1)
            http_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 7.5),
                ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#cbd5e1')),
            ]))
            story.append(http_table)
            if len(observations) > 30:
                story.append(Paragraph(f"Showing the latest 30 of {len(observations)} loaded transactions.", body_style))
        story.append(Spacer(1, 14))

        # 3b. Executive summary + business risk heatmap
        if show_executive:
            from core.risk_heatmap import build_heatmap

            heatmap = build_heatmap(self.findings)
            rc = heatmap["risk_counts"]
            story.append(Paragraph("Executive Summary", h1_style))
            story.append(Paragraph(
                f"This assessment identified <b>{len(self.findings)}</b> findings. "
                f"Business risk: Critical {rc['Critical']}, High {rc['High']}, "
                f"Medium {rc['Medium']}, Low {rc['Low']}; "
                f"{heatmap['unclassified_count']} unclassified (insufficient data). "
                "Technical CVSS severity and business risk are separate measurements.",
                body_style,
            ))
            heat_data = [["Impact \\ Likelihood", "Low", "Medium", "High"]]
            for impact in ("High", "Medium", "Low"):
                row = [impact]
                for likelihood in ("Low", "Medium", "High"):
                    cell = next(c for c in heatmap["cells"]
                                if c["likelihood"] == likelihood and c["impact"] == impact)
                    row.append(f"{len(cell['findings'])} ({cell['risk']})")
                heat_data.append(row)
            heat_table = Table(heat_data, colWidths=[150, 110, 110, 110])
            heat_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTSIZE', (0, 0), (-1, -1), 8.5),
            ]))
            story.append(heat_table)
            story.append(Spacer(1, 14))

        # 4. Detailed Findings (technical/combined only)
        if show_details:
            story.append(Paragraph(f"3. Detailed Technical Findings ({len(self.findings)})", h1_style))
        if not self.findings and show_details:
            story.append(Paragraph("No findings were saved for this assessment.", body_style))
        elif show_details:
            sev_colors = {
                "CRITICAL": "#ef4444",
                "HIGH": "#f97316",
                "MEDIUM": "#eab308",
                "LOW": "#3b82f6",
                "INFO": "#64748b"
            }
            finding_ids = self._report_finding_ids()
            for idx, f in enumerate(self.findings, 1):
                sev_str = f.severity.value
                sev_col = sev_colors.get(sev_str, "#64748b")
                report_id = finding_ids.get(str(f.id), "")

                heading_html = f"<b>#{idx} <font color='{sev_col}'>[{sev_str}]</font> {report_id} {safe_text(f.title)}</b> (CVSS {f.cvss_score})"
                
                f_table_data = [
                    [Paragraph(heading_html, h2_style), ""],
                    [Paragraph("<b>Endpoint:</b>", body_style), Paragraph(safe_text(f"{f.method or ''} {report_url(f.endpoint or s.target_url)}"), code_style)],
                    [Paragraph("<b>OWASP / CWE:</b>", body_style), Paragraph(safe_text(f"{f.owasp_category or 'Not mapped'} | {f.cwe_id or 'Not mapped'}"), body_style)],
                    [Paragraph("<b>Description:</b>", body_style), Paragraph(safe_text(f.description or "Not recorded"), body_style)],
                    [Paragraph("<b>Remediation:</b>", body_style), Paragraph(safe_text(f.remediation_advice or "Not recorded"), body_style)]
                ]
                
                f_tbl = Table(f_table_data, colWidths=[110, 430])
                f_tbl.setStyle(TableStyle([
                    ('SPAN', (0,0), (1,0)),
                    ('BACKGROUND', (0,0), (1,0), colors.HexColor('#f1f5f9')),
                    ('BACKGROUND', (0,1), (0,-1), colors.HexColor('#f8fafc')),
                    ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
                    ('VALIGN', (0,0), (-1,-1), 'TOP'),
                    ('TOPPADDING', (0,0), (-1,-1), 3),
                    ('BOTTOMPADDING', (0,0), (-1,-1), 3),
                    ('LEFTPADDING', (0,0), (-1,-1), 6),
                    ('RIGHTPADDING', (0,0), (-1,-1), 6),
                ]))
                story.append(KeepTogether([f_tbl, Spacer(1, 8)]))

        if show_details and any(group.rows for group in tables):
            story.append(PageBreak())
            story.append(Paragraph("Appendix A. Discovery observations", h1_style))
            story.append(Paragraph(
                "Only records from this assessment are shown. HTTP codes describe observed responses. "
                "A dash means the value was not recorded. Query values and fragments are omitted.",
                body_style,
            ))
            for group in tables:
                if not group.rows:
                    continue
                story.append(Paragraph(f"{group.title} ({len(group.rows)})", h2_style))
                widths = [288, 120, 60, 60] if len(group.headers) == 4 else [368, 80, 80]
                if group.title == "Subdomains":
                    widths = [202, 176, 90, 60]
                # Limit ReportLab's work per table without dropping observations.
                for first in range(0, len(group.rows), 200):
                    rows = [group.headers]
                    for row in group.rows[first:first + 200]:
                        rows.append([Paragraph(_html.escape(value, quote=False), body_style) for value in row])
                    inventory = Table(rows, colWidths=widths, repeatRows=1)
                    inventory.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a5f")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, 0), 9),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
                        ("LINEBELOW", (0, 1), (-1, -1), 0.4, colors.HexColor("#dbe4ef")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("TOPPADDING", (0, 0), (-1, -1), 5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ]))
                    story.append(inventory)

        def footer(canvas, document):
            canvas.saveState()
            canvas.setFillColor(colors.HexColor("#475569"))
            canvas.setFont("Helvetica", 8)
            canvas.drawString(42, 21, "SNMK   /   CONFIDENTIAL     -     Authorized assessment")
            canvas.drawRightString(570, 21, f"Page {document.page}")
            canvas.restoreState()

        # Build document
        # multiBuild is required for the TOC page numbers (it re-runs until stable).
        doc.multiBuild(story, onFirstPage=footer, onLaterPages=footer)
        return buf.getvalue()
