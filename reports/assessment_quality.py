"""Read-only checks on saved report inputs. No network or model calls."""
from collections import Counter
from html import escape
from urllib.parse import urlsplit

from core.scoring import severity_from_score


def _location(value):
    try:
        if not value or not value.isprintable() or "\\" in value:
            return None
        url = urlsplit(value)
        if url.scheme not in {"http", "https"} or not url.hostname:
            return None
        if "%" in url.path or any(x in {".", ".."} for x in url.path.split("/")):
            return None
        port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
        return url.scheme, url.hostname, port, url.path or "/"
    except (AttributeError, ValueError, TypeError):
        return None


def _host(value):
    return str(value or "").lower().rstrip(".")


def report_inputs(scan, findings):
    """Reject foreign scan IDs and isolate unrelated discovery hostnames."""
    owned = [f for f in findings if scan.id and f.scan_id == scan.id]
    withheld = len(findings) - len(owned)
    recon = scan.recon_data
    loc = _location(scan.target_url)
    if not recon or not loc:
        return scan, owned, withheld, 0
    host = _host(loc[1])
    kept = []
    for row in recon.subdomains:
        name = _host(row.get("subdomain") or row.get("hostname") or row.get("name"))
        if host and name and (name == host or name.endswith("." + host)):
            kept.append(row)
    omitted = len(recon.subdomains) - len(kept)
    if omitted:
        clean = recon.model_copy(update={"subdomains": kept, "subdomain_metrics": {}})
        scan = scan.model_copy(update={"recon_data": clean})
    return scan, owned, withheld, omitted


def inspect_records(scan, findings, foreign, hosts):
    target = _location(scan.target_url)
    groups = Counter()
    rows = []
    for f in findings:
        where = _location(f.endpoint)
        match = "Unknown"
        if target and where:
            match = ("Different origin" if target[:3] != where[:3] else
                     "Same path" if target == where else "Different path")
        # A shared endpoint is only a candidate for review, never proof of duplication.
        if where:
            groups[(where, f.method.upper(), f.parameter)] += 1
        rows.append({
            "path_check": match,
            "request_recorded": bool((f.request_evidence or "").strip()),
            "response_recorded": bool((f.response_evidence or "").strip()),
            "rating_review": bool(f.cvss_score > 0 and
                                  severity_from_score(f.cvss_score) != f.severity.value),
        })
    return {
        "excluded_scan_rows": foreign,
        "withheld_hostnames": hosts,
        "path_review": sum(r["path_check"] != "Same path" for r in rows),
        "missing_response": sum(not r["response_recorded"] for r in rows),
        "shared_endpoint_groups": sum(n > 1 for n in groups.values()),
        "rating_review": sum(r["rating_review"] for r in rows),
        "records": rows,
    }


def summary(q):
    return (f"Assessment Quality Center | {q['excluded_scan_rows']} foreign findings excluded, "
            f"{q['withheld_hostnames']} hostnames withheld, {q['path_review']} paths to review, "
            f"{q['missing_response']} missing response records, "
            f"{q['shared_endpoint_groups']} shared endpoint groups, "
            f"{q['rating_review']} ratings to reconcile. "
            "Score reflects recorded findings. Path comparison does not establish authorization. "
            "Evidence presence alone does not verify a finding.")


def quality_html(q, ids, detailed):
    panel = '<section class="report-section"><h2>Assessment Quality Center</h2>'
    panel += '<p>' + escape(summary(q).split(" | ", 1)[1]) + '</p>'
    if detailed and q["records"]:
        panel += ('<details><summary>Evidence Explorer</summary><div style="overflow:auto">'
                  '<table><thead><tr><th>Report ID</th><th>Target comparison</th>'
                  '<th>Request</th><th>Response</th><th>Rating</th></tr></thead><tbody>')
        for key, row in zip(ids, q["records"]):
            cells = (key, row["path_check"],
                     "Recorded" if row["request_recorded"] else "Missing",
                     "Recorded" if row["response_recorded"] else "Missing",
                     "Review" if row["rating_review"] else "—")
            panel += "<tr>" + "".join("<td>" + escape(v) + "</td>" for v in cells) + "</tr>"
        panel += "</tbody></table></div></details>"
    return panel + "</section>"
