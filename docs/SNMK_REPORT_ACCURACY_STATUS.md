# SNMK Report Accuracy Status

**Date:** 2026-12-12

## 1. Finding data model (`core/models.py::VulnerabilityFinding`)

Every persisted finding carries: `id`, `scan_id`, `title`, `severity`,
`cvss_score`, `cvss_vector`, `cvss_version`, `cwe_id`, `owasp_category`,
`endpoint`, `method`, `parameter`, `description`, `poc_curl`, `poc_explanation`,
`request_evidence`, `response_evidence`, `remediation_advice`,
`remediation_patch`, `verified`, `confidence`, `detection_method`,
`affected_asset`, `reproduction_steps`, `impact`, `created_at`,
`lifecycle_status`, `verification_status`, `remediation_status`, `cve_id`,
`reviewer`, `false_positive_reason`, `last_status_change`.

Missing from the model but requested by the brief: an explicit *source tool*
column (the closest is `detection_method`) and an explicit *observation
timestamp* separate from `created_at`.

## 2. Verification and lifecycle states

`FindingLifecycleStatus` defines 18 codes, including `NEW`,
`NEEDS_VALIDATION`, `IN_PROGRESS`, `CONFIRMED`, `LIKELY_FALSE_POSITIVE`,
`FALSE_POSITIVE`, `DUPLICATE`, `ACCEPTED_RISK`, `FIXED_PENDING_RETEST`,
`RESOLVED_VERIFIED`, `REOPENED`, `INCONCLUSIVE`.

Mapping to the brief's classifications:

| Requested | Supported | Where |
|---|---|---|
| Confirmed | Yes | `CONFIRMED` |
| Potential | Yes | `NEEDS_VALIDATION` / `IN_PROGRESS` |
| Informational | Yes | `INFO` severity |
| Requires Manual Review | Yes | `NEEDS_VALIDATION` |
| False Positive | Yes | `FALSE_POSITIVE`, `LIKELY_FALSE_POSITIVE` |
| Inconclusive | Yes | `INCONCLUSIVE` |
| Not Tested | **No dedicated state** | Not represented |
| Tool Error | **No dedicated state** | Not represented |

## 3. Evidence and validation rules enforced

- A finding is only persisted with evidence produced by a deterministic engine
  (HTTP probe, DNS lookup, header inspection, …). No LLM may set
  `verification_status`, severity or CVSS.
- `core/scoring.py::deduplicate_findings` keys on normalized
  title + endpoint + parameter and drops rows with `verified = 0`, so
  unverified observations do not inflate the posture score.
- Analyst review is explicit: `POST /api/findings/{id}/false-positive` and
  `/transition` write the reviewer and reason.

## 4. Accuracy defects found and fixed

| Defect | Impact | Fix |
|---|---|---|
| `core/cyber_export.py` computed score with weights 25/15/5/2 instead of the canonical 30/18/8/3/1 | The same findings could show a different grade in an export than on the dashboard | Delegates to `core.scoring.compute_posture` |
| `reports/generator.py` had its own copy of the formula | Drift risk | Delegates to `core.scoring.compute_posture` |

Both report engines and the dashboard now share one definition of posture.

## 5. Redaction

`core/cyber_export.py::redact_sensitive_data` masks bearer tokens, API keys,
secrets, passwords, Basic auth headers and PEM private keys before content is
serialized into an export.

## 6. Current on-disk distribution (`findings`)

| Severity | Rows |
|---|---|
| CRITICAL | 98 |
| HIGH | 91 |
| MEDIUM | 152 |
| LOW | 589 |
| INFO | 367 |

Lifecycle: 1,291 `NEW`, 2 `IN_PROGRESS`, 1 `NEEDS_VALIDATION`, 1 `CONFIRMED`,
2 `FALSE_POSITIVE`. Verification: 890 `NEW`, 402 `NEEDS_VALIDATION`,
1 `IN_PROGRESS`, 2 `CONFIRMED`, 2 `FALSE_POSITIVE`. This is a large
un-triaged backlog, not a data-integrity problem.

## 7. Not verified

- Report content against a ground-truth external scanner on the same target.
- "Not Tested" / "Tool Error" representation (needs a model change).
- Dashboard and export count equality for every filter combination (spot-checked
  via shared scorer only).

## Classification

| Feature | Status |
|---|---|
| Evidence-based findings | PASS |
| Lifecycle / verification states | PASS (2 requested states missing) |
| Cross-surface score consistency | PASS (after fix) |
| Secret redaction | PASS |
| Backlog triage | NOT TESTED |
