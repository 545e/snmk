# Compliance Mapping

The Compliance view maps persisted SNMK findings to security-framework
controls. It is a triage aid, **not** an audit: a mapped control with no open
findings is never described as compliant.

## Frameworks

| Framework | Controls | How findings map |
|---|---|---|
| OWASP Top 10 (2021) | A01-A10 | Finding OWASP category, or a curated CWE family |
| OWASP API Top 10 (2023) | API1-API10 | Only when the finding text states `APIx` |
| CWE | Observed CWEs | One control per distinct CWE in the findings |
| CVSS | Severity bands | Exact severity label per band |
| PCI DSS v4.0 | 8 curated requirements | Curated OWASP/CWE relations |
| ISO/IEC 27001:2022 | 8 Annex A controls | Curated OWASP/CWE relations |
| SOC 2 | 6 TSC criteria | Curated OWASP/CWE relations |
| NIST CSF 2.0 | 7 subcategories | Curated OWASP/CWE relations |
| Custom | Operator-defined | `match_cwe` / `match_owasp` (or left unassessed) |

## Control status

| Status | Meaning |
|---|---|
| `OPEN_ISSUES` | At least one mapped finding is open |
| `PARTIALLY_ADDRESSED` | Some mapped findings are closed, some open |
| `ADDRESSED` | Every mapped finding is `RESOLVED_VERIFIED`, `FALSE_POSITIVE`, `DUPLICATE` or `ACCEPTED_RISK` (or remediation `RESOLVED`/`RISK_ACCEPTED`) |
| `NOT_ASSESSED` | No finding maps to this control - the default, never "pass" |

## Metrics

- **Coverage %** = controls touched by findings / total controls.
- **Remediation %** = addressed controls / assessed controls.

Neither number is a compliance percentage.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/compliance/overview` | Live assessment of every framework |
| POST | `/api/v1/compliance/assess` | Runs it and persists finding-to-control mappings |
| GET | `/api/v1/compliance/frameworks` | Framework catalog |
| GET | `/api/v1/compliance/frameworks/{framework}/controls` | One framework |
| GET/POST | `/api/v1/compliance/controls` | List / add custom controls |
| DELETE | `/api/v1/compliance/controls/{control_id}` | Delete a custom control |
| GET | `/api/v1/compliance/findings/{finding_id}` | Persisted mappings + evidence for one finding |
| GET | `/api/v1/compliance/evidence` | Evidence links |
| GET | `/api/v1/compliance/export?fmt=json\|csv` | Export |

The pre-existing `/api/v1/audit/compliance` endpoint is unchanged.

## Database

Additive tables in the platform SQLite database: `compliance_controls`,
`finding_compliance` and `compliance_evidence` (see `core/compliance_store.py`).

## Tests

```powershell
.\venv\Scripts\python.exe -m pytest tests/test_compliance_engine.py tests/test_compliance_api.py -v
.\venv\Scripts\python.exe tests\e2e_compliance_browser_test.py
```
