# Web Security Headers & Clickjacking Analyzer - User Guide

**Location:** Security Tools -> *Headers & Clickjacking* (`viewWebSecurityHeaders`)
**API:** `/api/v1/security-headers/*`, `/api/v1/clickjacking/*`, `/api/v1/security-scans/*`
**Scanner version:** `websec-headers/1.0.0`

## What it does

It fetches an authorized URL once (GET, following redirects only after re-validating
each hop) and analyzes the response headers. Nothing is exploited and nothing is
rendered: the clickjacking result is a header assessment.

## Using the view

1. Enter the target URL (`http://` or `https://`; a bare host gets `https://`).
2. Tick **I confirm I am authorized to test this target.** Scans without this are
   refused with HTTP 403.
3. Optionally tick **Lab mode** for loopback/private targets. Lab mode is only
   effective when the deployment sets `WEBSEC_ALLOW_LAB_MODE=true`; cloud metadata
   addresses are blocked even then.
4. Choose a profile:
   - **Quick** - header analysis only.
   - **Standard** - headers plus clickjacking assessment.
   - **Deep** - Standard plus an AI explanation when a provider is configured.
5. Press **Start Header Scan** or **Test Clickjacking**. The scan runs as a
   background job; the progress bar and status line follow it, and **Cancel**
   stops it.
6. Review findings (filter by severity), header observations, the clickjacking
   panel, redirect chain, redacted metadata and remediation guidance.
7. Export JSON / CSV / HTML / PDF, print the HTML report, retest, or compare with
   the previous scan of the same target. History keeps every scan with its
   evidence hash.

## Reading the results

- **Score (0-100)** - header hygiene only. Start at 100 and subtract
  Critical 30, High 15, Medium 7, Low 3 (Informational 0) per distinct finding.
  Grade: A >= 90, B >= 80, C >= 70, D >= 60, F < 60. A high score does **not**
  prove the site is secure.
- **Verification states** - `Observed` (header seen/absent), `Confirmed` (only
  when directly provable), `Needs manual verification` (impact depends on
  rendering or attacker control), `Blocked`, `Timed out`, `Failed safely`,
  `Not applicable`.
- **Confidence** - High for direct header observations, Medium for heuristics,
  Low for behavior that was not reproduced.

## Headers inspected

HSTS, CSP (including report-only and duplicate policies), X-Frame-Options,
X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, COEP,
Cache-Control, Clear-Site-Data (not applicable on a normal page), Expect-CT
(obsolete), `Set-Cookie` attributes, CORS headers and technology-disclosure
headers (`Server`, `X-Powered-By`, ...).

## Scan limitations

- One GET per hop; no form submission, no authenticated sessions, no JS execution.
- Header content can differ per route, user agent or authentication state; a
  single response is a sample, not the whole site.
- CSP bypasses, CORS origin reflection and clickjacking exploitability require
  rendering or multi-origin tests that are **not** performed.
- Response bodies are read only to enforce the size limit; they are never stored.
- `Set-Cookie` values are discarded; only attributes are reported.
- The score is a heuristic. Treat findings marked *Needs manual verification*
  as leads, not confirmed vulnerabilities.

## Remediation guide

| Finding | Fix |
|---|---|
| Missing/weak HSTS | `Strict-Transport-Security: max-age=31536000; includeSubDomains` over HTTPS only |
| Missing CSP | Start with `default-src 'self'; script-src 'self' 'nonce-<random>'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'` |
| CSP `unsafe-inline`/`unsafe-eval`/wildcard | Move inline scripts to files with nonces/hashes; remove eval; list explicit origins |
| No clickjacking protection | `X-Frame-Options: DENY` + `Content-Security-Policy: frame-ancestors 'none'` |
| Missing `X-Content-Type-Options` | `nosniff` |
| Weak Referrer-Policy | `strict-origin-when-cross-origin` or `no-referrer` |
| Cookie without Secure/HttpOnly/SameSite | Add all three (`SameSite=Lax` or `Strict`; `None` requires `Secure`) |
| CORS `*` with credentials | Return one explicit trusted origin |
| Technology disclosure | Remove version banners |
| Plain HTTP target | Serve HTTPS and redirect HTTP to it |

## Example report (synthetic target)

Scanning the controlled test target used by the tests (local server, lab mode)
produced: score 70 (C), HTTP 200, findings *High: Target is served over plain
HTTP*, *Medium: CSP allows 'unsafe-inline' scripts*, *Low: CSP has no base-uri
restriction*, plus informational COOP/CORP disclosures, and clickjacking
verdict `PROTECTED_BY_HEADERS` (not browser-verified). No real domain is
involved. Reproduce with `tests/e2e_web_security_headers_browser_test.py`.
