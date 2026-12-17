# Web Security Headers - Security Design

This document covers the **authorization policy, threat model, SSRF design,
data retention and evidence model** for the Web Security Headers and
Clickjacking Analyzer.

## 1. Authorization and acceptable use

- Only scan systems you own or have written permission to assess.
- Every scan requires `authorization_confirmed=true`, and the confirmed scope
  is stored with the scan (`authorization_scope`) and in the audit log.
- The analyzer is passive: one GET per redirect hop, a standard user agent, no
  payloads, no form submission, no authentication bypass, no browser rendering.
- Do not use it to enumerate third-party estates, to bypass access controls or
  to probe internal networks you are not authorized to assess.
- Results are evidence of header configuration, not a penetration test.

## 2. Threat model

| Threat | Mitigation |
|---|---|
| SSRF to internal services | Reuses `core.scope_policy`: resolves the name, rejects loopback, RFC1918, link-local, multicast, reserved and cloud metadata; lab mode only for explicitly authorized private targets, never metadata |
| DNS rebinding | Addresses for a host are recorded on the first hop; a later resolution introducing a new address is refused (`DNS_REBINDING`) |
| Redirect-based SSRF | Every `Location` is resolved and re-validated before it is requested |
| Port scanning via URL | Only ports in `WEBSEC_ALLOWED_PORTS` (default 80,443) are permitted |
| Huge/slow responses | Connect/read/total timeouts and a byte cap; the body is discarded |
| Request smuggling / header injection | CR, LF and NUL are rejected; URLs with credentials are rejected |
| Secret leakage into evidence | `Set-Cookie`, `Authorization`, API-key headers and sensitive query parameters are redacted before storage or display |
| Malicious header content (XSS in the UI) | Frontend escapes every value before inserting HTML |
| Prompt injection into AI | Header values are sanitized with `sanitize_untrusted_input_for_llm` and the prompt states they are data |
| Cross-tenant access | Endpoints use the platform role dependency; scans are keyed by id and deletable |

## 3. SSRF protection design

`core/web_security/url_guard.py`:

1. `normalize_target_url` - scheme allow-list (`http`/`https`), host required,
   no credentials, no non-ASCII host, no control characters, max length.
2. `validate_target_url` - resolves the host **once**, then calls
   `scope_policy.validate_target(..., resolved_ips=<same set>)` so every
   resolved address is classified (public / private / metadata / ...).
3. `guarded_fetch` - per hop: re-validate, then request with
   `follow_redirects=False`; only 301/302/303/307/308 are followed, after the
   new URL passes the same checks. The address set for each host must not grow.
4. Failures return evidence with an error code (`SSRF_BLOCKED`,
   `DNS_REBINDING`, `TIMEOUT`, `TOO_MANY_REDIRECTS`, ...), never a partial success.

Residual limitation: like every application-level guard that validates DNS and
then connects by name, a rebinding between the last check and the TCP connect
is not fully eliminated. The address-set check closes the window between hops.
Deployments that need stronger guarantees should put the scanner behind an
egress proxy with a fixed allow-list.

## 4. Data retention

- Scans and their evidence stay in the platform SQLite database until deleted.
- `DELETE /api/v1/security-scans/{scan_id}` removes the scan, findings,
  observations, clickjacking result and evidence; the audit entry remains.
- Only redacted metadata is stored: no response bodies, no cookie values, no
  credentials. Retain results only as long as your engagement requires.

## 5. Evidence model

Every scan stores:

| Field | Meaning |
|---|---|
| `target_url`, `final_url` | Requested and final (post-redirect) URL, sensitive query values redacted |
| `redirect_chain` | Each hop with status and next location |
| `method`, `status_code` | GET and the observed HTTP status |
| `scanner_version` | `websec-headers/1.0.0` |
| `evidence_sha256` | SHA-256 over canonical (sorted, redacted) headers, URLs, status and cookie names |
| `headers` | All response headers, lower-cased and redacted |
| `addresses` | Resolved IPs per host that were validated |
| `elapsed_ms`, `bytes_read`, `truncated` | Fetch measurements |
| `limitations` | What the scan could not prove |

The hash lets an analyst confirm that a stored result matches the response it
came from; it is reproducible from the stored evidence.
