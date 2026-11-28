# SNMK Application Security Audit Report

**Date:** 2026-11-28  
**Scope:** Source review + targeted secret scan. No unauthorized targets tested. No credentials reproduced.

## 1. Summary

| Category | Finding | Risk | Status |
|---|---|---|---|
| Command injection | Nmap invocation uses argv arrays; port spec regex-validated; target validated by `validate_tool_target`; `-` prefix rejected | Low | Verified in new engine |
| Authorization | Every scan target passes scope policy; `/nmap-scan` derives target from the stored scan, not caller input | Low | Verified |
| SSRF | Existing scope policy + SSRF guard retained; lab authorization required for private ranges | Medium | Retained |
| Path traversal | Evidence directory uses sanitised scan id and normalized path containment checks (added by parallel security hardening) | Low | Verified |
| Secret exposure | `.env` is gitignored; `.env.example` uses placeholders; no secrets printed or written to reports | Low | Verified |
| XSS | Dashboard inventory uses `textContent` for all scanner-derived values; no `innerHTML` with result data | Low | Verified |
| Frontend secret exposure | No API keys added to JS; no `VITE_*` secrets introduced | Low | Verified |
| LLM honesty | LLM-generated content is not used to create port/finding evidence in the new path | Low | Verified |
| Secret scan | `gitleaks detect --no-git --source core` reported 5 hits | Info | Reviewed, see §3 |

## 2. Safe execution controls (new engine)

- `subprocess` argument arrays only — no `shell`, no string interpolation of user input.
- Port spec validation: `1-65535` ranges/lists, explicit list inputs normalised, injection strings rejected.
- Executable discovery: env override `SNMK_NMAP_BINARY` (must exist and be executable), PATH, standard install paths.
- Bounded timeout (default 300 s), bounded retries (≤3), explicit process terminate/kill on timeout, cancellation registry.
- Output bounded (stderr truncated to 2000 chars in evidence errors), XML written to a contained evidence directory.
- Failed/partial scans are explicitly marked; no fabricated ports, services or reasons.

## 3. Secret scanning result (actual)

Tool: `tools/bin/gitleaks.exe` v8.30.1, command `detect --no-git --source core` → **5 findings**:
- `core/js_intelligence.py` lines 70, 387, 677 (rule ids `jwt`, `private-key`; two duplicates).

Manual review: these are **hardcoded well-known example values** (`KNOWN_EXAMPLE_VALUES`) used to suppress false positives when scanning JavaScript. They are documentation/test fixtures, not live credentials. **No rotation required.** No real key values are reproduced in this report.

Not scanned in this pass: binary DB files, `data/`, and historical report exports. A full-repo gitleaks run with `--no-git` is recommended before release.

## 4. OWASP notes

- **A03 Injection:** addressed for Nmap path (argv + allow-listed flags).
- **A01 Broken Access Control:** scope validation retained; no auth disabled.
- **A07 Identification/Auth:** unchanged (existing auth hardening tests pass).
- **A05 Misconfiguration:** new scanner settings are opt-out via env, documented.
- **A10 SSRF:** unchanged; lab targets require explicit authorization.

## 5. Residual risks

- Nmap itself runs with the privileges of the SNMK process; use `-sT` by default (implemented) and restrict `-sS` to authorized privileged contexts.
- Full TCP scanning can be disruptive to fragile devices; require approval before intrusive scans (scope policy enforcement retained).
- The repository contains many historical reports; ensure release packaging excludes them if they contain sensitive evidence.
