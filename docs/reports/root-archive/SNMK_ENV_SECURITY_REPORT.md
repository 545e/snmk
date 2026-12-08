# SNMK Environment & Secrets Security Report

**Date:** 2026-11-28

## 1. Checks performed (no secret values displayed)

| Check | Result |
|---|---|
| `.env` gitignored | Yes — `.gitignore` contains `.env`, `.env.*`, with `!.env.example` |
| `.env` modified/overwritten | **No** — existing file preserved |
| `.env.example` placeholders | Yes — key lines use placeholder tokens; safe template |
| Hardcoded secrets introduced | None — new code reads only `SNMK_NMAP_*` non-secret settings |
| Secrets in new reports | None |
| Frontend secret exposure | None — no `VITE_*`/API key values added to JS |
| Docker image secrets | None baked by this change set |

## 2. New configuration variables (non-secret)

| Variable | Default | Purpose |
|---|---|---|
| `SNMK_NMAP_ENABLED` | `1` | Disable Nmap discovery and keep socket fallback |
| `SNMK_NMAP_PORT_SPEC` | `1-65535` | Full TCP by default; `top1000` or explicit ranges supported |
| `SNMK_NMAP_PROTOCOL` | `tcp` | `tcp` or `udp` (separate inventories) |
| `SNMK_NMAP_TIMEOUT` | `300` | Bounded timeout in seconds |
| `SNMK_NMAP_SERVICE_DETECTION` | `1` | Toggle dynamic `-sV` phase |
| `SNMK_NMAP_BINARY` | empty | Optional explicit executable path (validated) |

## 3. Secret scan

`gitleaks detect --no-git --source core` → 5 findings, all in `core/js_intelligence.py` as well-known example values used for false-positive suppression (`jwt`, `private-key` rules, lines 70/387/677). Reviewed as non-credentials; no rotation required. Actual values were not copied into this report.

## 4. Recommendations

- Add the new `SNMK_NMAP_*` variables to `.env.example` with safe defaults (documentation change only; do not touch `.env`).
- Run a full-repository gitleaks scan (excluding large binary DB/report exports) in CI with GitHub Actions Secrets for any required tokens.
- Keep `SWA_AUTH_ENABLED` disabled only for isolated lab use; enable authentication for any network-exposed deployment.
