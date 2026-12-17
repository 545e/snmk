# Web Security Headers - API, Developer and Test Guide

## 1. API (OpenAPI available at `/docs`)

All routes are under `/api/v1` and require the platform role dependency
(`admin`/`operator`).

| Method | Path | Purpose |
|---|---|---|
| POST | `/security-headers/scans` | Create a header scan |
| GET | `/security-headers/scans/{scan_id}` | Full scan (observations, findings, clickjacking, evidence ref) |
| GET | `/security-headers/scans/{scan_id}/findings?severity=` | Findings only |
| POST | `/clickjacking/scans` | Clickjacking assessment |
| GET | `/clickjacking/scans/{scan_id}` | Clickjacking result |
| GET | `/security-scans` | History (`scan_type`, `target`, `limit`, `offset`) |
| GET | `/security-scans/{scan_id}/report?fmt=json\|csv\|html\|pdf` | Report export |
| GET | `/security-scans/{scan_id}/evidence` | Evidence hash and audit trail |
| GET | `/security-scans/{scan_id}/compare` | Diff against the previous completed scan |
| POST | `/security-scans/{scan_id}/explain` | AI explanation of stored evidence |
| POST | `/security-scans/{scan_id}/cancel` | Cancel a running background scan |
| DELETE | `/security-scans/{scan_id}` | Delete the scan and its evidence |
| GET | `/security-headers/health` | Module health |

### Scan request body

```json
{
  "target_url": "https://example.com/",
  "authorization_confirmed": true,
  "lab_mode": false,
  "profile": "standard",
  "assessment_id": "ASSESS-2026-001",
  "idempotency_key": "optional-client-key",
  "background": false
}
```

`background=true` returns immediately with `{"scan_id": "...", "status": "RUNNING"}`
and the UI polls it. Reusing an `idempotency_key` returns the existing scan with
`idempotent_replay: true`.

### Example

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/security-headers/scans \
  -H "Content-Type: application/json" \
  -d '{"target_url":"https://example.com/","authorization_confirmed":true}'
```

## 2. Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `WEBSEC_CONNECT_TIMEOUT` | 5 | TCP/TLS connect timeout (s) |
| `WEBSEC_READ_TIMEOUT` | 10 | Per-read timeout (s) |
| `WEBSEC_TOTAL_TIMEOUT` | 30 | Whole-scan budget (s) |
| `WEBSEC_MAX_REDIRECTS` | 5 | Redirect hops |
| `WEBSEC_MAX_RESPONSE_BYTES` | 512000 | Body byte cap (body is discarded) |
| `WEBSEC_ALLOWED_PORTS` | 80,443 | Permittable target ports |
| `WEBSEC_ALLOW_LAB_MODE` | false | Lets a request's `lab_mode` allow private/loopback targets |
| `WEBSEC_RATE_LIMIT` | 10 | Scans per minute per operator |
| `WEBSEC_USER_AGENT` | `SNMK-WebSecurityHeaders/...` | Controlled user agent |

## 3. Developer setup

```powershell
git clone https://github.com/545e/snmk.git
cd snmk
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
copy .env.example .env
.venv\Scripts\python run.py          # http://127.0.0.1:8000
```

Key files: `core/web_security/{url_guard,headers_analyzer,clickjacking,scan_store,service}.py`,
`web/web_security_api.py`, `web/static/web_security_headers.js` and the
`viewWebSecurityHeaders` block in `web/static/index.html`.

## 4. Test instructions

```powershell
# Focused module tests
.\venv\Scripts\python.exe -m pytest tests/test_web_security_guard.py tests/test_web_security_headers.py tests/test_web_security_clickjacking.py tests/test_web_security_api.py -v

# Browser e2e (starts its own server and controlled target)
.\venv\Scripts\python.exe tests\e2e_web_security_headers_browser_test.py

# Full regression
.\venv\Scripts\python.exe -m pytest -q
```

Tests use a controlled local HTTP server and isolated SQLite databases; no
external site is contacted and no environment variable is changed permanently
(`monkeypatch` restores everything).

## 5. CI/CD

The repository pipelines (`.github/workflows/ci.yml`, `codeql.yml`, `snyk.yml`,
`sonarqube.yml`, `docker-build.yml`) run on the platform matrix
(Ubuntu/Windows/macOS, Python 3.10-3.12). The new module is pure Python plus a
static JS file, so it runs on every job.

### Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Port N is not allowed` | Test server on a random port | Set `WEBSEC_ALLOWED_PORTS` in the test fixture |
| `Target refused: SSRF ...` | Loopback/private target without lab | Set `WEBSEC_ALLOW_LAB_MODE=true` and request `lab_mode=true` (tests only) |
| `403 Explicit authorization confirmation...` | Missing checkbox/flag | Send `authorization_confirmed=true` |
| `429 Rate limit` | `WEBSEC_RATE_LIMIT` exceeded | Wait or raise the limit |
| Report 404 | Scan was deleted | Re-run the scan |
| PDF export fails | `reportlab` missing | `pip install -r requirements.txt` |
| Browser e2e timeout | Slow machine / port busy | Re-run; the script waits on conditions, not fixed sleeps |
