# SNMK Startup & Version Consistency Troubleshooting

## Common Startup Issues

1. **Stale UI / Old SOC Dashboard Appearing:**
   - Open `/#/map` and look for **Map workspace → Mobile Number → Number Intelligence**. **Network tools → Network Overview** opens `/#/map_legacy`. Click MAP in the sidebar to return to the number form.
   - From the intended checkout, compare `git rev-parse --short HEAD` with the expected build. In PowerShell, check the running server with `(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8000/static/map-v4.js).Content.Contains('v4NetworkTools')`. A missing file or False means the server is not serving this updated script.
   - Hard-refresh the browser (`Ctrl+Shift+R`) to clear cached `app.js`, `map-v4.js`, and `map-v4-panels.js`.
   - Confirm `web/static/index.html` and `web/static/map-v4*.js` are served from the active repository worktree, not a stale background process.
2. **Port Already in Use / Connection Refused:**
   - Check for existing Python/Uvicorn processes listening on `SWA_PORT` (default `8000`) and stop stale instances before launching.
3. **Missing Python Dependencies (`ModuleNotFoundError`):**
   - Ensure the active virtual environment has `requirements.txt` installed (`python -m pip install -r requirements.txt`).
   - Verify replacement packages (`pyvips`, `typst`, `pypdf`, `piexif`, `qrcode`) import cleanly.
4. **Snyk `Invalid Version: 1.2` Error:**
   - Ensure `.snyk` specifies a 3-part semver (`version: v1.25.0`), not `v1.2`.
