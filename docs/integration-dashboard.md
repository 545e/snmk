# Integration dashboard

Expand **Integration dashboard** below the Dashboard overview cards. The view reads the SNMK MAP provider registry, email configuration and MAP database status on demand. It refreshes every 60 seconds while visible. Refresh requests use the existing authenticated API client. No provider credentials or external tests are needed.

**Configured** means server configuration is present. **Connected** reflects a stored provider result. Neither guarantees current external availability. An unavailable endpoint is named separately. The table and chart cover only returned providers.

Select a status bar to filter, search a provider or category and click a column heading to sort. CSV export includes the filtered rows, their status and the dashboard check time in UTC. No raw error messages, locations or keys are exported.

After the dashboard module loads, **Offline distance and bearing** uses decimal or DMS coordinates locally. Its great-circle distance is an estimate on a sphere. It does not calculate road routes or elevation. This feature does not make the entire application available offline.

In **MAP → Shared Location → Distance rings**, enter a point, choose spacing and draw. Three dashed reference circles appear on the Distance rings layer. Drawing again replaces the circles. Clear rings leaves other markers intact. Choose Offline before plotting to avoid requesting external tiles for that area.

## Frontend build

FastAPI serves the committed dashboard bundle. Running SNMK does not require Node. Only the integration dashboard uses this build. The rest of MAP continues to use the existing scripts.

To edit the dashboard, use Node 22.12+ or Node 24. From the frontend directory run `npm ci` and `npm run build`. The build type-checks src/integration-dashboard.ts, bundles Lucide and Turf.js, compiles prefixed Tailwind utilities without a global reset, and generates third-party notices. Commit the source, lockfile, web/static/integration-dashboard.js and web/static/integration-licenses.txt together. Vite does not empty the existing static directory.

Run `python -m pytest -q tests/test_v46_dashboard_browser.py` from the repository root with Playwright and Chromium installed. Set SNMK_TEST_CHROMIUM to a local Chromium executable if needed. Install the frontend dependencies first to include axe-core checks. These automated checks cover the dashboard panel only.
