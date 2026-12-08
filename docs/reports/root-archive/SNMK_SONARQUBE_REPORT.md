# SNMK SonarQube Report

**Date:** 2026-11-29  
**Configuration Inspected:** `sonar-project.properties`, `.github/workflows/sonarqube.yml`, `coverage.xml`  
**Verification Status:** CI VERIFIED (GitHub Actions `SonarQube Static Analysis` run `46219256839` on `0f6eb56` completed `success`; no local SonarQube server installed on this host)

---

## 1. Configuration Audit (`sonar-project.properties`)

- `sonar.projectKey=snmk`, `sonar.projectName=SNMK Autonomous Cybersecurity Platform`, `sonar.projectVersion=2.4.0`.
- Exclusions properly omit `.venv/**`, `venv/**`, `.git/**`, `data/**`, `tools/bin/**`, `backups/**`, `node_modules/**`, `web/static/vendor/**`, and `coverage.xml` path is configured at `sonar.python.coverage.reportPaths=coverage.xml`.
- **Technical Debt Items Observed:** Large monolithic files (`core/database.py` 10,500+ lines, `web/server.py` 9,500+ lines, `web/static/app.js` 18,400+ lines) increase cognitive complexity metrics; OpenAPI duplicate warnings (`17 -> 0`) and duplicate `GET /metrics` route were resolved.

---

## 2. Limitation / Execution Evidence

- A local `sonar-scanner` binary / SonarQube Server is unavailable in this Windows workstation environment (`sonar-scanner` not tested locally).
- Remote GitHub Actions workflow **SonarQube Static Analysis** (`46219256839` at commit `0f6eb56`) completed with conclusion **`success`**.
