# SNMK Regression Checklist

Run these checks before pushing or merging any PR:

1. **Feature Preservation Suite:**
   ```bash
   python -m pytest tests/test_feature_preservation.py -q
   ```
2. **Email Security & Breach Intelligence:**
   ```bash
   python -m pytest tests/test_email_security_v45.py -q
   ```
3. **MAP V4 & Mobile QR:**
   ```bash
   python -m pytest tests/test_mobile_location_qr.py tests/test_map_full_app.py tests/test_map_intelligence.py tests/test_map_workspace.py -q
   ```
4. **Dependency Integrity & Audits:**
   ```bash
   python -m pip check
   python -m pip_audit
   ```
   - Confirm `Pillow` and `ReportLab` are NOT installed.
   - Confirm `pyvips`, `typst`, `pypdf`, `piexif`, and `qrcode` ARE installed.
5. **Linting & Syntax:**
   ```bash
   flake8 . --count --select=E9,F63,F7,F82,F401,F811,F821,F823 --show-source --statistics --exclude=venv,.git,SWA
   ```
6. **GitHub Actions & Security Gates:**
   - CodeQL (Python + JavaScript/TypeScript)
   - SonarQube Analysis
   - Cross-Platform CI (Ubuntu 3.10/3.11/3.12, Windows 3.12, macOS 3.12)
   - Docker Build & Container Verification
   - OWASP ZAP Passive Scan
   - Platform Engineering Quality Gates
