# SNMK Known Issues

1. **Snyk Open Source Advisories Without Direct Upgrade (`requirements.txt`):**
   - `snyk test` reports 5 open issues in transitive/direct dependencies with no direct upstream upgrade/patch at this time:
     - `httpx@0.29.0`: `SNYK-PYTHON-HTTPX-23352778` (High), `SNYK-PYTHON-HTTPX-23352826` (Medium)
     - `pypdf@7.4.2`: `SNYK-PYTHON-PYPDF-24636147` (High)
     - `piexif@1.1.3`: `SNYK-PYTHON-PIEXIF-2312874` (Medium)
     - `setuptools@84.2.1`: `SNYK-PYTHON-SETUPTOOLS-23787324` (Medium)
   - These are tracked transparently and are not suppressed in `.snyk`.
2. **Snyk SCM PR Check (`security/snyk (545e)`):**
   - Snyk's GitHub App PR check runs in Snyk's cloud resolver; if the Snyk organization's configured Python version is older than 3.10, `requirements.txt` packages requiring `>=3.10` (`qrcode`, `pypdf`, `playwright`, `setuptools`) require Snyk's project Python setting to be set to 3.11 or 3.12.
3. **Optional `libpcap` Headers on Newer Linux Runners:**
   - On runners without `libpcap-dev`, packet capture tests skip cleanly rather than failing.
