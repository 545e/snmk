# Have I Been Pwned — SNMK integration

The HIBP provider appears in the existing integrations registry as `hibp` in the Threat Intelligence category. It needs no credentials. Add it through the existing integration management interface and use Test Connection.

The connection test queries HIBP's fixed public `latestBreach` endpoint and returns service status, latency and the most recently added breach timestamp. The timestamp is the date HIBP added a record, not necessarily when the incident occurred. It does not indicate that SNMK, its users or a target are compromised.

The adapter does not send API keys, passwords, email addresses, hashes or target domains; does not follow redirects or accept custom endpoints; and does not ingest the full breach record. Connection errors, unexpected responses and rate limits are not successful checks. This is a public awareness integration, not automated account or domain scanning.

For your own account, visit https://haveibeenpwned.com/. For an authorized business, use HIBP's domain verification and dashboard at https://haveibeenpwned.com/Dashboard. For personal password screening use https://haveibeenpwned.com/Passwords or a trusted password manager. Keep account-level findings private and classify confirmed historical exposure separately from current account compromise.

Official API documentation: https://haveibeenpwned.com/API/v3

Offline tests: `python -m pytest tests/test_hibp_integration.py -q`.

## Related service-health integrations

In the existing integrations manager, add **GitHub Service Health** or **Cloudflare Service Health**, then select Test. Both are public, credential-free, fixed-endpoint checks. Use the Service Health category filter to see them together. Provider-reported disruptions and maintenance are marked DEGRADED, while transport errors and malformed responses are not treated as successful checks. These statuses describe vendor availability only, not vulnerabilities or proof of local compromise. Consult the official status pages for incident details. No recurring polling or alerts are enabled by these adapters.

Before applying a fix: check the provider's status, confirm the problem locally, review available official patches and backups, and document the outcome. Existing CISA KEV, FIRST EPSS and SCA integrations should be used only for defensive patch assessment; public advisories alone do not establish that a local system is affected.

Offline tests: `python -m pytest tests/test_public_service_status.py tests/test_hibp_integration.py -q`.
