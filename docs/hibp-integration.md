# Have I Been Pwned — SNMK integration

The HIBP provider appears in the existing integrations registry as `hibp` in the Threat Intelligence category. It needs no credentials. Add it through the existing integration management interface and use Test Connection.

The connection test queries HIBP's fixed public `latestBreach` endpoint and returns service status, latency and the most recently added breach timestamp. The timestamp is the date HIBP added a record, not necessarily when the incident occurred. It does not indicate that SNMK, its users or a target are compromised.

The adapter does not send API keys, passwords, email addresses, hashes or target domains; does not follow redirects or accept custom endpoints; and does not ingest the full breach record. Connection errors, unexpected responses and rate limits are not successful checks. This is a public awareness integration, not automated account or domain scanning.

For your own account, visit https://haveibeenpwned.com/. For an authorized business, use HIBP's domain verification and dashboard at https://haveibeenpwned.com/Dashboard. For personal password screening use https://haveibeenpwned.com/Passwords or a trusted password manager. Keep account-level findings private and classify confirmed historical exposure separately from current account compromise.

Official API documentation: https://haveibeenpwned.com/API/v3

Offline tests: `python -m pytest tests/test_hibp_integration.py -q`.
