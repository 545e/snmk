# SNMK WAF Security & Integration

**Modules:** `core/waf_security.py` · `web/waf_api.py`
**Tests:** `tests/test_waf_security.py` (8 passing)

## Scope

This module analyzes WAF configuration and health. It **never changes a
production WAF rule**: `validate_waf_change()` refuses any change that lacks
human approval, a configuration backup, a reviewed diff and a rollback plan,
and it always returns `auto_apply: false`.

## Provider catalog

Cloudflare WAF · AWS WAF · Azure Web Application Firewall · Google Cloud Armor ·
ModSecurity + OWASP CRS · NGINX + OWASP CRS.

Providers without a configured integration are reported as
`NOT CONFIGURED`; configured ones report `HEALTHY`,
`AUTHENTICATION FAILED`, `FAILED` or `NOT TESTED` from their stored status.
No provider API is called without credentials, and a green ping is never
treated as proof that rules are correct.

## ModSecurity / CRS configuration analysis

`POST /api/waf/modsecurity/analyze` statically reviews an uploaded config:

| Check | Severity |
|---|---|
| `SecRuleEngine Off` | HIGH |
| OWASP CRS not included | HIGH |
| `SecRuleEngine DetectionOnly` | MEDIUM |
| Audit logging disabled | MEDIUM |
| Rule exclusions (`SecRuleRemoveById` / `ctl:ruleRemoveById`) | MEDIUM |
| Inbound anomaly threshold > 20 | MEDIUM |
| Outdated CRS major version, paranoia level 1, huge body limit | LOW |

The analysis is static: no rule is executed and nothing is written to disk.

## API

| Endpoint | Role | Purpose |
|---|---|---|
| `GET /api/waf/overview` | admin/operator | Provider catalog + truthful statuses |
| `POST /api/waf/modsecurity/analyze` | admin/operator | Static config review |
| `POST /api/waf/change/validate` | admin | Enforce change-safety controls |

## Limitations

- Cloud WAF rule retrieval and event correlation require configured provider
  credentials; until then those providers stay `NOT CONFIGURED`.
- No WAF configuration is modified automatically by design.
