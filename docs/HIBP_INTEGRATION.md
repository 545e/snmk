# HIBP Email Breach Integration

SNMK uses the official Have I Been Pwned API v3 for authorized email-breach lookups.

## Server-side configuration

Set these only in the server/secret manager environment:

~~~env
HIBP_ENABLED=true
HIBP_API_KEY=<server-side HIBP subscription key>
HIBP_USER_AGENT=SNMK-VAPT/4.5
HIBP_TIMEOUT_SECONDS=10
HIBP_RATE_LIMIT=10
HIBP_RATE_WINDOW_SECONDS=60
EMAIL_EXTERNAL_LOOKUPS_ENABLED=true
EMAIL_REQUIRE_CONSENT=true
EMAIL_REQUIRE_OWNERSHIP=true
~~~

The key must never be sent to the browser, committed to Git, written to reports, or included in logs/screenshots. SNMK uses the hibp-api-key and user-agent headers on the server-side request:

~~~http
GET https://haveibeenpwned.com/api/v3/breachedaccount/{url_encoded_email}?truncateResponse=false
hibp-api-key: <server-side secret>
user-agent: SNMK-VAPT/4.5
~~~

## Required behavior

- Require explicit consent and authorized ownership before the request.
- Use bounded timeout and SNMK local per-account rate limiting.
- Audit only a masked email and outcome; never log the raw address or key.
- 404 means NO_MATCHES and is the only response that may say no known matching breaches were found.
- 401 → INVALID_KEY; 403 → PERMISSION_DENIED; 429 → RATE_LIMITED; timeout/network/provider failures → SERVICE_UNAVAILABLE.
- Display breach name, breach date, added date, modified date, exposed data classes, masked email, provider, and checked timestamp.
- Never check, return, or store passwords. HIBP email breach search is separate from the free Pwned Passwords API.

## Safe test fixture

Before real queries, use HIBP's documented integration fixture:

- Email: account-exists@hibp-integration-tests.com
- Test key: 00000000000000000000000000000000

The test fixture is used only in mocked/integration validation and must not be treated as production data.
