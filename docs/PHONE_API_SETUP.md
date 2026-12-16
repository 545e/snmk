# Phone Intelligence Provider Setup

All providers are optional. Without credentials the platform still validates
numbers locally and reports the provider as **Not configured**. No key is ever
required for the module to load.

## Where credentials come from

Keys are read from the process environment (`.env` is loaded by
`core/env_loader.py`). They are never stored in the database, returned by the
API, or written to logs. The Provider panel only shows `configured`/`missing`.

## Providers

| Provider | Environment variables | Notes |
|---|---|---|
| Local (libphonenumber) | none | Offline, free, always available. First stage for every lookup. |
| Twilio Lookup v2 | `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` (or API key SID/secret) | Paid per lookup. Supports line type and carrier. |
| Numverify (APILayer) | `NUMVERIFY_API_KEY` | Paid plans, monthly quota. |
| IPQualityScore | `IPQUALITYSCORE_API_KEY` | Fraud score and abuse signals. Credit-based. |
| Vonage Number Insight | `VONAGE_API_KEY`, `VONAGE_API_SECRET` | Basic insight is free; standard/advanced tiers are paid. |
| Telnyx | `TELNYX_API_KEY` | Number lookup with portability data. |
| Telesign Phone ID | `TELESIGN_CUSTOMER_ID`, `TELESIGN_API_KEY` | Requires an approved account. |
| Abstract | `ABSTRACT_PHONE_API_KEY` | Phone validation with carrier/type. |

## Getting a key (general steps)

1. Create an account with the provider and complete any verification.
2. Enable the phone lookup / validation product for your account.
3. Create an API credential and copy it once into your local `.env`:
   ```
   NUMVERIFY_API_KEY=...
   ```
4. Restart SNMK, open **AI Mobile Intelligence -> API Providers**, and press
   **Test**.
5. Never commit `.env`. It is gitignored; CI runs Gitleaks.

## Capabilities and cost

Providers differ. The UI shows each provider's declared capabilities; a field a
provider does not return is shown as unavailable rather than guessed. Costs in
the provider table are estimates for ordering decisions, not billing figures:
confirm pricing and quotas with each provider.

## Health checks without spending credits

The default **Test** action performs no paid lookup. Providers without a free
credential check report `Unsupported` for the test and only run when a real
lookup is requested. Circuit breakers (3 consecutive failures, 5-minute
cooldown) keep an outage from being retried on every request.

## Adding a provider adapter

Subclass `HttpPhoneProvider` in `core/phone/providers.py`, set `id`, `name`,
`env_keys`, `capabilities`, `url_template`, `auth_kind` and implement
`_map_response()`. Register it in `PROVIDERS`, add a fixture-based test in
`tests/test_phone_providers.py`, and document it here.
