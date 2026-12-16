# Mobile Intelligence - Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `503 Phone intelligence is disabled` | `PHONE_INTELLIGENCE_ENABLED=false` | Set it to `true` and restart. |
| `403 An authorization reference is required` | Authorization is enforced | Enter an engagement/ticket reference and tick the confirmation box. |
| `429 Rate limit reached` | More than `PHONE_LOOKUP_RATE_LIMIT` lookups in a minute | Wait a minute or raise the limit for your deployment. |
| ISP/Location cards show `Unavailable (offline)` | Public IP could not be reached | Check internet access; the rest of the module still works offline. |
| Provider shows `Not configured` | Missing environment variables | Set the provider's keys (see `PHONE_API_SETUP.md`) and restart. |
| Provider shows `Invalid credentials` | Wrong/expired key | Rotate the key in `.env`; the value is never shown in the UI. |
| Provider shows `Rate limited` / `Quota exceeded` | Provider-side limits | Wait, or raise your plan; check the provider dashboard. |
| Provider test says `Unsupported` | No free credential check exists | Run a real lookup to verify, or trust configured status. |
| `Location sharing is disabled` | `LOCATION_SHARING_ENABLED=false` | Enable it deliberately if consent-based sharing is required. |
| GPS button says geolocation is disabled | Browser permission or insecure context | Grant permission; use `http://127.0.0.1` or HTTPS. The server now sends `Permissions-Policy: geolocation=(self)`. |
| Map is blank | Tiles blocked or Leaflet not loaded | Check network access to `tile.openstreetmap.org` and the browser console. |
| AI summary labelled `Local rule-based summary` | No LLM configured, or the provider failed | Configure an AI provider key; the fallback is intentional and honest. |
| Lookup result missing after restart | It expired or was deleted | Check `PHONE_DATA_RETENTION_DAYS` and the history panel. |
| `Circuit open` skips a provider | 3 consecutive failures within 5 minutes | Fix the provider issue; it retries after the cooldown. |

## Diagnostics

```powershell
# Provider configuration and health
curl http://127.0.0.1:8000/api/phone/providers
curl http://127.0.0.1:8000/api/phone/providers/health

# Local validation only (never contacts a provider)
curl -X POST http://127.0.0.1:8000/api/phone/validate -H "Content-Type: application/json" -d "{\"number\":\"+919876543210\"}"

# Agent task history
curl http://127.0.0.1:8000/api/phone/agents/status
```

Server logs use the `snmk.phone.*` loggers. Numbers and keys are never logged;
if you see either in a log line, treat it as a defect and report it.

## Rollback

The feature is additive. To disable it without removing code: set
`PHONE_INTELLIGENCE_ENABLED=false` and `LOCATION_SHARING_ENABLED=false`. To
remove stored records, delete them from the history panel or run
`PhoneStore.purge_expired()` after setting `PHONE_DATA_RETENTION_DAYS=0`-style
short retention. The added SQLite tables can be dropped with
`DROP TABLE phone_*`/`location_*` if you need a full removal; nothing else
references them.
