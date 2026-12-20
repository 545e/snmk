# SNMK MAP workspace

Windows PowerShell, from the checkout containing this branch:

    Set-Location -LiteralPath 'E:\SNMK'
    .\scripts\setup-mobile.ps1
    .\run.ps1

On macOS or Linux run `bash scripts/setup-mobile.sh` then `bash run.sh`. The helpers install into venv, leave credentials alone and check imports. They do not modify the database. Use the existing deployment backup procedure before upgrading SNMK. Check /health/ready and open http://127.0.0.1:8000/#/map with an operator or admin role. Use localhost or HTTPS for device permission. On Android use an approved HTTPS deployment. Localhost there refers to the handset.

Mobile Number and Email run on the configured SNMK server. Format validation uses installed metadata, never checks account ownership or geolocates the number. Use the JSON or browser print buttons on successful checks for a redacted summary. GPS previews the local device only. Loading tiles discloses the map area to OpenStreetMap. Manual coordinates use decimal degrees. Contacts are temporary, cleared on tab exit. Existing network actions remain under More and retain their original authorization requirements.

## Optional integrations

Configure server environment variables before startup. Keep secrets out of Git and browser code. Restart the process after configuration changes.

- WIKIDATA_ENABLED=true enables public reference queries. GEONAMES_ENABLED=true also needs GEONAMES_USERNAME from geonames.org. Requests go to the selected provider only on explicit submission.
- BREACH_CATALOGUE_ENABLED=false disables public notices. The catalogue is fetched only on Refresh. Data from [Have I Been Pwned](https://haveibeenpwned.com/) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) is summarized. No personal or domain lookup runs. No key needed.
- Telegram is off by default. Use a dedicated test bot created through the official BotFather. Configure TELEGRAM_ENABLED=true and TELEGRAM_BOT_TOKEN on the server. Use authenticated admin access. For the optional on-demand, single-process polling flow, enable TELEGRAM_DEDICATED_POLLING=true only for a dedicated bot with no webhook and no other consumer. Polling consumes queued updates for that bot. Use one trusted admin per deployment. Sign in with the SNMK session cookie, select Connect, open the short-lived link privately, start the bot, refresh in MAP, check the chat suffix, and confirm. The temporary link lasts five minutes. No messages are sent by SNMK. Refresh explicitly to process queued updates. Disconnect immediately in MAP. Telegram /revoke and /disconnect take effect on the next refresh. Set TELEGRAM_CONTACT_SHARING_ENABLED or TELEGRAM_LOCATION_SHARING_ENABLED to true separately for one-shot reception. Click Receive before voluntarily sending your own contact or a single point from the linked chat, then refresh. No tracking or location history. Telegram receives what you send to the bot. Revoke exposed tokens via BotFather.

No persistent contacts, delegated domains, email delivery, live location broadcasts, webhook worker or authenticated personal breach searches are provided in this build. Do not use a caller-supplied username as proof of a mailbox or directory identity.

Run python -m pytest tests/test_map_workspace.py tests/test_map_telegram.py in a test checkout with pytest installed. Provider tests use simulated responses. The new API is mounted under /api/phone/workspace and inherits existing role restrictions. External providers may be disabled or return rate limits. No automatic retries for personal actions.
