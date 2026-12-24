# Integration dashboard

Expand **Integration dashboard** below the Dashboard overview cards. The view reads the SNMK MAP provider registry, email configuration and MAP database status on demand. It refreshes every 60 seconds while visible. Refresh requests use the existing authenticated API client. No provider credentials or external tests are needed.

**Configured** means server configuration is present. **Connected** reflects a stored provider result. Neither guarantees current external availability. An unavailable endpoint is named separately. The table and chart cover only returned providers.

Select a status bar to filter, search a provider or category and click a column heading to sort. CSV export includes the filtered rows, their status and the dashboard check time in UTC. No raw error messages, locations or keys are exported.

After the dashboard module loads, **Offline distance and bearing** uses decimal or DMS coordinates locally. Its great-circle distance is an estimate on a sphere. It does not calculate road routes or elevation. This feature does not make the entire application available offline.

In **MAP → Shared Location → Distance rings**, enter a point, choose spacing and draw. Three dashed reference circles appear on the Distance rings layer. Drawing again replaces the circles. Clear rings leaves other markers intact. Choose Offline before plotting to avoid requesting external tiles for that area.
