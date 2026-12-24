# Mobile GPS in the MAP phone panel

Install the updated requirements and restart SNMK. Open MAP → Mobile Number → Shared Mobile GPS → QR code · share or import a snapshot. For a local reading without a handoff, use My Device GPS. Number validation and GPS work independently.

* **Get location** requests one current browser estimate. **Start live view** updates the latest reading on this screen for up to five minutes. Stop freezes it. Closing the panel, switching MAP tabs or hiding the page stops updates. Browser positioning can use multiple sources and may be imprecise.
* **View on map** freezes a snapshot and plots it on the Shared layer. Choose Offline first to avoid requesting map tiles for that area. Estimates with a radius over 1 km cannot be plotted. Opening Google Maps requires confirmation.
* For a phone, use an existing trusted HTTPS deployment reachable by both devices. The QR and link open the same static helper without a number, recipient, session or location. Localhost refers to the current device. Do not expose an unauthenticated server to make sharing work.
* The owner reviews the estimate and uses Share once or Copy reading to send a snapshot through a trusted channel. Paste it into the receiving panel and select Review shared point. Check the timestamp. Anyone can edit pasted values. There is no remote live feed or proof of identity.
* Clear GPS removes the latest reading and the panel's map marker. It cannot recall messages, copied text or externally shared data. No GPS history is saved by the helper.
