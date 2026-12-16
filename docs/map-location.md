# Local location and mobile calling codes

Open `/static/map-location.html` or the Local Location & Calling Codes link in MAP.

The location button requests a single browser location reading for the device used to open the page. Browser permission and a secure context are required. Coordinates are displayed on an offline grid and kept only in page memory. Clearing the page or navigating away removes the displayed location. No external tile service, location lookup or number lookup API is called.

The calling-code selector supports five sample international calling codes. Codes denote numbering plans and do not reveal an individual's location. Full phone numbers are deliberately not collected. The grid shows latitude and longitude, without a geographic basemap.

Run `node --test tests/map-location.test.cjs` from the repository root.
