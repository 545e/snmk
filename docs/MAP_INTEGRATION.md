# MAP Integration

The Mobile Intelligence view reuses the platform's existing mapping stack
instead of adding a new one.

## Stack

| Component | Role |
|---|---|
| Leaflet (`web/static/vendor/leaflet/leaflet.js`, `leaflet.css`) | Map engine, already loaded by `index.html` |
| OpenStreetMap tiles (`tile.openstreetmap.org`) | Default basemap (keyless) |
| `web/static/phone.js` | Mobile Intelligence map controller |
| `web/static/map.js` | Existing MAP workspace (network intelligence) |

Google Maps, Mapbox and Geoapify are *optional*: their select options are
disabled until `GOOGLE_MAPS_API_KEY`, `MAPBOX_ACCESS_TOKEN` or
`GEOAPIFY_API_KEY` are configured. No browser-facing key is bundled.

## What the map shows

For a validated number the map highlights an **approximate country reference
rectangle** derived from a small built-in bounding-box table, with a popup
explicitly saying it is a reference area and not a position. If the ISO country
has no entry, nothing is drawn and the panel says the reference is unavailable.

The map never plots a device or subscriber. No centroid marker is shown for a
phone number.

## Controls

- Zoom and pan: Leaflet zoom control plus drag/scroll.
- Reset: returns to the world view and removes the reference layer.
- Fullscreen: expands the map to the viewport (`mi-map-fullscreen`).
- Theme: toggles a dark tile filter matching the app theme.
- Map provider: OpenStreetMap enabled; Google and Mapbox disabled until keys
  exist.

## Permanent notice

> Numbering-plan geography is approximate and does not represent the current
> location of the mobile device or its owner.

## Consent-based location sharing

A separate module can display a location a user *voluntarily* shares through
the browser permission prompt (`LOCATION_SHARING_ENABLED`, default off). It is
never combined with the phone-number map layer or lookup records.

## Limitations

- Country bounding boxes are coarse reference extents, not political borders.
- OSM tile usage is subject to the OpenStreetMap tile usage policy; for heavy
  deployments configure a commercial tile provider.
- Satellite imagery is not supported by the default keyless basemap.
