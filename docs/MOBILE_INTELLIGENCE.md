# SNMK Mobile Intelligence

Local, offline-first telephone-number intelligence built on Google
`libphonenumber` (`phonenumbers` package). No paid API key is required for
basic number analysis.

## Information sources

Mobile Intelligence is **SOURCE A** of the three independent sources. It
provides numbering-plate metadata only:

- Masked mobile number
- Country, ISO country code, country calling code
- National format, international format
- Number type (mobile, fixed line, toll-free, VoIP, unknown)
- Original carrier (allocation data; can be stale after porting)
- Numbering-plan region
- Possible time zones
- Number possibility and format validity
- Metadata version, information source, analysis timestamp

## Guarantees and limitations

- A valid number format does **not** prove the number is active.
- A valid number does **not** establish ownership.
- Original carrier metadata may differ from the current carrier.
- Telephone metadata does **not** provide live GPS coordinates.
- Analysis never transmits the number while the user is typing; it runs on
  explicit "Analyze Number".

## API

`POST /api/map/v5/mobile/analyze`

Request: `{ "country": "IN", "number": "<user-entered>" }`

Response (illustrative, populated from actual processing):

```
{
  "success": true,
  "masked_number": "+91 XXXXX XXX01",
  "country": "India",
  "country_code": 91,
  "region_code": "IN",
  "number_type": "MOBILE",
  "possible": true,
  "valid_format": true,
  "original_carrier": null,
  "numbering_region": null,
  "time_zones": [],
  "ownership_verified": false,
  "location_verified": false,
  "source": "local_numbering_metadata",
  "analyzed_at": "<UTC timestamp>"
}
```

Basic number analysis operates without a paid API key. Optional provider
verification (e.g. Twilio Verify) is user-requested only and never automatic.
