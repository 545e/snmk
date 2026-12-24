# SNMK V4 implementation review

Date: 2026-12-22
Author: implementation agent, reviewed against the real checkout at `E:\SNMK`
Status: **work in progress on a review branch - nothing committed, pushed, merged or deployed.**

> The file `SNMK-V4-Implementation.md` was requested but does not exist anywhere
> under `C:\Users\krish` or `E:\`. The two pasted master prompts were used as the
> specification instead.

---

## 1. Source protection

| Item | Value |
|---|---|
| Real checkout | `E:\SNMK` (Windows, NTFS) |
| Git root | `E:/SNMK` |
| Origin | `https://github.com/545e/snmk.git` |
| Original branch | `recovery/enterprise-hardening-20261221` |
| Original HEAD | `1c3169883e7ccd5b4cd207fda54760cdbc40e2d1` |
| Local branches | 12, all preserved |
| Stashes | 3, preserved in the backup and in the original `.git` |
| Worktrees before | 1 (`E:/SNMK`) |
| Working tree before | clean except 21 untracked screenshot PNGs |
| Staged / unstaged code diffs | none (empty `staged.patch` / `unstaged.patch`) |

### Verified backup

- Location: `C:\Users\krish\SNMK_BACKUPS\v4-20261222-162806` (outside the checkout,
  inherited ACL restricted to SYSTEM, Administrators and `KRISHNA\krish`).
- Contents: working tree (excluding `venv`, caches and live SQLite/WAL files),
  the complete `.git` history, `_git_state/` with status v2, staged and unstaged
  binary patches, stash list, branches, worktrees, refs and HEAD, plus:
  - `swa_data.db` - database-consistent online backup, `integrity_check = ok`,
    110 tables, 140 MB.
  - `snmk_evidence.db` - online backup, `integrity_check = ok`.
  - `_MANIFEST.csv` - relative path, size, modification time and SHA-256 for
    every file; `_MANIFEST_META.json` records the Git revision and timestamp.
- Verification: 3,685 / 3,685 files matched by size and SHA-256. The only two
  differences are `data/server-console.log` and `snmk_evidence.db`, which the
  running application keeps writing; their backed-up copies are consistent
  snapshots, not corrupt files.
- `git fsck --full` in the backup: no error, missing or corrupt objects
  (21 dangling objects, which are normal in an active repository).
- Recovery test: a disposable clone restored HEAD `1c31698` and tree
  `b96ba7a07bc68c734c109b185264cfb5f82ff90a`, identical to the source HEAD tree.
- An earlier copy under `E:\SNMK_BACKUPS\v4-20261222-162423` ended up with empty
  DACLs and could not be removed without elevation. It is inert and was not
  used; the verified backup is the one above.

### Review worktree

- Path: `E:\SNMK-V4-Review`
- Branch: `feature/snmk-v4-enterprise`
- Base: the actual local HEAD `1c31698`
- The 21 untracked screenshots were copied in; there were no staged or unstaged
  differences to carry, and the empty patches are recorded in the backup.
- No reset, clean, forced checkout, stash or bulk overwrite was run.

### Original installation

- `E:\SNMK` is still on `recovery/enterprise-hardening-20261221` at `1c31698`.
- The existing server on `http://127.0.0.1:8000` (PID 19696) was never stopped,
  restarted or reconfigured.
- Review work runs from `E:\SNMK-V4-Review` with its own venv, database,
  evidence root and port.

---

## 2. Isolated review environment

| Item | Value |
|---|---|
| Review URL | `http://127.0.0.1:8010` |
| Virtualenv | `E:\SNMK-V4-Review-env` (Python 3.12.10) |
| Database | `E:\SNMK-V4-Review-data\snmk_data.db` (separate, synthetic) |
| Evidence root | `E:\SNMK-V4-Review-data\evidence` |
| Credentials | throwaway review password in `E:\SNMK-V4-Review-data\review_password.txt` |
| Production data | never opened or migrated |

Repeatable command (PowerShell, from `E:\SNMK-V4-Review`):

```powershell
$env:SWA_HOST='127.0.0.1'; $env:SWA_PORT='8010'
$env:SNMK_DB_PATH='E:\SNMK-V4-Review-data\snmk_data.db'
$env:SWA_EVIDENCE_ROOT='E:\SNMK-V4-Review-data\evidence'
$env:SNMK_AUTH_ENABLED='true'; $env:SNMK_DEFAULT_ROLE='admin'
$env:SNMK_OPERATOR_PASSWORD=(Get-Content 'E:\SNMK-V4-Review-data\review_password.txt' -Raw).Trim()
& 'E:\SNMK-V4-Review-env\Scripts\python.exe' -m uvicorn web.server:app --host 127.0.0.1 --port 8010
```

---

## 3. File-by-file changes

Modified (tracked):

| File | Change |
|---|---|
| `web/server.py` | registers the two new V4 routers next to the existing phone/email routers |
| `web/static/index.html` | adds `snmk-v4.css` and `map-v4.css`, two V4 scripts, a `#viewMapV4` container, and points the MAP sidebar item at `map_v4` |
| `web/static/app.js` | adds `map_v4` to the view map and breadcrumbs and dispatches `initMapV4()` |
| `.env.example` | appends placeholder-only V4 settings (the real `.env` was not touched) |

New:

| File | Purpose |
|---|---|
| `web/map_v4_api.py` | `/api/map/*` and `/api/cases/*` V4 services |
| `web/static/snmk-v4.css` | V4 design tokens and component skin |
| `web/static/map-v4.css` | MAP workspace, inspector, bottom sheet |
| `web/static/map-v4.js` | persistent map, tools, tabs, consent, resize |
| `web/static/map-v4-panels.js` | the eight inspectors |
| `tests/test_map_v4_api.py` | 40 API tests |
| `scripts/*.py` | baseline capture, browser review, performance, gallery, fixtures |
| `reports/v4-*` | real screenshots, measurements and machine-readable summaries |

No existing route, element id, handler, role, workspace isolation rule or test
was removed or weakened. The legacy MAP remains reachable at `#/map` and from
the "Legacy MAP" button.

---

## 4. API mapping

| Proposed | Implemented |
|---|---|
| `GET /api/map/capabilities` | same path |
| `POST /api/map/locations/resolve` | same path |
| `POST /api/map/phone/validate`, `/email/validate` | same paths, reusing the existing `map_workspace` validators |
| `POST /api/map/assets/summary` | same path, reads the existing asset inventory |
| `POST /api/map/files` | same path, `202` + job id, `Idempotency-Key` |
| `GET /api/map/jobs/{id}`, `POST /api/map/jobs/{id}/cancel` | same paths |
| `POST /api/map/reputation/hash` | same path, existing VirusTotal reports only |
| `GET/POST /api/cases/{id}/evidence` | same paths, case-scoped registry |
| `POST /api/cases/{id}/compare`, `/verify`, `/exports` | same paths, plus `GET /api/cases/{id}/exports/{export_id}` and `GET /api/cases/{id}/custody/{evidence_id}` |
| `POST /api/cases/{id}/ai/summary` | same path, optional and disabled without configuration |
| `GET /api/integrations/status` | existing integrations API retained |
| `GET /health/ready` | existing endpoint retained |

Every V4 response is private/no-store. Every write requires the existing
session/role check plus the `X-SNMK-Map: 1` header. Jobs, files, evidence,
exports and custody records are re-checked against their case or actor; a
cross-case reference is rejected.

---

## 5. Eight MAP inspectors

Order: Location, Phone, Email, Website, IP Address, File Forensics, Threat Intel, Evidence.

- **Location** - one-shot browser geolocation only after a click (with denial,
  timeout and low-accuracy handling), decimal/DMS parsing with range and order
  validation, zero and negative values accepted, pin/copy/recenter/measure/
  compare, session notes, and authorized-address matching with explicit
  consent. No background tracking.
- **Phone** - searchable country list from the existing workspace endpoint,
  masked results, E.164/national formats, type, carrier, numbering area and
  possible time zones. Never claims ownership or current location.
- **Email** - syntax and IDN normalization only, routing diagram that marks MX,
  SPF, DMARC, DKIM and mailbox status as unchecked/unavailable. No test mail.
- **Website** - reads an authorized inventory asset; HTTPS status, certificate
  and hosting show unavailable when no record exists. No URL is fetched.
- **IP Address** - local IPv4/IPv6 classification (private, loopback,
  link-local, multicast, documentation, reserved, public), range visual, and no
  geographic pin for special-use addresses. No GeoIP dataset is configured.
- **File Forensics** - bounded intake, signature detection (not extension),
  independent SHA-256, embedded metadata and GPS, timeline separating embedded
  / filesystem / ingestion times, privacy findings, comparison, preservation,
  report draft, and duplicate-safe save to evidence. Parsers run on an isolated
  copy and never execute the file.
- **Threat Intel** - reuses the file hash, requires consent, returns only an
  existing provider report, shows report age and detection breakdown, and keeps
  the analyst conclusion separate. Zero detections are never called safe.
- **Evidence** - case list, filter, details, hash-chained custody timeline,
  comparison of two items, integrity re-check, and redacted JSON/CSV/PDF exports
  with a SHA-256 manifest. CSV cells are neutralized against formula injection.

### Contrast (WCAG 2.x relative luminance)

| Pair | Ratio | Result |
|---|---|---|
| Primary text `#F4F8FF` on `#06112B` | 17.56:1 | PASS AA |
| Secondary text `#9EB1CC` on `#06112B` | 8.56:1 | PASS AA |
| Secondary text on panel `#0D2141` | 7.33:1 | PASS AA |
| Electric cyan `#00DAFF` on `#06112B` | 11.11:1 | PASS AA |
| White on cobalt `#1463FF` | 4.93:1 | PASS AA |
| Verified `#25D6A2` on panel | 8.56:1 | PASS AA |
| Warning `#FFB000` on panel | 8.74:1 | PASS AA |
| Threat `#FF5364` on panel | 5.09:1 | PASS AA |
| Evidence `#A879FF` on panel | 5.22:1 | PASS AA |

Status colours are always paired with a text label, never colour alone.

---

## 6. Tests

| Suite | Result |
|---|---|
| New V4 API tests (`tests/test_map_v4_api.py`) | **PASS** - 40 passed |
| Existing MAP / phone / evidence / forensics / route health / dependency map (106 tests) | **PASS** - 106 passed |
| Full suite, final run | **PASS** - 1380 passed, 3 skipped, 0 failed (614.05 s) - `reports/v4-test-results-final.xml` |
| Full suite, first run | 1379 passed, 1 failed, 3 skipped - the failure was the duplicate email route, fixed and re-verified |

Labels used: PASS, FAIL, BLOCKED, SKIPPED, SIMULATED, NOT TESTED.

| Area | Label | Notes |
|---|---|---|
| Coordinate parsing, IP classification | PASS | decimal, DMS, zero, negative, invalid, special ranges |
| Phone/email validation | PASS | real local metadata; masked |
| File intake, hash, preservation | PASS | synthetic image, text and ZIP fixtures |
| Archive traversal detection | PASS | `../escape.txt` reported, never extracted |
| Idempotency / no duplicate upload | PASS | same key returns the same job |
| Evidence save / custody / verify / export | PASS | JSON, CSV, PDF hashes verified |
| Cross-case rejection | PASS | 404 / 403 |
| Tamper detection | PASS | modified stored copy detected |
| Satellite, terrain, GeoIP, VirusTotal, AI provider | BLOCKED / SIMULATED | not configured; UI shows the honest disabled state |
| Real Android hardware | NOT TESTED | only browser viewports were exercised |
| Screen reader | NOT TESTED | semantic roles/labels implemented, not audited with a reader |
| AI drawer UI | NOT TESTED | the API is implemented; the drawer is not |
| Restart and persistence | PASS | review server restarted; login, MAP mount and 3 evidence items survived |
| Light theme preference | PASS | browser capture after reload |
| Responsive 1920/1536/1366/1280/960/768/390/360 | PASS | no horizontal overflow at any captured width |
| Patch reversibility | PASS | `reports/v4-review.patch` applies cleanly to a pristine `1c31698` clone (22 files) |

### Security gates (local)

| Check | Result |
|---|---|
| Secret pattern scan of the full V4 patch and `web/map_v4_api.py` (6 credential patterns + the review password) | PASS - 0 findings |
| Bandit (`-ll`, `web/map_v4_api.py`) | PASS - 0 medium/high issues; one documented `nosec B113` because the bounded timeout is a computed value Bandit cannot see |
| `pip check` in the review venv | PASS - no broken requirements |
| Dependency vulnerability audit (`pip-audit`) | **OPEN** - 1 finding: Pillow 13.0.0, CVE-2026-137940, no fixed version published. It is a SIGFPE denial of service in `ImageMath` divide/modulo by `-1` on an `INT32_MIN` operand from a crafted mode-`I` TIFF. The repository contains no `ImageMath` usage, so the crash path is not reachable through SNMK code as far as this search shows. Owner risk acceptance is required before release. gitleaks is not on PATH, so the secret scan is a pattern/entropy check, not a gitleaks equivalent. |

### Intermittent 404 / console error investigation

Two separate observations were reproduced and resolved:

1. **404 `/api/map/assets/summary`** - this is the intentional
   `ASSET_NOT_FOUND` response when the Website inspector is given an asset id
   that is not in the authorized inventory. The UI renders a labelled error
   state and does not crash. It is expected, not a defect, and is recorded as
   such in `reports/v4-after/browser-summary.json`.
2. **`<path> attribute d: Expected moveto path command ... "undefined"` on the
   legacy MAP** - reproduced twice in Chromium. The console attributed it to
   `static/map-workspace.js` line 239/241, where a metrics icon list used index
   14 of a 14-entry path table (valid indices 0-13). This was pre-existing, not
   caused by V4. The `icon()` helper now falls back to the first path, and the
   affected MAP suites were rerun (38 passed).

No error was hidden, suppressed or converted into a fake success.

---

## 7. Performance

See `reports/v4-after/performance.json` and the gallery.

- Cold import, same review venv: original `E:\SNMK` median **5.43 s**, review
  worktree median **5.50 s** (+1.3%, within noise).
- The recorded `docs/RECOVERY_BASELINE.md` figure of 4.25 s was measured with the
  production venv, so it is not directly comparable to the review venv.
- MAP first usable render (selector ready after navigation): V4 median 0.05 s,
  legacy median 0.05 s. This measures the JS mount, not total page load, and no
  tile network is involved in the offline mode.
- API median/p95 from the browser: capabilities 52.5/63.5 ms, IP 26.0/28.2 ms,
  phone 25.2/32.5 ms, email 25.7/29.1 ms.
- Heap after 12 tab switches: about 10 MB (Chrome clamps the value, so it is a
  coarse figure).

---

## 8. Limitations and remaining work

1. The V4 theme is a token/skin layer over the existing screens. The dashboard,
   projects, assessments, inventory, findings, evidence, remediation,
   integrations, API keys and settings keep their current layout and behaviour;
   only the palette, typography, focus and surface treatment changed. A full
   per-screen redesign was not completed.
2. The existing `.env.example` already documented the project's integrations;
   the V4 section adds placeholders only. No provider was enabled or purchased.
3. Satellite, terrain, GeoIP, VirusTotal and AI are disabled without credentials.
   Their adapters are present and gated; contract tests for live providers do
   not exist.
4. File parsing covers signatures, hashes, images (Pillow), ZIP/TAR inventories,
   PDF (pypdf when installed), DOCX properties and text. Video/audio codecs need
   `ffprobe`, which is not installed, so those return a truthful partial result.
5. The AI assistant endpoint is read-only and bounded, but no tool loop or
   drawer UI was shipped.
6. The full suite is slow in the review venv; its final result is recorded in
   the log and the XML report rather than being claimed here.
7. The mobile sheet was tested with keyboard controls and viewports, not on real
   hardware.
8. Address geocoding, live satellite imagery and reputation lookups need
   provider credentials and were therefore not exercised against live services.

---

## 9. Rollback

The original checkout was never modified, so rollback of the review is simply
not merging the branch.

To discard the review worktree:

```powershell
git -C 'E:\SNMK' worktree remove 'E:\SNMK-V4-Review'
```

To restore from the backup into a disposable directory (already verified):

```powershell
git clone --no-hardlinks 'C:\Users\krish\SNMK_BACKUPS\v4-20261222-162806' 'E:\SNMK-Restore-Test'
```

The database copies in the backup passed `pragma integrity_check`. A rollback
of the review database can be tested by stopping the review server, deleting
`E:\SNMK-V4-Review-data\snmk_data.db*` and re-seeding the synthetic case.

---

## 10. Recommendation

The MAP V4 workspace is the part that improves an analyst's day: it keeps one
map alive while moving between location, numbering-plan, email, asset, IP, file,
reputation and evidence views; every result states its source, verification and
precision; and the file-to-evidence path preserves the original, verifies the
hash and records custody while refusing duplicate saves. The global theme layer
gives the rest of the product a consistent midnight/cyan language with visible
focus states without touching routes or handlers.

Before release I would finish the per-screen redesign, add the AI drawer after
the provider contract is tested, wire live tile/satellite and GeoIP providers
with the required licences, run the full suite to completion in a matching venv,
and do a real screen-reader and device pass.

**Nothing has been committed, pushed, merged or deployed. Awaiting explicit approval.**
