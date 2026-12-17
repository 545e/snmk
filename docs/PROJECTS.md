# VAPT Projects

The Projects page (`viewProjects`, sidebar **VAPT Operations → Projects**) manages
assessment engagements on top of the platform's existing `projects` table.

## Fields

| Field | Stored as | Notes |
|---|---|---|
| Project name | `projects.name` | Required |
| Workspace | `projects.workspace_id` | Defaults to `ws_default` |
| Client | `projects.client_name` | Added by this feature |
| Assessment type | `projects.assessment_type` | VAPT, External/Internal VAPT, Web, API, Mobile, Cloud, Compliance |
| Status | `projects.status` | `DRAFT`, `PLANNING`, `IN_PROGRESS`, `UNDER_REVIEW`, `COMPLETED`, `ARCHIVED` |
| Phase | `projects.phase` | Free text |
| Criticality | `projects.business_criticality` | CRITICAL, HIGH, MEDIUM, LOW |
| Owner / team | `projects.owner`, `projects.team` | Team is a JSON list |
| Dates | `projects.start_date`, `projects.end_date` | ISO dates |
| Progress | `projects.progress` | 0-100 |
| Authorized scope | `projects.authorized_domains` | JSON list |
| Description | `projects.description` | |
| Timestamps | `created_at`, `updated_at`, `deleted_at` | `deleted_at` = soft delete |

The new columns are added with `ALTER TABLE ... ADD COLUMN` only when absent
(`Database._ensure_projects_vapt_schema`); existing rows are preserved.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/projects` | List (soft-deleted excluded) |
| POST | `/api/v1/projects` | Create |
| GET | `/api/v1/projects/{id}` | Read one |
| PATCH | `/api/v1/projects/{id}` | Update mutable fields |
| DELETE | `/api/v1/projects/{id}` | Soft delete (data preserved) |

`target_scope` on create is mapped to `authorized_domains` (it used to be
dropped because the `Project` model had no such field).

## UI

- KPI cards (projects, active, critical, average progress)
- Search and status/criticality filters with reset
- Create/edit form with validation
- Detail panel with tabs: Overview, Scope, Team, Assets & Findings, Activity
- Archive with confirmation

### Honest limitations

- Assets and findings are **not project-linked** in the current data model, so
  those tabs say so instead of showing unrelated rows.
- The platform does not keep a per-project change log; the Activity tab shows
  the stored timestamps only.

## Tests

```powershell
.\venv\Scripts\python.exe -m pytest tests/test_projects_api.py -v
.\venv\Scripts\python.exe tests\e2e_projects_browser_test.py
```
