# SNMK Database Implementation Report

**Date:** 2026-11-29  
**Engine:** SQLite (`swa_data.db`, `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`) + `core/database.py` + `core/persistent_store.py` + Optional MySQL/Alembic (`migrations/`)  
**Verification Status:** VERIFIED (SQLite persistence, schema versioning, online backup, backup validation, and restore tested)

---

## 1. Architecture Verified

- A real persistent database **already exists and is active**: `swa_data.db` (`66` tables, `164` indexes, `WAL` mode, `integrity: ok`, `441` persisted scans, `721` persisted findings at audit baseline).
- **ORM / Migration Finding:** `sqlalchemy` and `alembic` are not installed in host `requirements.txt`; `migrations/versions/0001_durable_persistence_schema.py` targets optional MySQL deployments (`SWA_DB_BACKEND=mysql`). Core persistence executes directly on SQLite with thread-local connection reuse (`threading.local()`) and transaction management (`with db.get_connection() as conn:`), plus optional MySQL durable outbox (`persistence_outbox`).

---

## 2. Missing Functionality Implemented

1. **SQLite Schema Version Tracking (`schema_migrations`):** Added `schema_migrations` table inside `Database.init_db()` and `Database.get_schema_version()` to record applied schema revisions and UTC timestamps without touching user data.
2. **Online Backup Validation (`Database.validate_backup`):** Safely verifies backup existence, `PRAGMA quick_check(1)`, required SNMK core tables (`scans`, `findings`, `logs`, `settings`, `scan_results`), and row counts.
3. **Safe Online Restore (`Database.restore_database`):** Validates source backup before restoring, captures an automatic pre-restore snapshot (`backup_database()`), closes thread-local handles, restores via `sqlite3.Connection.backup()`, re-initializes indexes, and runs `check_health(deep=True)`.

---

## 3. Tests Executed & Results

- `tests/test_enterprise_improvements.py::test_database_backup_validate_restore_and_schema_version`: **PASS** (verified `schema_migrations`, scan persistence, backup, deletion, restore, and full recovery of historical scan record).
- `tests/test_persistent_store.py`: **12 passed** (`nmap_ports` persistence, transactional UPSERT, outbox recovery, table counts).

---

## 4. Remaining Issues

- PostgreSQL / SQLAlchemy ORM is not enabled in the default single-host deployment; SQLite WAL mode supports local concurrency cleanly, and optional MySQL via `persistence_outbox` / `migrations/` covers external RDBMS deployments when drivers are installed.
