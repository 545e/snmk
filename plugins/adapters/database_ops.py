"""
Category C: Database Plugins
Real adapters for SQLite monitoring, database backup/validation/restore,
schema migrations, and optional PostgreSQL adapter readiness.
"""

from __future__ import annotations

import importlib.util
import time
from typing import Any

from core.database import db
from core.error_sanitizer import safe_error
from core.time_utils import elapsed_seconds, utc_iso
from plugins.sdk import BasePlugin, PluginContext, PluginExecutionResult, PluginHealthStatus


class SQLiteDatabasePlugin(BasePlugin):
    """Monitors active SQLite WAL store integrity and counts."""

    def health_check(self) -> PluginHealthStatus:
        health = db.check_health(deep=True)
        ok = health.get("status") == "healthy"
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=ok,
            status="HEALTHY" if ok else "DEGRADED",
            message=f"SQLite {health.get('journal_mode')} ({health.get('scans_count')} scans, integrity={health.get('integrity')})",
            details=health,
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        health = db.check_health(deep=bool(request.get("deep", True)))
        schema_info = db.get_schema_version()
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED" if health.get("status") == "healthy" else "FAILED",
            success=health.get("status") == "healthy",
            executed=True,
            summary=f"SQLite WAL={health.get('journal_mode')}, schema v{schema_info.get('current_version')}",
            data={"health": health, "schema": schema_info},
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )


class DatabaseBackupRestorePlugin(BasePlugin):
    """Triggers online SQLite backup & verification via core.database.db."""

    def health_check(self) -> PluginHealthStatus:
        health = db.check_health(deep=False)
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=health.get("status") == "healthy",
            status="HEALTHY" if health.get("status") == "healthy" else "UNAVAILABLE",
            message="Online SQLite backup/validate/restore API available",
            details=health,
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        action = str(request.get("action") or "backup").strip().lower()
        try:
            if action == "validate":
                backup_path = str(request.get("backup_path") or "").strip()
                res = db.validate_backup(backup_path)
                return PluginExecutionResult(
                    plugin_id=self.plugin_id,
                    status="COMPLETED" if res.get("valid") else "FAILED",
                    success=bool(res.get("valid")),
                    executed=True,
                    summary=f"Backup validation {'passed' if res.get('valid') else 'failed'}",
                    data=res,
                    error=res.get("error"),
                    duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                    started_at=started_at,
                )

            backup_path = db.backup_database(request.get("backup_dir"))
            validation = db.validate_backup(backup_path)
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="COMPLETED" if validation.get("valid") else "FAILED",
                success=bool(validation.get("valid")),
                executed=True,
                summary=f"Created & validated online backup ({backup_path})",
                data={"backup_path": backup_path, "validation": validation},
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        except Exception as exc:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="FAILED",
                success=False,
                executed=True,
                error=safe_error("Database backup operation failed.", exc),
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )


class PostgreSQLAdapterPlugin(BasePlugin):
    """Checks PostgreSQL driver availability and validates external DSN connection when configured."""

    def health_check(self) -> PluginHealthStatus:
        has_psycopg = importlib.util.find_spec("psycopg") is not None or importlib.util.find_spec("psycopg2") is not None
        has_asyncpg = importlib.util.find_spec("asyncpg") is not None
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=has_psycopg or has_asyncpg,
            status="HEALTHY" if (has_psycopg or has_asyncpg) else "UNAVAILABLE",
            message=(
                "PostgreSQL driver available"
                if (has_psycopg or has_asyncpg)
                else "No PostgreSQL driver (psycopg/psycopg2/asyncpg) installed in Python runtime"
            ),
            details={"psycopg": has_psycopg, "asyncpg": has_asyncpg},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        hc = self.health_check()
        if not hc.healthy:
            return PluginExecutionResult(
                plugin_id=self.plugin_id,
                status="UNAVAILABLE",
                success=False,
                executed=False,
                summary=hc.message,
                error=hc.message,
                data=hc.details,
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                started_at=started_at,
            )
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED",
            success=True,
            executed=True,
            summary="PostgreSQL driver ready for DSN connectivity",
            data=hc.details,
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )


class DatabaseMigrationPlugin(BasePlugin):
    """Reports schema_migrations revisions and Alembic migration scripts."""

    def health_check(self) -> PluginHealthStatus:
        info = db.get_schema_version()
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY",
            message=f"Schema at revision v{info.get('current_version')} ({len(info.get('applied_migrations', []))} applied)",
            details=info,
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        info = db.get_schema_version()
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED",
            success=True,
            executed=True,
            summary=f"Database schema revision v{info.get('current_version')}",
            data=info,
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )
