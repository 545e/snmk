"""
SNMK Plugin SQLite Persistence Store
Persists plugin manifests, versions, encrypted configurations, dependencies,
permissions, execution records, execution logs, and installation history.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from core.database import db
from core.plugin_schema import PLUGIN_SCHEMA_SQL
from core.time_utils import utc_iso
from plugins.sdk import PluginExecutionResult, PluginManifest
from plugins.security import (
    decrypt_runtime_config,
    redact_plugin_log,
    sanitize_config_for_api,
    split_and_encrypt_config,
)


class PluginStore:
    """Thread-safe SQLite store for the SNMK Plugin Architecture."""

    def ensure_tables(self) -> None:
        with db.get_connection() as conn:
            conn.executescript(PLUGIN_SCHEMA_SQL)
            conn.commit()

    def upsert_plugin(
        self,
        manifest: PluginManifest,
        *,
        source: str,
        state: str,
        installed: bool,
        enabled: bool,
        compatible: bool,
        approved: bool,
        checksum: str = "",
        health_status: str = "UNKNOWN",
        preserve_existing_toggle: bool = True,
    ) -> dict[str, Any]:
        pid = manifest.resolved_id
        now = utc_iso()
        manifest_json = manifest.model_dump_json()

        with db.get_connection() as conn:
            existing = conn.execute(
                "SELECT installed, enabled, state, installed_at, last_executed_at, last_status, last_duration_ms, last_error, health_status, approved "
                "FROM plugins WHERE plugin_id = ?",
                (pid,),
            ).fetchone()

            if existing and preserve_existing_toggle:
                final_installed = bool(existing["installed"])
                final_enabled = bool(existing["enabled"])
                final_state = existing["state"] or state
                final_approved = bool(existing["approved"])
                installed_at = existing["installed_at"]
                if health_status == "UNKNOWN" and existing["health_status"]:
                    health_status = existing["health_status"]
            else:
                final_installed = installed
                final_enabled = enabled
                final_state = state
                final_approved = approved
                installed_at = now if installed else None

            conn.execute(
                """
                INSERT INTO plugins (
                    plugin_id, name, display_name, version, category, source, state,
                    installed, enabled, compatible, approved, trust_level, isolation_mode,
                    checksum_sha256, manifest_json, installed_at, updated_at, health_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    name = excluded.name,
                    display_name = excluded.display_name,
                    version = excluded.version,
                    category = excluded.category,
                    source = excluded.source,
                    state = ?,
                    installed = ?,
                    enabled = ?,
                    compatible = excluded.compatible,
                    approved = ?,
                    trust_level = excluded.trust_level,
                    isolation_mode = excluded.isolation_mode,
                    checksum_sha256 = excluded.checksum_sha256,
                    manifest_json = excluded.manifest_json,
                    installed_at = COALESCE(plugins.installed_at, excluded.installed_at),
                    updated_at = excluded.updated_at,
                    health_status = ?
                """,
                (
                    pid, manifest.name, manifest.resolved_display_name, manifest.version,
                    manifest.category.value, source, final_state,
                    int(final_installed), int(final_enabled), int(compatible), int(final_approved),
                    manifest.trust_level, manifest.isolation_mode, checksum, manifest_json,
                    installed_at, now, health_status,
                    final_state, int(final_installed), int(final_enabled), int(final_approved), health_status,
                ),
            )

            conn.execute("UPDATE plugin_versions SET active = 0 WHERE plugin_id = ?", (pid,))
            conn.execute(
                """
                INSERT INTO plugin_versions (plugin_id, version, checksum_sha256, manifest_json, released_at, active)
                VALUES (?, ?, ?, ?, ?, 1)
                ON CONFLICT(plugin_id, version) DO UPDATE SET
                    checksum_sha256 = excluded.checksum_sha256,
                    manifest_json = excluded.manifest_json,
                    released_at = excluded.released_at,
                    active = 1
                """,
                (pid, manifest.version, checksum, manifest_json, now),
            )

            for perm in manifest.permissions:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO plugin_permissions (plugin_id, permission, granted, granted_by, granted_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (pid, perm, int(final_approved), "system" if final_approved else "pending", now),
                )
            conn.commit()
        return self.get_plugin_row(pid) or {}

    def sync_dependencies(self, plugin_id: str, deps: list[dict[str, Any]]) -> None:
        with db.get_connection() as conn:
            conn.execute("DELETE FROM plugin_dependencies WHERE plugin_id = ?", (plugin_id,))
            for dep in deps:
                conn.execute(
                    """
                    INSERT INTO plugin_dependencies
                        (plugin_id, dependency_name, version_spec, dep_type, satisfied, resolved_version, detail)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        plugin_id,
                        dep["dependency_name"],
                        dep["version_spec"],
                        dep["dep_type"],
                        int(bool(dep["satisfied"])),
                        dep.get("resolved_version"),
                        dep.get("detail"),
                    ),
                )
            conn.commit()

    def get_granted_permissions(self, plugin_id: str) -> frozenset[str]:
        with db.get_connection() as conn:
            rows = conn.execute(
                "SELECT permission FROM plugin_permissions WHERE plugin_id = ? AND granted = 1",
                (plugin_id,),
            ).fetchall()
            return frozenset(r["permission"] for r in rows)

    def set_permissions(self, plugin_id: str, permissions: list[str], granted: bool, actor: str) -> None:
        now = utc_iso()
        with db.get_connection() as conn:
            for perm in permissions:
                conn.execute(
                    """
                    INSERT INTO plugin_permissions (plugin_id, permission, granted, granted_by, granted_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(plugin_id, permission) DO UPDATE SET
                        granted = excluded.granted,
                        granted_by = excluded.granted_by,
                        granted_at = excluded.granted_at
                    """,
                    (plugin_id, perm, int(granted), actor, now),
                )
            conn.commit()

    def set_lifecycle_state(
        self,
        plugin_id: str,
        *,
        state: str | None = None,
        installed: bool | None = None,
        enabled: bool | None = None,
        approved: bool | None = None,
        health_status: str | None = None,
    ) -> None:
        now = utc_iso()
        with db.get_connection() as conn:
            row = conn.execute(
                "SELECT state, installed, enabled, approved, installed_at, health_status FROM plugins WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
            if not row:
                return
            next_state = state if state is not None else row["state"]
            next_installed = int(installed) if installed is not None else row["installed"]
            next_enabled = int(enabled) if enabled is not None else row["enabled"]
            next_approved = int(approved) if approved is not None else row["approved"]
            next_installed_at = row["installed_at"] or (now if next_installed else None)
            next_health = health_status if health_status is not None else row["health_status"]
            conn.execute(
                """
                UPDATE plugins
                SET state = ?, installed = ?, enabled = ?, approved = ?,
                    installed_at = ?, health_status = ?, updated_at = ?
                WHERE plugin_id = ?
                """,
                (next_state, next_installed, next_enabled, next_approved, next_installed_at, next_health, now, plugin_id),
            )
            conn.commit()

    def save_configuration(
        self,
        plugin_id: str,
        config: dict[str, Any],
        schema: dict[str, Any] | None,
        actor: str = "system",
    ) -> dict[str, Any]:
        with db.get_connection() as conn:
            row = conn.execute(
                "SELECT config_json, encrypted_secrets_json FROM plugin_configurations WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
            existing_pub = json.loads(row["config_json"]) if row and row["config_json"] else {}
            existing_sec = json.loads(row["encrypted_secrets_json"]) if row and row["encrypted_secrets_json"] else {}

            merged_input = {**existing_pub, **config}
            public_cfg, enc_secrets = split_and_encrypt_config(merged_input, schema, existing_sec)
            now = utc_iso()
            conn.execute(
                """
                INSERT INTO plugin_configurations (plugin_id, config_json, encrypted_secrets_json, updated_at, updated_by)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    config_json = excluded.config_json,
                    encrypted_secrets_json = excluded.encrypted_secrets_json,
                    updated_at = excluded.updated_at,
                    updated_by = excluded.updated_by
                """,
                (plugin_id, json.dumps(public_cfg), json.dumps(enc_secrets), now, actor),
            )
            conn.commit()
            return sanitize_config_for_api(public_cfg, enc_secrets, schema)

    def get_sanitized_config(self, plugin_id: str, schema: dict[str, Any] | None = None) -> dict[str, Any]:
        with db.get_connection() as conn:
            row = conn.execute(
                "SELECT config_json, encrypted_secrets_json FROM plugin_configurations WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
        if not row:
            return {}
        return sanitize_config_for_api(
            json.loads(row["config_json"] or "{}"),
            json.loads(row["encrypted_secrets_json"] or "{}"),
            schema,
        )

    def get_runtime_config(self, plugin_id: str) -> dict[str, Any]:
        with db.get_connection() as conn:
            row = conn.execute(
                "SELECT config_json, encrypted_secrets_json FROM plugin_configurations WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
        if not row:
            return {}
        return decrypt_runtime_config(
            json.loads(row["config_json"] or "{}"),
            json.loads(row["encrypted_secrets_json"] or "{}"),
        )

    def record_execution_start(
        self,
        execution_id: str,
        plugin_id: str,
        *,
        trigger_type: str,
        actor: str,
        target: str | None,
    ) -> None:
        now = utc_iso()
        with db.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO plugin_executions
                    (execution_id, plugin_id, trigger_type, actor, target, status, started_at)
                VALUES (?, ?, ?, ?, ?, 'RUNNING', ?)
                """,
                (execution_id, plugin_id, trigger_type, actor, target, now),
            )
            conn.execute(
                "UPDATE plugins SET state = 'running', updated_at = ? WHERE plugin_id = ?",
                (now, plugin_id),
            )
            conn.commit()

    def record_execution_finish(
        self,
        result: PluginExecutionResult,
        restore_state: str,
    ) -> None:
        summary_payload = json.dumps(
            {"summary": result.summary, "findings_count": len(result.findings), "warnings": result.warnings},
            default=str,
        )
        safe_err = redact_plugin_log(result.error) if result.error else None
        final_state = "failed" if result.status == "FAILED" else restore_state
        with db.get_connection() as conn:
            conn.execute(
                """
                UPDATE plugin_executions
                SET status = ?, executed = ?, completed_at = ?, duration_ms = ?, summary_json = ?, error_message = ?
                WHERE execution_id = ?
                """,
                (
                    result.status,
                    int(bool(result.executed)),
                    result.completed_at,
                    float(result.duration_ms),
                    summary_payload,
                    safe_err,
                    result.execution_id,
                ),
            )
            conn.execute(
                """
                UPDATE plugins
                SET state = ?, last_executed_at = ?, last_status = ?, last_duration_ms = ?,
                    last_error = ?, updated_at = ?
                WHERE plugin_id = ?
                """,
                (
                    final_state,
                    result.completed_at,
                    result.status,
                    float(result.duration_ms),
                    safe_err,
                    utc_iso(),
                    result.plugin_id,
                ),
            )
            conn.commit()

    def append_log(self, execution_id: str, plugin_id: str, level: str, message: str) -> None:
        clean_msg = redact_plugin_log(message)[:2000]
        with db.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO plugin_execution_logs (execution_id, plugin_id, timestamp, level, message)
                VALUES (?, ?, ?, ?, ?)
                """,
                (execution_id, plugin_id, utc_iso(), level.upper()[:16], clean_msg),
            )
            conn.commit()

    def record_history(
        self,
        plugin_id: str,
        action: str,
        *,
        from_version: str | None = None,
        to_version: str | None = None,
        actor: str = "system",
        status: str = "OK",
        detail: str = "",
    ) -> None:
        with db.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO plugin_installation_history
                    (plugin_id, action, from_version, to_version, actor, status, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (plugin_id, action, from_version, to_version, actor, status, detail[:1000], utc_iso()),
            )
            conn.commit()

    def get_plugin_row(self, plugin_id: str) -> dict[str, Any] | None:
        with db.get_connection() as conn:
            row = conn.execute("SELECT * FROM plugins WHERE plugin_id = ?", (plugin_id,)).fetchone()
            return dict(row) if row else None

    def list_plugin_rows(self) -> list[dict[str, Any]]:
        with db.get_connection() as conn:
            rows = conn.execute("SELECT * FROM plugins ORDER BY category ASC, plugin_id ASC").fetchall()
            return [dict(r) for r in rows]

    def get_plugin_dependencies(self, plugin_id: str) -> list[dict[str, Any]]:
        with db.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM plugin_dependencies WHERE plugin_id = ? ORDER BY dep_type, dependency_name",
                (plugin_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_plugin_permissions(self, plugin_id: str) -> list[dict[str, Any]]:
        with db.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM plugin_permissions WHERE plugin_id = ? ORDER BY permission",
                (plugin_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_execution_history(self, plugin_id: str, limit: int = 25) -> list[dict[str, Any]]:
        with db.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM plugin_executions WHERE plugin_id = ? ORDER BY started_at DESC LIMIT ?",
                (plugin_id, max(1, min(limit, 200))),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_execution_logs(self, plugin_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with db.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM plugin_execution_logs WHERE plugin_id = ? ORDER BY id DESC LIMIT ?",
                (plugin_id, max(1, min(limit, 500))),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_install_history(self, plugin_id: str, limit: int = 25) -> list[dict[str, Any]]:
        with db.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM plugin_installation_history WHERE plugin_id = ? ORDER BY id DESC LIMIT ?",
                (plugin_id, max(1, min(limit, 200))),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_versions(self, plugin_id: str) -> list[dict[str, Any]]:
        with db.get_connection() as conn:
            rows = conn.execute(
                "SELECT version, checksum_sha256, released_at, active FROM plugin_versions WHERE plugin_id = ? ORDER BY id DESC",
                (plugin_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_third_party_plugin(self, plugin_id: str, purge: bool = False) -> None:
        """Mark uninstalled safely, or purge active registration rows when files are removed."""
        if not purge:
            self.set_lifecycle_state(plugin_id, state="uninstalled", installed=False, enabled=False)
            return
        with db.get_connection() as conn:
            conn.execute("DELETE FROM plugin_dependencies WHERE plugin_id = ?", (plugin_id,))
            conn.execute("DELETE FROM plugin_permissions WHERE plugin_id = ?", (plugin_id,))
            conn.execute("DELETE FROM plugin_configurations WHERE plugin_id = ?", (plugin_id,))
            conn.execute("DELETE FROM plugin_versions WHERE plugin_id = ?", (plugin_id,))
            conn.execute("DELETE FROM plugins WHERE plugin_id = ?", (plugin_id,))
            conn.commit()


plugin_store = PluginStore()
