"""
Additive SQLite schema DDL for the SNMK Plugin Architecture.
Kept in a standalone leaf module so core.database and plugins.store can share
the exact DDL without triggering package-level initialization cycles.
"""

PLUGIN_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS plugins (
    plugin_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    version TEXT NOT NULL,
    category TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'builtin',
    state TEXT NOT NULL DEFAULT 'discovered',
    installed INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 0,
    compatible INTEGER NOT NULL DEFAULT 1,
    approved INTEGER NOT NULL DEFAULT 1,
    trust_level TEXT NOT NULL DEFAULT 'builtin',
    isolation_mode TEXT NOT NULL DEFAULT 'inprocess',
    checksum_sha256 TEXT,
    manifest_json TEXT NOT NULL,
    installed_at TEXT,
    updated_at TEXT NOT NULL,
    last_executed_at TEXT,
    last_status TEXT,
    last_duration_ms REAL,
    last_error TEXT,
    health_status TEXT NOT NULL DEFAULT 'UNKNOWN'
);

CREATE TABLE IF NOT EXISTS plugin_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plugin_id TEXT NOT NULL,
    version TEXT NOT NULL,
    checksum_sha256 TEXT,
    manifest_json TEXT NOT NULL,
    released_at TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    UNIQUE (plugin_id, version)
);

CREATE TABLE IF NOT EXISTS plugin_configurations (
    plugin_id TEXT PRIMARY KEY,
    config_json TEXT NOT NULL DEFAULT '{}',
    encrypted_secrets_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS plugin_dependencies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plugin_id TEXT NOT NULL,
    dependency_name TEXT NOT NULL,
    version_spec TEXT NOT NULL,
    dep_type TEXT NOT NULL,
    satisfied INTEGER NOT NULL DEFAULT 0,
    resolved_version TEXT,
    detail TEXT,
    UNIQUE (plugin_id, dependency_name, dep_type)
);

CREATE TABLE IF NOT EXISTS plugin_permissions (
    plugin_id TEXT NOT NULL,
    permission TEXT NOT NULL,
    granted INTEGER NOT NULL DEFAULT 1,
    granted_by TEXT NOT NULL DEFAULT 'system',
    granted_at TEXT NOT NULL,
    PRIMARY KEY (plugin_id, permission)
);

CREATE TABLE IF NOT EXISTS plugin_executions (
    execution_id TEXT PRIMARY KEY,
    plugin_id TEXT NOT NULL,
    trigger_type TEXT NOT NULL DEFAULT 'manual',
    actor TEXT NOT NULL DEFAULT 'system',
    target TEXT,
    status TEXT NOT NULL,
    executed INTEGER NOT NULL DEFAULT 1,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    duration_ms REAL DEFAULT 0.0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT
);

CREATE INDEX IF NOT EXISTS idx_plugin_exec_pid_time
    ON plugin_executions (plugin_id, started_at DESC);

CREATE TABLE IF NOT EXISTS plugin_execution_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    execution_id TEXT NOT NULL,
    plugin_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_plugin_logs_pid_time
    ON plugin_execution_logs (plugin_id, id DESC);

CREATE TABLE IF NOT EXISTS plugin_installation_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plugin_id TEXT NOT NULL,
    action TEXT NOT NULL,
    from_version TEXT,
    to_version TEXT,
    actor TEXT NOT NULL DEFAULT 'system',
    status TEXT NOT NULL DEFAULT 'OK',
    detail TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_plugin_hist_pid_time
    ON plugin_installation_history (plugin_id, id DESC);
"""
