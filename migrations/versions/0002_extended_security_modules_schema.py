"""Extended security modules schema (MySQL mirror).

Revision ID: 0002_extended_security_modules
Revises: 0001_durable_persistence
Create Date: 2026-12-10

Creates the durable tables used by the extended modules:

* osint_dork_history      - authorized OSINT query history
* edge_workers            - registered edge workers (secrets stored encrypted)
* edge_jobs               - structured, signed jobs for edge workers
* edge_audit_logs         - enrolment/auth/job audit trail
* notification_rules     - Slack notification rules
* notification_log       - dispatch attempts and outcomes
* bettercap_events       - redacted Bettercap event history
* pipeline_verification  - end-to-end verification markers

This migration only runs against an explicitly configured MySQL backend
(see migrations/env.py). The SQLite deployment creates these tables lazily.
"""

from __future__ import annotations

from alembic import op

revision = "0002_extended_security_modules"
down_revision = "0001_durable_persistence"
branch_labels = None
depends_on = None


TABLES = (
    """
    CREATE TABLE IF NOT EXISTS osint_dork_history (
        id VARCHAR(64) PRIMARY KEY,
        domain VARCHAR(253) NOT NULL,
        template_id VARCHAR(64) NULL,
        query TEXT NOT NULL,
        search_url TEXT NOT NULL,
        created_at VARCHAR(40) NOT NULL,
        INDEX idx_dork_domain (domain)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS edge_workers (
        id VARCHAR(64) PRIMARY KEY,
        name VARCHAR(80) NOT NULL,
        capabilities_json TEXT NOT NULL,
        platform VARCHAR(40) NULL,
        version VARCHAR(40) NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
        secret_ciphertext_b64 TEXT NOT NULL,
        secret_salt_b64 TEXT NOT NULL,
        created_at VARCHAR(40) NOT NULL,
        updated_at VARCHAR(40) NOT NULL,
        last_heartbeat_at VARCHAR(40) NULL,
        last_heartbeat_ip VARCHAR(64) NULL,
        health_json TEXT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS edge_jobs (
        id VARCHAR(64) PRIMARY KEY,
        worker_id VARCHAR(64) NOT NULL,
        tool_id VARCHAR(64) NOT NULL,
        payload_json TEXT NOT NULL,
        status VARCHAR(20) NOT NULL,
        created_by VARCHAR(80) NULL,
        created_at VARCHAR(40) NOT NULL,
        claimed_at VARCHAR(40) NULL,
        completed_at VARCHAR(40) NULL,
        result_json TEXT NULL,
        error_message TEXT NULL,
        envelope_signature VARCHAR(128) NULL,
        result_signature VARCHAR(128) NULL,
        INDEX idx_edge_jobs_worker (worker_id, status)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS edge_audit_logs (
        id VARCHAR(64) PRIMARY KEY,
        worker_id VARCHAR(64) NULL,
        action VARCHAR(40) NOT NULL,
        outcome VARCHAR(20) NOT NULL,
        details_json TEXT NULL,
        created_at VARCHAR(40) NOT NULL,
        INDEX idx_edge_audit_created (created_at)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS notification_rules (
        id VARCHAR(64) PRIMARY KEY,
        name VARCHAR(80) NOT NULL,
        event_type VARCHAR(64) NOT NULL,
        min_severity VARCHAR(16) NOT NULL DEFAULT 'INFO',
        channel VARCHAR(20) NOT NULL DEFAULT 'slack',
        enabled INT NOT NULL DEFAULT 1,
        created_at VARCHAR(40) NOT NULL,
        updated_at VARCHAR(40) NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS notification_log (
        id VARCHAR(64) PRIMARY KEY,
        event_type VARCHAR(64) NOT NULL,
        severity VARCHAR(16) NOT NULL,
        rule_id VARCHAR(64) NULL,
        channel VARCHAR(20) NOT NULL,
        status VARCHAR(20) NOT NULL,
        message TEXT NULL,
        created_at VARCHAR(40) NOT NULL,
        INDEX idx_notification_log_created (created_at)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS bettercap_events (
        id VARCHAR(64) PRIMARY KEY,
        tag VARCHAR(80) NULL,
        event_time VARCHAR(80) NULL,
        data_json TEXT NULL,
        created_at VARCHAR(40) NOT NULL,
        INDEX idx_bettercap_tag (tag)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS pipeline_verification (
        id VARCHAR(64) PRIMARY KEY,
        marker VARCHAR(64) NOT NULL,
        created_at VARCHAR(40) NOT NULL
    )
    """,
)


def upgrade() -> None:
    for statement in TABLES:
        op.execute(statement)


def downgrade() -> None:
    for table in (
        "pipeline_verification",
        "bettercap_events",
        "notification_log",
        "notification_rules",
        "edge_audit_logs",
        "edge_jobs",
        "edge_workers",
        "osint_dork_history",
    ):
        op.execute(f"DROP TABLE IF EXISTS {table}")
