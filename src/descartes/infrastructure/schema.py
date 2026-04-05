"""SQLite schema initialization and ad hoc migration helpers."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator


class SqliteSchemaManager:
    """Encapsulate schema creation and legacy table upgrades."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def initialize(self) -> None:
        """Create or upgrade the SQLite schema."""
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT,
                department TEXT NOT NULL,
                role TEXT NOT NULL,
                manager TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('active', 'terminated')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                terminated_at TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_at TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                previous_hash TEXT,
                event_hash TEXT NOT NULL
            );

            CREATE TRIGGER IF NOT EXISTS audit_events_no_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit_events are immutable');
            END;

            CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
            BEFORE DELETE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit_events are immutable');
            END;
            """
        )
        self._upgrade_users_table()
        self._initialize_provisioned_access_schema()
        self._initialize_canonical_iam_schema()
        self.connection.commit()

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        try:
            self.connection.execute("BEGIN")
            yield
        except Exception:
            self.connection.rollback()
            raise
        else:
            self.connection.commit()

    def _upgrade_users_table(self) -> None:
        columns = self._table_columns("users")
        if "email" not in columns:
            self.connection.execute("ALTER TABLE users ADD COLUMN email TEXT")

    def _initialize_canonical_iam_schema(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS external_identity_links (
                user_id TEXT NOT NULL,
                provider_id TEXT NOT NULL CHECK (provider_id IN ('okta', 'entra')),
                external_id TEXT NOT NULL,
                external_username TEXT,
                email TEXT,
                status TEXT NOT NULL CHECK (status IN ('active', 'inactive', 'unknown')),
                last_synced_at TEXT,
                last_profile_hash TEXT,
                last_outbound_hash TEXT,
                metadata_json TEXT,
                PRIMARY KEY (user_id, provider_id),
                UNIQUE (provider_id, external_id),
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS user_field_sources (
                user_id TEXT NOT NULL,
                field_name TEXT NOT NULL,
                source TEXT NOT NULL,
                source_value TEXT,
                observed_at TEXT NOT NULL,
                precedence_rank INTEGER NOT NULL,
                PRIMARY KEY (user_id, field_name),
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS org_units (
                org_unit_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                parent_org_unit_id TEXT,
                source TEXT NOT NULL,
                provider_id TEXT,
                external_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (parent_org_unit_id) REFERENCES org_units(org_unit_id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS groups (
                group_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                source TEXT NOT NULL,
                provider_id TEXT,
                external_id TEXT,
                org_unit_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE (provider_id, external_id),
                FOREIGN KEY (org_unit_id) REFERENCES org_units(org_unit_id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS group_memberships (
                group_id TEXT NOT NULL,
                member_type TEXT NOT NULL CHECK (member_type IN ('user', 'group')),
                member_id TEXT NOT NULL,
                source TEXT NOT NULL,
                provider_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (group_id, member_type, member_id, source),
                FOREIGN KEY (group_id) REFERENCES groups(group_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS resources (
                resource_id TEXT PRIMARY KEY,
                resource_type TEXT NOT NULL,
                display_name TEXT NOT NULL,
                app_id TEXT,
                external_resource_id TEXT,
                org_unit_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                attributes_json TEXT,
                FOREIGN KEY (org_unit_id) REFERENCES org_units(org_unit_id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS relationship_tuples (
                subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'group', 'org_unit', 'resource')),
                subject_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                object_type TEXT NOT NULL CHECK (object_type IN ('user', 'group', 'org_unit', 'resource')),
                object_id TEXT NOT NULL,
                source TEXT NOT NULL,
                provider_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                attributes_json TEXT,
                PRIMARY KEY (subject_type, subject_id, relation, object_type, object_id, source)
            );

            CREATE TABLE IF NOT EXISTS sync_states (
                provider_id TEXT NOT NULL CHECK (provider_id IN ('okta', 'entra')),
                direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
                status TEXT NOT NULL CHECK (status IN ('idle', 'running', 'success', 'failed')),
                last_started_at TEXT,
                last_completed_at TEXT,
                last_success_at TEXT,
                cursor TEXT,
                last_error TEXT,
                run_id TEXT,
                details_json TEXT,
                PRIMARY KEY (provider_id, direction)
            );

            CREATE TABLE IF NOT EXISTS worker_states (
                worker_id TEXT PRIMARY KEY,
                status TEXT NOT NULL CHECK (status IN ('idle', 'running', 'success', 'failed')),
                last_started_at TEXT,
                last_completed_at TEXT,
                last_success_at TEXT,
                last_heartbeat_at TEXT,
                claimed_action_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                run_id TEXT,
                details_json TEXT
            );

            CREATE TABLE IF NOT EXISTS drift_records (
                drift_id TEXT PRIMARY KEY,
                provider_id TEXT NOT NULL CHECK (provider_id IN ('okta', 'entra')),
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                drift_kind TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('open', 'resolved')),
                detected_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                desired_state_json TEXT,
                observed_state_json TEXT,
                resolution_note TEXT
            );

            CREATE TABLE IF NOT EXISTS provider_projection_bindings (
                provider_id TEXT NOT NULL CHECK (provider_id IN ('okta', 'entra')),
                user_id TEXT NOT NULL,
                target_type TEXT NOT NULL CHECK (target_type IN ('group')),
                target_id TEXT NOT NULL,
                binding_key TEXT NOT NULL,
                desired_hash TEXT NOT NULL,
                observed_hash TEXT,
                status TEXT NOT NULL,
                last_reconciled_at TEXT,
                last_correlation_id TEXT,
                metadata_json TEXT,
                PRIMARY KEY (provider_id, user_id, target_type, target_id, binding_key),
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS provider_action_outbox (
                action_id INTEGER PRIMARY KEY AUTOINCREMENT,
                provider_id TEXT NOT NULL CHECK (provider_id IN ('okta', 'entra')),
                action_type TEXT NOT NULL CHECK (
                    action_type IN (
                        'upsert_user',
                        'deactivate_user',
                        'reactivate_user',
                        'reconcile_group_membership'
                    )
                ),
                idempotency_key TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                correlation_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN ('pending', 'processing', 'retry_scheduled', 'succeeded', 'failed')
                ),
                attempt_count INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT,
                external_id TEXT,
                next_attempt_at TEXT,
                last_attempted_at TEXT,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE (provider_id, idempotency_key)
            );

            CREATE INDEX IF NOT EXISTS idx_external_identity_links_external
            ON external_identity_links (provider_id, external_id);

            CREATE INDEX IF NOT EXISTS idx_group_memberships_member
            ON group_memberships (member_type, member_id);

            CREATE INDEX IF NOT EXISTS idx_relationship_tuples_subject
            ON relationship_tuples (subject_type, subject_id);

            CREATE INDEX IF NOT EXISTS idx_relationship_tuples_object
            ON relationship_tuples (object_type, object_id);

            CREATE INDEX IF NOT EXISTS idx_drift_records_entity
            ON drift_records (provider_id, entity_type, entity_id, status);

            CREATE INDEX IF NOT EXISTS idx_provider_action_outbox_status
            ON provider_action_outbox (provider_id, status, next_attempt_at);
            """
        )

    def _initialize_provisioned_access_schema(self) -> None:
        columns = self._table_columns("provisioned_access")
        if not columns:
            self._create_provisioned_access_table()
            return

        if "permission" in columns:
            self._upgrade_provisioned_access_table(columns)
            return

        if "entitlement" in columns:
            self._migrate_legacy_provisioned_access_table()
            return

        raise sqlite3.DatabaseError("Unsupported provisioned_access table shape.")

    def _create_provisioned_access_table(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS provisioned_access (
                user_id TEXT NOT NULL,
                app_id TEXT NOT NULL,
                resource_type TEXT,
                resource_id TEXT,
                permission TEXT NOT NULL,
                source TEXT NOT NULL CHECK (source IN ('role', 'manual', 'break_glass')),
                granted_at TEXT NOT NULL,
                expires_at TEXT,
                granted_by TEXT,
                reason TEXT,
                attributes_json TEXT,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
                CHECK (
                    (resource_type IS NULL AND resource_id IS NULL)
                    OR (resource_type IS NOT NULL AND resource_id IS NOT NULL)
                )
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_provisioned_access_scope
            ON provisioned_access (
                user_id,
                app_id,
                COALESCE(resource_type, ''),
                COALESCE(resource_id, ''),
                permission,
                source
            );

            CREATE INDEX IF NOT EXISTS idx_provisioned_access_expiry
            ON provisioned_access (source, expires_at);
            """
        )

    def _upgrade_provisioned_access_table(self, columns: set[str]) -> None:
        if "resource_type" not in columns:
            self.connection.execute("ALTER TABLE provisioned_access ADD COLUMN resource_type TEXT")
        if "resource_id" not in columns:
            self.connection.execute("ALTER TABLE provisioned_access ADD COLUMN resource_id TEXT")
        if "attributes_json" not in columns:
            self.connection.execute("ALTER TABLE provisioned_access ADD COLUMN attributes_json TEXT")
        self.connection.executescript(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_provisioned_access_scope
            ON provisioned_access (
                user_id,
                app_id,
                COALESCE(resource_type, ''),
                COALESCE(resource_id, ''),
                permission,
                source
            );

            CREATE INDEX IF NOT EXISTS idx_provisioned_access_expiry
            ON provisioned_access (source, expires_at);
            """
        )
        if not self._provisioned_access_schema_supports_manual_source():
            self._rebuild_provisioned_access_for_manual_source()

    def _migrate_legacy_provisioned_access_table(self) -> None:
        with self._transaction():
            self.connection.execute("ALTER TABLE provisioned_access RENAME TO provisioned_access_legacy")
            self._create_provisioned_access_table()
            self.connection.execute(
                """
                INSERT INTO provisioned_access (
                    user_id,
                    app_id,
                    resource_type,
                    resource_id,
                    permission,
                    source,
                    granted_at,
                    expires_at,
                    granted_by,
                    reason,
                    attributes_json
                )
                SELECT
                    user_id,
                    app_id,
                    NULL,
                    NULL,
                    entitlement,
                    source,
                    granted_at,
                    expires_at,
                    granted_by,
                    reason,
                    NULL
                FROM provisioned_access_legacy
                """
            )
            self.connection.execute("DROP TABLE provisioned_access_legacy")

    def _provisioned_access_schema_supports_manual_source(self) -> bool:
        row = self.connection.execute(
            """
            SELECT sql
            FROM sqlite_master
            WHERE type = 'table' AND name = 'provisioned_access'
            """
        ).fetchone()
        schema_sql = str(row["sql"]) if row and row["sql"] else ""
        return "'manual'" in schema_sql

    def _rebuild_provisioned_access_for_manual_source(self) -> None:
        with self._transaction():
            self.connection.execute("ALTER TABLE provisioned_access RENAME TO provisioned_access_old")
            self._create_provisioned_access_table()
            self.connection.execute(
                """
                INSERT INTO provisioned_access (
                    user_id,
                    app_id,
                    resource_type,
                    resource_id,
                    permission,
                    source,
                    granted_at,
                    expires_at,
                    granted_by,
                    reason,
                    attributes_json
                )
                SELECT
                    user_id,
                    app_id,
                    resource_type,
                    resource_id,
                    permission,
                    source,
                    granted_at,
                    expires_at,
                    granted_by,
                    reason,
                    attributes_json
                FROM provisioned_access_old
                """
            )
            self.connection.execute("DROP TABLE provisioned_access_old")

    def _table_columns(self, table_name: str) -> set[str]:
        rows = self.connection.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {row["name"] for row in rows}
