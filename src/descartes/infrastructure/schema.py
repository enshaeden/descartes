"""SQLite schema migrations and runtime compatibility checks."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Iterator

from descartes.domain.exceptions import ConfigurationError
from descartes.runtime import RuntimeRole


LATEST_SCHEMA_VERSION = 4


@dataclass(frozen=True)
class SchemaStatus:
    """Describe the database schema state relative to the current runtime."""

    current_version: int
    latest_version: int
    is_empty: bool
    migration_table_present: bool

    @property
    def needs_migration(self) -> bool:
        """Return True when the database is behind the current schema version."""
        return self.current_version < self.latest_version

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-friendly view of the schema status."""
        return {
            "current_version": self.current_version,
            "latest_version": self.latest_version,
            "is_empty": self.is_empty,
            "migration_table_present": self.migration_table_present,
            "needs_migration": self.needs_migration,
        }


@dataclass(frozen=True)
class SchemaMigration:
    """One forward-only SQLite schema migration."""

    version: int
    name: str
    apply: Callable[[], None]


@dataclass(frozen=True)
class SchemaMigrationResult:
    """Outcome returned by explicit migration application."""

    previous_version: int
    current_version: int
    latest_version: int
    applied_migrations: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-friendly migration result."""
        return {
            "status": "migrated",
            "previous_version": self.previous_version,
            "current_version": self.current_version,
            "latest_version": self.latest_version,
            "applied_migrations": list(self.applied_migrations),
        }


class SqliteSchemaManager:
    """Encapsulate schema migrations and compatibility checks."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self._migrations = (
            SchemaMigration(version=1, name="bootstrap_core_tables", apply=self._migration_bootstrap_core_tables),
            SchemaMigration(
                version=2,
                name="canonical_iam_tables",
                apply=self._migration_canonical_iam_tables,
            ),
            SchemaMigration(version=3, name="worker_runtime_tables", apply=self._migration_worker_runtime_tables),
            SchemaMigration(version=4, name="directory_workflows", apply=self._directory_workflows),
        )

    def initialize(self) -> SchemaMigrationResult:
        """Preserve the legacy initialization entrypoint as an explicit migration apply."""
        return self.migrate()

    def migrate(self) -> SchemaMigrationResult:
        """Apply all pending migrations and record the resulting schema version."""
        status = self.inspect()
        if status.current_version > LATEST_SCHEMA_VERSION:
            raise ConfigurationError(
                "Database schema version "
                f"{status.current_version} is newer than this Descartes build supports ({LATEST_SCHEMA_VERSION})."
            )

        self._ensure_migration_tracking_table()
        applied: list[str] = []
        current_version = status.current_version
        for migration in self._migrations:
            if migration.version <= current_version:
                continue
            with self._transaction():
                migration.apply()
                self.connection.execute(
                    """
                    INSERT INTO schema_migrations (version, name, applied_at)
                    VALUES (?, ?, ?)
                    """,
                    (migration.version, migration.name, self._utcnow()),
                )
            applied.append(migration.name)
            current_version = migration.version

        final_status = self.inspect()
        return SchemaMigrationResult(
            previous_version=status.current_version,
            current_version=final_status.current_version,
            latest_version=LATEST_SCHEMA_VERSION,
            applied_migrations=tuple(applied),
        )

    def ensure_runtime_compatible(
        self,
        *,
        runtime_role: RuntimeRole,
        auto_initialize_empty: bool = True,
    ) -> SchemaStatus:
        """Fail fast when an existing database is behind or ahead of the supported schema."""
        status = self.inspect()
        if status.current_version > LATEST_SCHEMA_VERSION:
            raise ConfigurationError(
                "Database schema version "
                f"{status.current_version} is newer than this Descartes build supports ({LATEST_SCHEMA_VERSION}) "
                f"for runtime role '{runtime_role.value}'."
            )
        if not status.needs_migration:
            return status
        if status.is_empty and auto_initialize_empty:
            self.migrate()
            return self.inspect()
        raise ConfigurationError(
            "Database schema version "
            f"{status.current_version} is behind the required version {LATEST_SCHEMA_VERSION} "
            f"for runtime role '{runtime_role.value}'. Run `descartes init-db --db-path ...` "
            "to apply pending migrations before starting this runtime."
        )

    def inspect(self) -> SchemaStatus:
        """Return the current database schema status."""
        table_names = self._table_names()
        migration_table_present = "schema_migrations" in table_names
        current_version = 0
        if migration_table_present:
            row = self.connection.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations"
            ).fetchone()
            current_version = int(row["version"]) if row is not None else 0
        return SchemaStatus(
            current_version=current_version,
            latest_version=LATEST_SCHEMA_VERSION,
            is_empty=not table_names,
            migration_table_present=migration_table_present,
        )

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

    def _ensure_migration_tracking_table(self) -> None:
        self.connection.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )

    def _migration_bootstrap_core_tables(self) -> None:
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

    def _migration_canonical_iam_tables(self) -> None:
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

    def _directory_workflows(self) -> None:
        statements = (
            """CREATE TABLE IF NOT EXISTS group_managers (
                group_id TEXT REFERENCES groups ON DELETE CASCADE,
                user_id TEXT REFERENCES users, PRIMARY KEY(group_id,user_id))""",
            """CREATE TABLE IF NOT EXISTS enrollment (
                group_id TEXT PRIMARY KEY REFERENCES groups ON DELETE CASCADE,
                mode TEXT NOT NULL, rule TEXT NOT NULL, destination TEXT NOT NULL,
                policy TEXT NOT NULL DEFAULT 'direct', minimum TEXT NOT NULL DEFAULT 'direct',
                revision INTEGER NOT NULL DEFAULT 1)""",
            """CREATE TABLE IF NOT EXISTS group_bindings (
                group_id TEXT PRIMARY KEY REFERENCES groups ON DELETE CASCADE,
                app TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT NOT NULL,
                permission TEXT NOT NULL, route TEXT NOT NULL,
                UNIQUE(app,resource_type,resource_id,permission))""",
            """CREATE TABLE IF NOT EXISTS access_requests (
                id INTEGER PRIMARY KEY, kind TEXT NOT NULL, subject TEXT NOT NULL,
                requester TEXT NOT NULL, data TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
                created TEXT NOT NULL, decided_by TEXT, decided_at TEXT)""",
            """CREATE UNIQUE INDEX IF NOT EXISTS open_requests
                ON access_requests(kind,subject,requester) WHERE status='pending'""",
            """CREATE TABLE IF NOT EXISTS portal_settings (
                kind TEXT, name TEXT, value TEXT NOT NULL, PRIMARY KEY(kind,name))""",
            """CREATE TABLE IF NOT EXISTS deliveries (
                id INTEGER PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL,
                data TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued',
                attempts INTEGER NOT NULL DEFAULT 0, next_run INTEGER DEFAULT 0,
                result TEXT NOT NULL DEFAULT '')""",
            """CREATE TABLE IF NOT EXISTS simulated_access (
                subject TEXT, app TEXT, resource_type TEXT, resource_id TEXT, permission TEXT,
                PRIMARY KEY(subject,app,resource_type,resource_id,permission))""",
        )
        for statement in statements:
            self.connection.execute(statement)

    def _migration_worker_runtime_tables(self) -> None:
        self.connection.executescript(
            """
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
            """
        )

    def _upgrade_users_table(self) -> None:
        columns = self._table_columns("users")
        if "email" not in columns:
            self.connection.execute("ALTER TABLE users ADD COLUMN email TEXT")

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
        return {str(row["name"]) for row in rows}

    def _table_names(self) -> set[str]:
        rows = self.connection.execute(
            """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
              AND name NOT LIKE 'sqlite_%'
            """
        ).fetchall()
        return {str(row["name"]) for row in rows}

    @staticmethod
    def _utcnow() -> str:
        return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
