"""SQLite persistence and mock provisioning implementation."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator

from identity_lifecycle_lab.domain.models import AccessSource, PermissionGrant, ProvisionedAccess, UserRecord, UserStatus


def _serialize_timestamp(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _deserialize_timestamp(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _serialize_attributes(attributes: tuple[tuple[str, str], ...]) -> str | None:
    if not attributes:
        return None
    return json.dumps(dict(attributes), sort_keys=True, separators=(",", ":"))


def _deserialize_attributes(value: str | None) -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    loaded = json.loads(value)
    if not isinstance(loaded, dict):
        raise ValueError("attributes_json must decode to an object")
    return tuple(sorted((str(key), str(raw_value)) for key, raw_value in loaded.items()))


class SqliteStateStore:
    """SQLite-backed identity state and immutable audit log."""

    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()

    @property
    def connection(self) -> sqlite3.Connection:
        """Return a SQLite connection scoped to the current thread."""
        connection = getattr(self._local, "connection", None)
        if connection is None:
            connection = sqlite3.connect(self.database_path, timeout=30)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA journal_mode = WAL")
            self._local.connection = connection
        return connection

    def initialize_schema(self) -> None:
        """Create or upgrade the database schema."""
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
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
        self._initialize_provisioned_access_schema()
        self.connection.commit()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Wrap a lifecycle operation in a single SQLite transaction."""
        connection = self.connection
        try:
            connection.execute("BEGIN")
            yield
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()

    def close_current_connection(self) -> None:
        """Close the current thread's SQLite connection if it exists."""
        connection = getattr(self._local, "connection", None)
        if connection is not None:
            connection.close()
            self._local.connection = None

    def create_user(self, user: UserRecord) -> None:
        """Insert a new user."""
        self.connection.execute(
            """
            INSERT INTO users (
                user_id, name, department, role, manager, status, created_at, updated_at, terminated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user.user_id,
                user.name,
                user.department,
                user.role,
                user.manager,
                user.status.value,
                _serialize_timestamp(user.created_at),
                _serialize_timestamp(user.updated_at),
                _serialize_timestamp(user.terminated_at),
            ),
        )

    def update_user(self, user: UserRecord) -> None:
        """Update an existing user."""
        self.connection.execute(
            """
            UPDATE users
            SET name = ?, department = ?, role = ?, manager = ?, status = ?, updated_at = ?, terminated_at = ?
            WHERE user_id = ?
            """,
            (
                user.name,
                user.department,
                user.role,
                user.manager,
                user.status.value,
                _serialize_timestamp(user.updated_at),
                _serialize_timestamp(user.terminated_at),
                user.user_id,
            ),
        )

    def get_user(self, user_id: str) -> UserRecord | None:
        """Return a user by identifier."""
        row = self.connection.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return self._user_from_row(row) if row else None

    def list_users(self) -> list[UserRecord]:
        """Return all users ordered by identifier."""
        rows = self.connection.execute("SELECT * FROM users ORDER BY user_id").fetchall()
        return [self._user_from_row(row) for row in rows]

    def append_audit_event(
        self,
        *,
        event_type: str,
        actor: str,
        subject_id: str,
        payload: dict[str, object],
        occurred_at: datetime,
    ) -> None:
        """Append an immutable audit event with hash chaining."""
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        previous_hash_row = self.connection.execute(
            "SELECT event_hash FROM audit_events ORDER BY event_id DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous_hash_row["event_hash"] if previous_hash_row else None
        event_hash = self._build_event_hash(
            previous_hash=previous_hash,
            occurred_at=occurred_at.isoformat(),
            event_type=event_type,
            actor=actor,
            subject_id=subject_id,
            payload_json=payload_json,
        )
        self.connection.execute(
            """
            INSERT INTO audit_events (
                occurred_at, event_type, actor, subject_id, payload_json, previous_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                occurred_at.isoformat(),
                event_type,
                actor,
                subject_id,
                payload_json,
                previous_hash,
                event_hash,
            ),
        )

    def list_audit_events(self, *, limit: int) -> list[dict[str, object]]:
        """Return recent audit events in reverse chronological order."""
        rows = self.connection.execute(
            """
            SELECT event_id, occurred_at, event_type, actor, subject_id, payload_json, previous_hash, event_hash
            FROM audit_events
            ORDER BY event_id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [
            {
                "event_id": row["event_id"],
                "occurred_at": row["occurred_at"],
                "event_type": row["event_type"],
                "actor": row["actor"],
                "subject_id": row["subject_id"],
                "payload": json.loads(row["payload_json"]),
                "previous_hash": row["previous_hash"],
                "event_hash": row["event_hash"],
            }
            for row in rows
        ]

    def verify_audit_chain(self) -> bool:
        """Return True when the audit chain is internally consistent."""
        rows = self.connection.execute(
            """
            SELECT occurred_at, event_type, actor, subject_id, payload_json, previous_hash, event_hash
            FROM audit_events
            ORDER BY event_id
            """
        ).fetchall()
        expected_previous_hash: str | None = None
        for row in rows:
            if row["previous_hash"] != expected_previous_hash:
                return False
            calculated_hash = self._build_event_hash(
                previous_hash=row["previous_hash"],
                occurred_at=row["occurred_at"],
                event_type=row["event_type"],
                actor=row["actor"],
                subject_id=row["subject_id"],
                payload_json=row["payload_json"],
            )
            if calculated_hash != row["event_hash"]:
                return False
            expected_previous_hash = row["event_hash"]
        return True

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
                source TEXT NOT NULL CHECK (source IN ('role', 'break_glass')),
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

    def _migrate_legacy_provisioned_access_table(self) -> None:
        with self.transaction():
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

    def _table_columns(self, table_name: str) -> set[str]:
        rows = self.connection.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {row["name"] for row in rows}

    @staticmethod
    def _build_event_hash(
        *,
        previous_hash: str | None,
        occurred_at: str,
        event_type: str,
        actor: str,
        subject_id: str,
        payload_json: str,
    ) -> str:
        canonical = json.dumps(
            {
                "previous_hash": previous_hash,
                "occurred_at": occurred_at,
                "event_type": event_type,
                "actor": actor,
                "subject_id": subject_id,
                "payload_json": payload_json,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _user_from_row(row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            user_id=row["user_id"],
            name=row["name"],
            department=row["department"],
            role=row["role"],
            manager=row["manager"],
            status=UserStatus(row["status"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            terminated_at=_deserialize_timestamp(row["terminated_at"]),
        )


class MockSaasProvisioner:
    """Provision and revoke access in the local mock SaaS estate."""

    def __init__(self, store: SqliteStateStore) -> None:
        self.store = store

    def grant_access(self, grant: ProvisionedAccess) -> None:
        """Create or update an active access grant."""
        attributes_json = _serialize_attributes(grant.attributes)
        update_result = self.store.connection.execute(
            """
            UPDATE provisioned_access
            SET granted_at = ?, expires_at = ?, granted_by = ?, reason = ?, attributes_json = ?
            WHERE user_id = ? AND app_id = ? AND permission = ? AND source = ?
              AND ((resource_type = ?) OR (resource_type IS NULL AND ? IS NULL))
              AND ((resource_id = ?) OR (resource_id IS NULL AND ? IS NULL))
            """,
            (
                _serialize_timestamp(grant.granted_at),
                _serialize_timestamp(grant.expires_at),
                grant.granted_by,
                grant.reason,
                attributes_json,
                grant.user_id,
                grant.app_id,
                grant.permission,
                grant.source.value,
                grant.resource_type,
                grant.resource_type,
                grant.resource_id,
                grant.resource_id,
            ),
        )
        if update_result.rowcount:
            return

        self.store.connection.execute(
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
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                grant.user_id,
                grant.app_id,
                grant.resource_type,
                grant.resource_id,
                grant.permission,
                grant.source.value,
                _serialize_timestamp(grant.granted_at),
                _serialize_timestamp(grant.expires_at),
                grant.granted_by,
                grant.reason,
                attributes_json,
            ),
        )

    def revoke_access(
        self,
        *,
        user_id: str,
        permission_grant: PermissionGrant,
        source: AccessSource,
    ) -> None:
        """Remove an active access grant."""
        self.store.connection.execute(
            """
            DELETE FROM provisioned_access
            WHERE user_id = ? AND app_id = ? AND permission = ? AND source = ?
              AND ((resource_type = ?) OR (resource_type IS NULL AND ? IS NULL))
              AND ((resource_id = ?) OR (resource_id IS NULL AND ? IS NULL))
            """,
            (
                user_id,
                permission_grant.app_id,
                permission_grant.permission,
                source.value,
                permission_grant.resource_type,
                permission_grant.resource_type,
                permission_grant.resource_id,
                permission_grant.resource_id,
            ),
        )

    def get_access(
        self,
        *,
        user_id: str,
        permission_grant: PermissionGrant,
        source: AccessSource,
    ) -> ProvisionedAccess | None:
        """Return a specific active grant."""
        row = self.store.connection.execute(
            """
            SELECT * FROM provisioned_access
            WHERE user_id = ? AND app_id = ? AND permission = ? AND source = ?
              AND ((resource_type = ?) OR (resource_type IS NULL AND ? IS NULL))
              AND ((resource_id = ?) OR (resource_id IS NULL AND ? IS NULL))
            """,
            (
                user_id,
                permission_grant.app_id,
                permission_grant.permission,
                source.value,
                permission_grant.resource_type,
                permission_grant.resource_type,
                permission_grant.resource_id,
                permission_grant.resource_id,
            ),
        ).fetchone()
        return self._grant_from_row(row) if row else None

    def list_access(
        self,
        user_id: str,
        source: AccessSource | None = None,
    ) -> list[ProvisionedAccess]:
        """List active grants for a user."""
        if source is None:
            rows = self.store.connection.execute(
                """
                SELECT * FROM provisioned_access
                WHERE user_id = ?
                ORDER BY app_id, COALESCE(resource_type, ''), COALESCE(resource_id, ''), permission, source
                """,
                (user_id,),
            ).fetchall()
        else:
            rows = self.store.connection.execute(
                """
                SELECT * FROM provisioned_access
                WHERE user_id = ? AND source = ?
                ORDER BY app_id, COALESCE(resource_type, ''), COALESCE(resource_id, ''), permission, source
                """,
                (user_id, source.value),
            ).fetchall()
        return [self._grant_from_row(row) for row in rows]

    def list_expired_break_glass(self, as_of: datetime) -> list[ProvisionedAccess]:
        """Return break-glass grants that should now be revoked."""
        rows = self.store.connection.execute(
            """
            SELECT * FROM provisioned_access
            WHERE source = ? AND expires_at IS NOT NULL AND expires_at <= ?
            ORDER BY user_id, app_id, COALESCE(resource_type, ''), COALESCE(resource_id, ''), permission
            """,
            (AccessSource.BREAK_GLASS.value, as_of.isoformat()),
        ).fetchall()
        return [self._grant_from_row(row) for row in rows]

    @staticmethod
    def _grant_from_row(row: sqlite3.Row) -> ProvisionedAccess:
        return ProvisionedAccess(
            user_id=row["user_id"],
            app_id=row["app_id"],
            resource_type=row["resource_type"],
            resource_id=row["resource_id"],
            permission=row["permission"],
            source=AccessSource(row["source"]),
            granted_at=datetime.fromisoformat(row["granted_at"]),
            expires_at=_deserialize_timestamp(row["expires_at"]),
            granted_by=row["granted_by"],
            reason=row["reason"],
            attributes=_deserialize_attributes(row["attributes_json"]),
        )
