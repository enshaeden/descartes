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

from identity_lifecycle_lab.domain.iam import (
    DriftRecord,
    DriftStatus,
    ExternalIdentityLink,
    ExternalIdentityStatus,
    GroupMembership,
    GroupMemberType,
    GroupRecord,
    OrgUnitRecord,
    PrincipalType,
    ProjectionTargetType,
    ProviderActionRecord,
    ProviderActionStatus,
    ProviderActionType,
    ProviderId,
    ProviderProjectionBinding,
    RelationshipTuple,
    ResourceRecord,
    SyncDirection,
    SyncRunStatus,
    SyncState,
)
from identity_lifecycle_lab.domain.models import (
    AccessSource,
    PermissionGrant,
    ProvisionedAccess,
    UserRecord,
    UserStatus,
)


def _serialize_timestamp(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _deserialize_timestamp(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _serialize_mapping(attributes: tuple[tuple[str, str], ...]) -> str | None:
    if not attributes:
        return None
    return json.dumps(dict(attributes), sort_keys=True, separators=(",", ":"))


def _deserialize_mapping(value: str | None) -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    loaded = json.loads(value)
    if not isinstance(loaded, dict):
        raise ValueError("Expected JSON object payload.")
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
            connection = sqlite3.connect(self.database_path, timeout=30, isolation_level=None)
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
                user_id, name, email, department, role, manager, status, created_at, updated_at, terminated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user.user_id,
                user.name,
                user.email,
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
            SET name = ?, email = ?, department = ?, role = ?, manager = ?, status = ?, updated_at = ?, terminated_at = ?
            WHERE user_id = ?
            """,
            (
                user.name,
                user.email,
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

    def get_user_by_email(self, email: str) -> UserRecord | None:
        """Return a user matched by email address."""
        row = self.connection.execute(
            "SELECT * FROM users WHERE lower(email) = lower(?)",
            (email,),
        ).fetchone()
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

    def list_audit_events(
        self,
        *,
        limit: int,
        event_type: str | None = None,
        actor: str | None = None,
        subject_id: str | None = None,
    ) -> list[dict[str, object]]:
        """Return recent audit events in reverse chronological order."""
        query = """
            SELECT event_id, occurred_at, event_type, actor, subject_id, payload_json, previous_hash, event_hash
            FROM audit_events
        """
        conditions: list[str] = []
        parameters: list[object] = []
        if event_type is not None:
            conditions.append("event_type = ?")
            parameters.append(event_type)
        if actor is not None:
            conditions.append("actor = ?")
            parameters.append(actor)
        if subject_id is not None:
            conditions.append("subject_id = ?")
            parameters.append(subject_id)
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY event_id DESC LIMIT ?"
        parameters.append(limit)
        rows = self.connection.execute(query, tuple(parameters)).fetchall()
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

    def upsert_external_identity_link(self, link: ExternalIdentityLink) -> None:
        """Create or update an external identity link."""
        self.connection.execute(
            """
            INSERT INTO external_identity_links (
                user_id,
                provider_id,
                external_id,
                external_username,
                email,
                status,
                last_synced_at,
                last_profile_hash,
                last_outbound_hash,
                metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, provider_id) DO UPDATE SET
                external_id = excluded.external_id,
                external_username = excluded.external_username,
                email = excluded.email,
                status = excluded.status,
                last_synced_at = excluded.last_synced_at,
                last_profile_hash = excluded.last_profile_hash,
                last_outbound_hash = excluded.last_outbound_hash,
                metadata_json = excluded.metadata_json
            """,
            (
                link.user_id,
                link.provider_id.value,
                link.external_id,
                link.external_username,
                link.email,
                link.status.value,
                _serialize_timestamp(link.last_synced_at),
                link.last_profile_hash,
                link.last_outbound_hash,
                _serialize_mapping(link.metadata),
            ),
        )

    def get_external_identity_link(
        self,
        *,
        user_id: str,
        provider_id: ProviderId,
    ) -> ExternalIdentityLink | None:
        """Return a single external identity link."""
        row = self.connection.execute(
            """
            SELECT * FROM external_identity_links
            WHERE user_id = ? AND provider_id = ?
            """,
            (user_id, provider_id.value),
        ).fetchone()
        return self._external_identity_link_from_row(row) if row else None

    def find_user_id_by_external_identity(
        self,
        *,
        provider_id: ProviderId,
        external_id: str,
    ) -> str | None:
        """Return the canonical user ID for a provider identity."""
        row = self.connection.execute(
            """
            SELECT user_id FROM external_identity_links
            WHERE provider_id = ? AND external_id = ?
            """,
            (provider_id.value, external_id),
        ).fetchone()
        return str(row["user_id"]) if row else None

    def list_external_identity_links(self, *, user_id: str | None = None) -> list[ExternalIdentityLink]:
        """Return external identity links."""
        if user_id is None:
            rows = self.connection.execute(
                """
                SELECT * FROM external_identity_links
                ORDER BY user_id, provider_id
                """
            ).fetchall()
        else:
            rows = self.connection.execute(
                """
                SELECT * FROM external_identity_links
                WHERE user_id = ?
                ORDER BY provider_id
                """,
                (user_id,),
            ).fetchall()
        return [self._external_identity_link_from_row(row) for row in rows]

    def upsert_user_field_source(
        self,
        *,
        user_id: str,
        field_name: str,
        source: str,
        source_value: str | None,
        observed_at: datetime,
        precedence_rank: int,
    ) -> None:
        """Persist the authoritative source selected for a user field."""
        self.connection.execute(
            """
            INSERT INTO user_field_sources (
                user_id,
                field_name,
                source,
                source_value,
                observed_at,
                precedence_rank
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, field_name) DO UPDATE SET
                source = excluded.source,
                source_value = excluded.source_value,
                observed_at = excluded.observed_at,
                precedence_rank = excluded.precedence_rank
            """,
            (
                user_id,
                field_name,
                source,
                source_value,
                _serialize_timestamp(observed_at),
                precedence_rank,
            ),
        )

    def list_user_field_sources(self, user_id: str) -> list[dict[str, object]]:
        """Return authoritative source metadata for a user."""
        rows = self.connection.execute(
            """
            SELECT * FROM user_field_sources
            WHERE user_id = ?
            ORDER BY field_name
            """,
            (user_id,),
        ).fetchall()
        return [
            {
                "user_id": row["user_id"],
                "field_name": row["field_name"],
                "source": row["source"],
                "source_value": row["source_value"],
                "observed_at": row["observed_at"],
                "precedence_rank": row["precedence_rank"],
            }
            for row in rows
        ]

    def upsert_group(self, group: GroupRecord) -> None:
        """Create or update a canonical group."""
        self.connection.execute(
            """
            INSERT INTO groups (
                group_id,
                name,
                description,
                source,
                provider_id,
                external_id,
                org_unit_id,
                created_at,
                updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(group_id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                source = excluded.source,
                provider_id = excluded.provider_id,
                external_id = excluded.external_id,
                org_unit_id = excluded.org_unit_id,
                updated_at = excluded.updated_at
            """,
            (
                group.group_id,
                group.name,
                group.description,
                group.source,
                group.provider_id.value if group.provider_id else None,
                group.external_id,
                group.org_unit_id,
                _serialize_timestamp(group.created_at),
                _serialize_timestamp(group.updated_at),
            ),
        )

    def get_group(self, group_id: str) -> GroupRecord | None:
        """Return a canonical group."""
        row = self.connection.execute(
            "SELECT * FROM groups WHERE group_id = ?",
            (group_id,),
        ).fetchone()
        return self._group_from_row(row) if row else None

    def find_group_by_external_identity(
        self,
        *,
        provider_id: ProviderId,
        external_id: str,
    ) -> GroupRecord | None:
        """Return a canonical group matched from a provider group."""
        row = self.connection.execute(
            """
            SELECT * FROM groups
            WHERE provider_id = ? AND external_id = ?
            """,
            (provider_id.value, external_id),
        ).fetchone()
        return self._group_from_row(row) if row else None

    def list_groups(self) -> list[GroupRecord]:
        """Return all canonical groups."""
        rows = self.connection.execute(
            "SELECT * FROM groups ORDER BY group_id"
        ).fetchall()
        return [self._group_from_row(row) for row in rows]

    def replace_group_memberships_for_source(
        self,
        *,
        source: str,
        provider_id: ProviderId | None,
        memberships: list[GroupMembership],
    ) -> None:
        """Replace group memberships for a given source."""
        if provider_id is None:
            self.connection.execute(
                "DELETE FROM group_memberships WHERE source = ? AND provider_id IS NULL",
                (source,),
            )
        else:
            self.connection.execute(
                "DELETE FROM group_memberships WHERE source = ? AND provider_id = ?",
                (source, provider_id.value),
            )
        for membership in memberships:
            self.connection.execute(
                """
                INSERT INTO group_memberships (
                    group_id,
                    member_type,
                    member_id,
                    source,
                    provider_id,
                    created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    membership.group_id,
                    membership.member_type.value,
                    membership.member_id,
                    membership.source,
                    membership.provider_id.value if membership.provider_id else None,
                    _serialize_timestamp(membership.created_at),
                    _serialize_timestamp(membership.updated_at),
                ),
            )

    def list_group_memberships(
        self,
        *,
        member_id: str | None = None,
        group_id: str | None = None,
    ) -> list[GroupMembership]:
        """Return group memberships filtered by member or group."""
        if member_id is not None and group_id is not None:
            rows = self.connection.execute(
                """
                SELECT * FROM group_memberships
                WHERE member_id = ? AND group_id = ?
                ORDER BY group_id, member_type, member_id
                """,
                (member_id, group_id),
            ).fetchall()
        elif member_id is not None:
            rows = self.connection.execute(
                """
                SELECT * FROM group_memberships
                WHERE member_id = ?
                ORDER BY group_id, member_type
                """,
                (member_id,),
            ).fetchall()
        elif group_id is not None:
            rows = self.connection.execute(
                """
                SELECT * FROM group_memberships
                WHERE group_id = ?
                ORDER BY member_type, member_id
                """,
                (group_id,),
            ).fetchall()
        else:
            rows = self.connection.execute(
                """
                SELECT * FROM group_memberships
                ORDER BY group_id, member_type, member_id
                """
            ).fetchall()
        return [self._group_membership_from_row(row) for row in rows]

    def upsert_group_membership(self, membership: GroupMembership) -> None:
        """Create or update a single canonical group membership."""
        self.connection.execute(
            """
            INSERT INTO group_memberships (
                group_id,
                member_type,
                member_id,
                source,
                provider_id,
                created_at,
                updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(group_id, member_type, member_id, source) DO UPDATE SET
                provider_id = excluded.provider_id,
                updated_at = excluded.updated_at
            """,
            (
                membership.group_id,
                membership.member_type.value,
                membership.member_id,
                membership.source,
                membership.provider_id.value if membership.provider_id else None,
                _serialize_timestamp(membership.created_at),
                _serialize_timestamp(membership.updated_at),
            ),
        )

    def delete_group_membership(
        self,
        *,
        group_id: str,
        member_type: GroupMemberType,
        member_id: str,
        source: str,
        provider_id: ProviderId | None,
    ) -> None:
        """Delete a single canonical group membership."""
        if provider_id is None:
            self.connection.execute(
                """
                DELETE FROM group_memberships
                WHERE group_id = ? AND member_type = ? AND member_id = ? AND source = ? AND provider_id IS NULL
                """,
                (group_id, member_type.value, member_id, source),
            )
            return
        self.connection.execute(
            """
            DELETE FROM group_memberships
            WHERE group_id = ? AND member_type = ? AND member_id = ? AND source = ? AND provider_id = ?
            """,
            (group_id, member_type.value, member_id, source, provider_id.value),
        )

    def upsert_org_unit(self, org_unit: OrgUnitRecord) -> None:
        """Create or update an organizational unit."""
        self.connection.execute(
            """
            INSERT INTO org_units (
                org_unit_id,
                name,
                parent_org_unit_id,
                source,
                provider_id,
                external_id,
                created_at,
                updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(org_unit_id) DO UPDATE SET
                name = excluded.name,
                parent_org_unit_id = excluded.parent_org_unit_id,
                source = excluded.source,
                provider_id = excluded.provider_id,
                external_id = excluded.external_id,
                updated_at = excluded.updated_at
            """,
            (
                org_unit.org_unit_id,
                org_unit.name,
                org_unit.parent_org_unit_id,
                org_unit.source,
                org_unit.provider_id.value if org_unit.provider_id else None,
                org_unit.external_id,
                _serialize_timestamp(org_unit.created_at),
                _serialize_timestamp(org_unit.updated_at),
            ),
        )

    def get_org_unit(self, org_unit_id: str) -> OrgUnitRecord | None:
        """Return an org unit."""
        row = self.connection.execute(
            "SELECT * FROM org_units WHERE org_unit_id = ?",
            (org_unit_id,),
        ).fetchone()
        return self._org_unit_from_row(row) if row else None

    def find_org_unit_by_name(self, name: str) -> OrgUnitRecord | None:
        """Return an org unit by case-insensitive name."""
        row = self.connection.execute(
            "SELECT * FROM org_units WHERE lower(name) = lower(?)",
            (name,),
        ).fetchone()
        return self._org_unit_from_row(row) if row else None

    def list_org_units(self) -> list[OrgUnitRecord]:
        """Return all org units."""
        rows = self.connection.execute(
            "SELECT * FROM org_units ORDER BY org_unit_id"
        ).fetchall()
        return [self._org_unit_from_row(row) for row in rows]

    def upsert_resource(self, resource: ResourceRecord) -> None:
        """Create or update a canonical resource."""
        self.connection.execute(
            """
            INSERT INTO resources (
                resource_id,
                resource_type,
                display_name,
                app_id,
                external_resource_id,
                org_unit_id,
                created_at,
                updated_at,
                attributes_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(resource_id) DO UPDATE SET
                resource_type = excluded.resource_type,
                display_name = excluded.display_name,
                app_id = excluded.app_id,
                external_resource_id = excluded.external_resource_id,
                org_unit_id = excluded.org_unit_id,
                updated_at = excluded.updated_at,
                attributes_json = excluded.attributes_json
            """,
            (
                resource.resource_id,
                resource.resource_type,
                resource.display_name,
                resource.app_id,
                resource.external_resource_id,
                resource.org_unit_id,
                _serialize_timestamp(resource.created_at),
                _serialize_timestamp(resource.updated_at),
                _serialize_mapping(resource.attributes),
            ),
        )

    def get_resource(self, resource_id: str) -> ResourceRecord | None:
        """Return a canonical resource."""
        row = self.connection.execute(
            "SELECT * FROM resources WHERE resource_id = ?",
            (resource_id,),
        ).fetchone()
        return self._resource_from_row(row) if row else None

    def list_resources(self) -> list[ResourceRecord]:
        """Return all canonical resources."""
        rows = self.connection.execute(
            "SELECT * FROM resources ORDER BY resource_id"
        ).fetchall()
        return [self._resource_from_row(row) for row in rows]

    def replace_relationships_for_source(
        self,
        *,
        source: str,
        provider_id: ProviderId | None,
        relationships: list[RelationshipTuple],
    ) -> None:
        """Replace relationship tuples for a source."""
        if provider_id is None:
            self.connection.execute(
                "DELETE FROM relationship_tuples WHERE source = ? AND provider_id IS NULL",
                (source,),
            )
        else:
            self.connection.execute(
                "DELETE FROM relationship_tuples WHERE source = ? AND provider_id = ?",
                (source, provider_id.value),
            )
        for relationship in relationships:
            self.connection.execute(
                """
                INSERT INTO relationship_tuples (
                    subject_type,
                    subject_id,
                    relation,
                    object_type,
                    object_id,
                    source,
                    provider_id,
                    created_at,
                    updated_at,
                    attributes_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    relationship.subject_type.value,
                    relationship.subject_id,
                    relationship.relation,
                    relationship.object_type.value,
                    relationship.object_id,
                    relationship.source,
                    relationship.provider_id.value if relationship.provider_id else None,
                    _serialize_timestamp(relationship.created_at),
                    _serialize_timestamp(relationship.updated_at),
                    _serialize_mapping(relationship.attributes),
                ),
            )

    def list_relationships(
        self,
        *,
        subject_id: str | None = None,
        object_id: str | None = None,
    ) -> list[RelationshipTuple]:
        """Return relationship tuples."""
        if subject_id is not None and object_id is not None:
            rows = self.connection.execute(
                """
                SELECT * FROM relationship_tuples
                WHERE subject_id = ? AND object_id = ?
                ORDER BY relation, object_type, object_id
                """,
                (subject_id, object_id),
            ).fetchall()
        elif subject_id is not None:
            rows = self.connection.execute(
                """
                SELECT * FROM relationship_tuples
                WHERE subject_id = ?
                ORDER BY relation, object_type, object_id
                """,
                (subject_id,),
            ).fetchall()
        elif object_id is not None:
            rows = self.connection.execute(
                """
                SELECT * FROM relationship_tuples
                WHERE object_id = ?
                ORDER BY subject_type, subject_id, relation
                """,
                (object_id,),
            ).fetchall()
        else:
            rows = self.connection.execute(
                """
                SELECT * FROM relationship_tuples
                ORDER BY subject_type, subject_id, relation, object_type, object_id
                """
            ).fetchall()
        return [self._relationship_from_row(row) for row in rows]

    def upsert_sync_state(self, sync_state: SyncState) -> None:
        """Create or update provider sync status."""
        self.connection.execute(
            """
            INSERT INTO sync_states (
                provider_id,
                direction,
                status,
                last_started_at,
                last_completed_at,
                last_success_at,
                cursor,
                last_error,
                run_id,
                details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(provider_id, direction) DO UPDATE SET
                status = excluded.status,
                last_started_at = excluded.last_started_at,
                last_completed_at = excluded.last_completed_at,
                last_success_at = excluded.last_success_at,
                cursor = excluded.cursor,
                last_error = excluded.last_error,
                run_id = excluded.run_id,
                details_json = excluded.details_json
            """,
            (
                sync_state.provider_id.value,
                sync_state.direction.value,
                sync_state.status.value,
                _serialize_timestamp(sync_state.last_started_at),
                _serialize_timestamp(sync_state.last_completed_at),
                _serialize_timestamp(sync_state.last_success_at),
                sync_state.cursor,
                sync_state.last_error,
                sync_state.run_id,
                _serialize_mapping(sync_state.details),
            ),
        )

    def list_sync_states(self) -> list[SyncState]:
        """Return provider sync states."""
        rows = self.connection.execute(
            """
            SELECT * FROM sync_states
            ORDER BY provider_id, direction
            """
        ).fetchall()
        return [self._sync_state_from_row(row) for row in rows]

    def upsert_drift_record(self, record: DriftRecord) -> None:
        """Create or update a drift record."""
        self.connection.execute(
            """
            INSERT INTO drift_records (
                drift_id,
                provider_id,
                entity_type,
                entity_id,
                drift_kind,
                status,
                detected_at,
                updated_at,
                desired_state_json,
                observed_state_json,
                resolution_note
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(drift_id) DO UPDATE SET
                status = excluded.status,
                updated_at = excluded.updated_at,
                desired_state_json = excluded.desired_state_json,
                observed_state_json = excluded.observed_state_json,
                resolution_note = excluded.resolution_note
            """,
            (
                record.drift_id,
                record.provider_id.value,
                record.entity_type,
                record.entity_id,
                record.drift_kind,
                record.status.value,
                _serialize_timestamp(record.detected_at),
                _serialize_timestamp(record.updated_at),
                _serialize_mapping(record.desired_state),
                _serialize_mapping(record.observed_state),
                record.resolution_note,
            ),
        )

    def resolve_drift_records(
        self,
        *,
        provider_id: ProviderId,
        active_drift_ids: set[str],
        occurred_at: datetime,
    ) -> None:
        """Resolve open drift records no longer active."""
        rows = self.connection.execute(
            """
            SELECT drift_id FROM drift_records
            WHERE provider_id = ? AND status = ?
            """,
            (provider_id.value, DriftStatus.OPEN.value),
        ).fetchall()
        for row in rows:
            drift_id = str(row["drift_id"])
            if drift_id in active_drift_ids:
                continue
            self.connection.execute(
                """
                UPDATE drift_records
                SET status = ?, updated_at = ?, resolution_note = ?
                WHERE drift_id = ?
                """,
                (
                    DriftStatus.RESOLVED.value,
                    occurred_at.isoformat(),
                    "Resolved by reconciliation.",
                    drift_id,
                ),
            )

    def list_drift_records(
        self,
        *,
        entity_id: str | None = None,
    ) -> list[DriftRecord]:
        """Return drift records."""
        if entity_id is None:
            rows = self.connection.execute(
                """
                SELECT * FROM drift_records
                ORDER BY provider_id, entity_type, entity_id, drift_kind
                """
            ).fetchall()
        else:
            rows = self.connection.execute(
                """
                SELECT * FROM drift_records
                WHERE entity_id = ?
                ORDER BY provider_id, drift_kind
                """,
                (entity_id,),
            ).fetchall()
        return [self._drift_record_from_row(row) for row in rows]

    def upsert_projection_binding(self, binding: ProviderProjectionBinding) -> None:
        """Create or update provider projection binding state."""
        self.connection.execute(
            """
            INSERT INTO provider_projection_bindings (
                provider_id,
                user_id,
                target_type,
                target_id,
                binding_key,
                desired_hash,
                observed_hash,
                status,
                last_reconciled_at,
                last_correlation_id,
                metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(provider_id, user_id, target_type, target_id, binding_key) DO UPDATE SET
                desired_hash = excluded.desired_hash,
                observed_hash = excluded.observed_hash,
                status = excluded.status,
                last_reconciled_at = excluded.last_reconciled_at,
                last_correlation_id = excluded.last_correlation_id,
                metadata_json = excluded.metadata_json
            """,
            (
                binding.provider_id.value,
                binding.user_id,
                binding.target_type.value,
                binding.target_id,
                binding.binding_key,
                binding.desired_hash,
                binding.observed_hash,
                binding.status,
                _serialize_timestamp(binding.last_reconciled_at),
                binding.last_correlation_id,
                _serialize_mapping(binding.metadata),
            ),
        )

    def list_projection_bindings(
        self,
        *,
        user_id: str | None = None,
    ) -> list[ProviderProjectionBinding]:
        """Return projection bindings."""
        if user_id is None:
            rows = self.connection.execute(
                """
                SELECT * FROM provider_projection_bindings
                ORDER BY provider_id, user_id, target_type, target_id
                """
            ).fetchall()
        else:
            rows = self.connection.execute(
                """
                SELECT * FROM provider_projection_bindings
                WHERE user_id = ?
                ORDER BY provider_id, target_type, target_id
                """,
                (user_id,),
            ).fetchall()
        return [self._projection_binding_from_row(row) for row in rows]

    def create_provider_action(self, action: ProviderActionRecord) -> ProviderActionRecord:
        """Insert a provider action into the durable outbox."""
        cursor = self.connection.execute(
            """
            INSERT INTO provider_action_outbox (
                provider_id,
                action_type,
                idempotency_key,
                subject_id,
                correlation_id,
                status,
                attempt_count,
                payload_json,
                external_id,
                next_attempt_at,
                last_attempted_at,
                last_error,
                created_at,
                updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                action.provider_id.value,
                action.action_type.value,
                action.idempotency_key,
                action.subject_id,
                action.correlation_id,
                action.status.value,
                action.attempt_count,
                _serialize_mapping(action.payload),
                action.external_id,
                _serialize_timestamp(action.next_attempt_at),
                _serialize_timestamp(action.last_attempted_at),
                action.last_error,
                _serialize_timestamp(action.created_at),
                _serialize_timestamp(action.updated_at),
            ),
        )
        return ProviderActionRecord(
            action_id=int(cursor.lastrowid),
            provider_id=action.provider_id,
            action_type=action.action_type,
            idempotency_key=action.idempotency_key,
            subject_id=action.subject_id,
            correlation_id=action.correlation_id,
            status=action.status,
            attempt_count=action.attempt_count,
            payload=action.payload,
            external_id=action.external_id,
            next_attempt_at=action.next_attempt_at,
            last_attempted_at=action.last_attempted_at,
            last_error=action.last_error,
            created_at=action.created_at,
            updated_at=action.updated_at,
        )

    def update_provider_action(self, action: ProviderActionRecord) -> None:
        """Update an existing provider action in the outbox."""
        if action.action_id is None:
            raise ValueError("Provider action must have an action_id before update.")
        self.connection.execute(
            """
            UPDATE provider_action_outbox
            SET action_type = ?,
                subject_id = ?,
                correlation_id = ?,
                status = ?,
                attempt_count = ?,
                payload_json = ?,
                external_id = ?,
                next_attempt_at = ?,
                last_attempted_at = ?,
                last_error = ?,
                updated_at = ?
            WHERE action_id = ?
            """,
            (
                action.action_type.value,
                action.subject_id,
                action.correlation_id,
                action.status.value,
                action.attempt_count,
                _serialize_mapping(action.payload),
                action.external_id,
                _serialize_timestamp(action.next_attempt_at),
                _serialize_timestamp(action.last_attempted_at),
                action.last_error,
                _serialize_timestamp(action.updated_at),
                action.action_id,
            ),
        )

    def get_provider_action(
        self,
        *,
        provider_id: ProviderId,
        idempotency_key: str,
    ) -> ProviderActionRecord | None:
        """Return a queued provider action by provider and idempotency key."""
        row = self.connection.execute(
            """
            SELECT * FROM provider_action_outbox
            WHERE provider_id = ? AND idempotency_key = ?
            """,
            (provider_id.value, idempotency_key),
        ).fetchone()
        return self._provider_action_from_row(row) if row else None

    def list_provider_actions(
        self,
        *,
        provider_id: ProviderId | None = None,
        subject_id: str | None = None,
        statuses: tuple[ProviderActionStatus, ...] | None = None,
    ) -> list[ProviderActionRecord]:
        """Return provider actions filtered by provider, subject, and status."""
        query = "SELECT * FROM provider_action_outbox"
        conditions: list[str] = []
        parameters: list[object] = []
        if provider_id is not None:
            conditions.append("provider_id = ?")
            parameters.append(provider_id.value)
        if subject_id is not None:
            conditions.append("subject_id = ?")
            parameters.append(subject_id)
        if statuses:
            placeholders = ", ".join("?" for _ in statuses)
            conditions.append(f"status IN ({placeholders})")
            parameters.extend(status.value for status in statuses)
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY created_at, action_id"
        rows = self.connection.execute(query, tuple(parameters)).fetchall()
        return [self._provider_action_from_row(row) for row in rows]

    def provider_action_backlog_summary(self) -> list[dict[str, object]]:
        """Return queued provider action counts by provider and status."""
        rows = self.connection.execute(
            """
            SELECT provider_id, status, COUNT(*) AS action_count
            FROM provider_action_outbox
            GROUP BY provider_id, status
            ORDER BY provider_id, status
            """
        ).fetchall()
        return [
            {
                "provider": row["provider_id"],
                "status": row["status"],
                "action_count": row["action_count"],
            }
            for row in rows
        ]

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
        with self.transaction():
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
            email=row["email"],
            department=row["department"],
            role=row["role"],
            manager=row["manager"],
            status=UserStatus(row["status"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            terminated_at=_deserialize_timestamp(row["terminated_at"]),
        )

    @staticmethod
    def _external_identity_link_from_row(row: sqlite3.Row) -> ExternalIdentityLink:
        return ExternalIdentityLink(
            user_id=row["user_id"],
            provider_id=ProviderId(row["provider_id"]),
            external_id=row["external_id"],
            external_username=row["external_username"],
            email=row["email"],
            status=ExternalIdentityStatus(row["status"]),
            last_synced_at=_deserialize_timestamp(row["last_synced_at"]),
            last_profile_hash=row["last_profile_hash"],
            last_outbound_hash=row["last_outbound_hash"],
            metadata=_deserialize_mapping(row["metadata_json"]),
        )

    @staticmethod
    def _group_from_row(row: sqlite3.Row) -> GroupRecord:
        return GroupRecord(
            group_id=row["group_id"],
            name=row["name"],
            description=row["description"],
            source=row["source"],
            provider_id=ProviderId(row["provider_id"]) if row["provider_id"] else None,
            external_id=row["external_id"],
            org_unit_id=row["org_unit_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    @staticmethod
    def _group_membership_from_row(row: sqlite3.Row) -> GroupMembership:
        return GroupMembership(
            group_id=row["group_id"],
            member_type=GroupMemberType(row["member_type"]),
            member_id=row["member_id"],
            source=row["source"],
            provider_id=ProviderId(row["provider_id"]) if row["provider_id"] else None,
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    @staticmethod
    def _org_unit_from_row(row: sqlite3.Row) -> OrgUnitRecord:
        return OrgUnitRecord(
            org_unit_id=row["org_unit_id"],
            name=row["name"],
            parent_org_unit_id=row["parent_org_unit_id"],
            source=row["source"],
            provider_id=ProviderId(row["provider_id"]) if row["provider_id"] else None,
            external_id=row["external_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    @staticmethod
    def _resource_from_row(row: sqlite3.Row) -> ResourceRecord:
        return ResourceRecord(
            resource_id=row["resource_id"],
            resource_type=row["resource_type"],
            display_name=row["display_name"],
            app_id=row["app_id"],
            external_resource_id=row["external_resource_id"],
            org_unit_id=row["org_unit_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            attributes=_deserialize_mapping(row["attributes_json"]),
        )

    @staticmethod
    def _relationship_from_row(row: sqlite3.Row) -> RelationshipTuple:
        return RelationshipTuple(
            subject_type=PrincipalType(row["subject_type"]),
            subject_id=row["subject_id"],
            relation=row["relation"],
            object_type=PrincipalType(row["object_type"]),
            object_id=row["object_id"],
            source=row["source"],
            provider_id=ProviderId(row["provider_id"]) if row["provider_id"] else None,
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            attributes=_deserialize_mapping(row["attributes_json"]),
        )

    @staticmethod
    def _sync_state_from_row(row: sqlite3.Row) -> SyncState:
        return SyncState(
            provider_id=ProviderId(row["provider_id"]),
            direction=SyncDirection(row["direction"]),
            status=SyncRunStatus(row["status"]),
            last_started_at=_deserialize_timestamp(row["last_started_at"]),
            last_completed_at=_deserialize_timestamp(row["last_completed_at"]),
            last_success_at=_deserialize_timestamp(row["last_success_at"]),
            cursor=row["cursor"],
            last_error=row["last_error"],
            run_id=row["run_id"],
            details=_deserialize_mapping(row["details_json"]),
        )

    @staticmethod
    def _drift_record_from_row(row: sqlite3.Row) -> DriftRecord:
        return DriftRecord(
            drift_id=row["drift_id"],
            provider_id=ProviderId(row["provider_id"]),
            entity_type=row["entity_type"],
            entity_id=row["entity_id"],
            drift_kind=row["drift_kind"],
            status=DriftStatus(row["status"]),
            detected_at=datetime.fromisoformat(row["detected_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            desired_state=_deserialize_mapping(row["desired_state_json"]),
            observed_state=_deserialize_mapping(row["observed_state_json"]),
            resolution_note=row["resolution_note"],
        )

    @staticmethod
    def _projection_binding_from_row(row: sqlite3.Row) -> ProviderProjectionBinding:
        return ProviderProjectionBinding(
            provider_id=ProviderId(row["provider_id"]),
            user_id=row["user_id"],
            target_type=ProjectionTargetType(row["target_type"]),
            target_id=row["target_id"],
            binding_key=row["binding_key"],
            desired_hash=row["desired_hash"],
            observed_hash=row["observed_hash"],
            status=row["status"],
            last_reconciled_at=_deserialize_timestamp(row["last_reconciled_at"]),
            last_correlation_id=row["last_correlation_id"],
            metadata=_deserialize_mapping(row["metadata_json"]),
        )

    @staticmethod
    def _provider_action_from_row(row: sqlite3.Row) -> ProviderActionRecord:
        return ProviderActionRecord(
            action_id=row["action_id"],
            provider_id=ProviderId(row["provider_id"]),
            action_type=ProviderActionType(row["action_type"]),
            idempotency_key=row["idempotency_key"],
            subject_id=row["subject_id"],
            correlation_id=row["correlation_id"],
            status=ProviderActionStatus(row["status"]),
            attempt_count=row["attempt_count"],
            payload=_deserialize_mapping(row["payload_json"]),
            external_id=row["external_id"],
            next_attempt_at=_deserialize_timestamp(row["next_attempt_at"]),
            last_attempted_at=_deserialize_timestamp(row["last_attempted_at"]),
            last_error=row["last_error"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )


class MockSaasProvisioner:
    """Provision and revoke access in the local mock SaaS estate."""

    def __init__(self, store: SqliteStateStore) -> None:
        self.store = store

    def grant_access(self, grant: ProvisionedAccess) -> None:
        """Create or update an active access grant."""
        attributes_json = _serialize_mapping(grant.attributes)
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
            attributes=_deserialize_mapping(row["attributes_json"]),
        )
