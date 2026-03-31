"""SQLite store schema migration tests."""

import sqlite3

from identity_lifecycle_lab.bootstrap import build_service


def test_schema_migration_preserves_legacy_flat_grants(config_dir, database_path):
    connection = sqlite3.connect(database_path)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(
        """
        CREATE TABLE users (
            user_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            department TEXT NOT NULL,
            role TEXT NOT NULL,
            manager TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            terminated_at TEXT
        );

        CREATE TABLE provisioned_access (
            user_id TEXT NOT NULL,
            app_id TEXT NOT NULL,
            entitlement TEXT NOT NULL,
            source TEXT NOT NULL,
            granted_at TEXT NOT NULL,
            expires_at TEXT,
            granted_by TEXT,
            reason TEXT,
            PRIMARY KEY (user_id, app_id, entitlement, source),
            FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );
        """
    )
    connection.execute(
        """
        INSERT INTO users (
            user_id, name, department, role, manager, status, created_at, updated_at, terminated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "u7001",
            "Legacy User",
            "Identity",
            "iam_analyst",
            "Taylor Morgan",
            "active",
            "2026-03-31T00:00:00+00:00",
            "2026-03-31T00:00:00+00:00",
            None,
        ),
    )
    connection.execute(
        """
        INSERT INTO provisioned_access (
            user_id, app_id, entitlement, source, granted_at, expires_at, granted_by, reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "u7001",
            "okta",
            "app_admin",
            "role",
            "2026-03-31T00:00:00+00:00",
            None,
            "system",
            "role:iam_analyst",
        ),
    )
    connection.commit()
    connection.close()

    service = build_service(config_dir=config_dir, database_path=database_path)
    state = service.get_user_state("u7001")
    columns = {
        row["name"] for row in service.store.connection.execute("PRAGMA table_info(provisioned_access)").fetchall()
    }

    assert "permission" in columns
    assert "entitlement" not in columns
    assert state["active_grants"] == [
        {
            "app": "okta",
            "resource_type": None,
            "resource_id": None,
            "permission": "app_admin",
            "source": "role",
            "granted_at": "2026-03-31T00:00:00+00:00",
            "expires_at": None,
            "granted_by": "system",
            "reason": "role:iam_analyst",
        }
    ]


def test_schema_initialization_adds_canonical_iam_tables(config_dir, database_path):
    service = build_service(config_dir=config_dir, database_path=database_path)
    tables = {
        row["name"]
        for row in service.store.connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }

    assert {
        "external_identity_links",
        "user_field_sources",
        "groups",
        "group_memberships",
        "org_units",
        "resources",
        "relationship_tuples",
        "sync_states",
        "drift_records",
        "provider_projection_bindings",
        "provider_action_outbox",
    }.issubset(tables)
