"""SQLite store schema migration tests."""

import sqlite3

import pytest

from descartes.bootstrap import build_service, migrate_database
from descartes.domain.exceptions import ConfigurationError
from descartes.domain.iam import ProviderId
from descartes.infrastructure.schema import LATEST_SCHEMA_VERSION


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

    with pytest.raises(ConfigurationError, match="Run `descartes init-db --db-path"):
        build_service(config_dir=config_dir, database_path=database_path)

    migration_result = migrate_database(database_path=database_path)
    service = build_service(config_dir=config_dir, database_path=database_path)
    state = service.get_user_state("u7001")
    columns = {
        row["name"] for row in service.store.connection.execute("PRAGMA table_info(provisioned_access)").fetchall()
    }

    assert migration_result.previous_version == 0
    assert migration_result.current_version == LATEST_SCHEMA_VERSION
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
        "worker_states",
        "drift_records",
        "provider_projection_bindings",
        "provider_action_outbox",
        "schema_migrations",
    }.issubset(tables)
    assert service.store.schema_status().current_version == LATEST_SCHEMA_VERSION


def test_store_lookup_methods_return_provider_actions_and_drift_records(config_dir, database_path):
    service = build_service(config_dir=config_dir, database_path=database_path)
    service.create_user(
        user_id="u7002",
        name="Lookup User",
        email="lookup.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    okta_connector = service.connectors[ProviderId.OKTA]
    okta_connector.reconcile_group_memberships(
        group_external_id="okta-g-role-iam-analyst",
        desired_member_external_ids=set(),
        correlation_id="tamper",
    )
    service.sync_provider(provider_id="okta", direction="inbound", actor="test.sync")

    actions = service.store.list_provider_actions(provider_id=ProviderId.OKTA, subject_id="u7002")
    drift_records = [
        service.store.get_drift_record(drift["drift_id"])
        for drift in service.get_user_state("u7002")["drift_records"]
    ]

    assert actions
    assert service.store.get_provider_action_by_id(actions[0].action_id) == actions[0]
    assert drift_records
    assert drift_records[0] is not None


def test_runtime_compatibility_rejects_future_schema_version(config_dir, database_path):
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute(
        """
        CREATE TABLE schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        INSERT INTO schema_migrations (version, name, applied_at)
        VALUES (?, ?, ?)
        """,
        (LATEST_SCHEMA_VERSION + 1, "future_schema", "2026-04-04T00:00:00+00:00"),
    )
    connection.commit()
    connection.close()

    with pytest.raises(ConfigurationError, match="newer than this Descartes build supports"):
        build_service(config_dir=config_dir, database_path=database_path)
