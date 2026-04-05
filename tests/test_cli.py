"""CLI regression tests."""

import argparse
import sqlite3
from pathlib import Path

from descartes.cli import build_parser, main
from descartes.web import build_parser as build_web_parser


def test_cli_accepts_db_path_after_subcommand(tmp_path: Path):
    database_path = tmp_path / "cli.db"

    exit_code = main(["init-db", "--db-path", str(database_path)])

    assert exit_code == 0
    assert database_path.exists()


def test_cli_supports_sync_status_and_provider_sync(tmp_path: Path):
    database_path = tmp_path / "cli-sync.db"

    assert main(["init-db", "--db-path", str(database_path)]) == 0
    assert main(["show-sync-status", "--db-path", str(database_path)]) == 0
    assert main(
        ["sync-provider", "--provider", "okta", "--direction", "inbound", "--db-path", str(database_path)]
    ) == 0


def test_cli_requires_explicit_migration_for_existing_legacy_database(tmp_path: Path):
    database_path = tmp_path / "legacy-cli.db"
    connection = sqlite3.connect(database_path)
    connection.execute(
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
        )
        """
    )
    connection.commit()
    connection.close()

    assert main(["show-sync-status", "--db-path", str(database_path)]) == 1
    assert main(["init-db", "--db-path", str(database_path)]) == 0
    assert main(["show-sync-status", "--db-path", str(database_path)]) == 0


def test_cli_help_describes_current_config_directory_contents():
    parser = build_parser()
    help_text = parser.format_help()

    for expected_fragment in (
        "apps.yaml",
        "roles.yaml",
        "policies.yaml",
        "optional iam.yaml",
        "operator_auth.yaml",
    ):
        assert expected_fragment in help_text

    subparsers = next(
        action for action in parser._actions if isinstance(action, argparse._SubParsersAction)
    )
    grant_help_text = subparsers.choices["grant-break-glass"].format_help()

    for expected_fragment in (
        "apps.yaml",
        "roles.yaml",
        "policies.yaml",
        "optional iam.yaml",
        "operator_auth.yaml",
    ):
        assert expected_fragment in grant_help_text


def test_web_help_describes_current_runtime_flags():
    help_text = build_web_parser().format_help()

    for expected_fragment in (
        "apps.yaml",
        "roles.yaml",
        "policies.yaml",
        "optional iam.yaml",
        "operator_auth.yaml",
    ):
        assert expected_fragment in help_text
    assert "Host interface to bind the Flask server." in help_text
    assert "TCP port for the Flask server." in help_text
