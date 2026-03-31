"""CLI regression tests."""

from pathlib import Path

from identity_lifecycle_lab.cli import main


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
