"""CLI regression tests."""

from pathlib import Path

from identity_lifecycle_lab.cli import main


def test_cli_accepts_db_path_after_subcommand(tmp_path: Path):
    database_path = tmp_path / "cli.db"

    exit_code = main(["init-db", "--db-path", str(database_path)])

    assert exit_code == 0
    assert database_path.exists()

