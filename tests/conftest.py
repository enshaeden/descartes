"""Shared pytest fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from identity_lifecycle_lab.bootstrap import build_service


@pytest.fixture
def project_root() -> Path:
    return Path(__file__).resolve().parents[1]


@pytest.fixture
def config_dir(project_root: Path) -> Path:
    return project_root / "config"


@pytest.fixture
def database_path(tmp_path: Path) -> Path:
    return tmp_path / "lab.db"


@pytest.fixture
def service(config_dir: Path, database_path: Path):
    return build_service(config_dir=config_dir, database_path=database_path)

