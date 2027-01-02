from __future__ import annotations

from pathlib import Path

import pytest

from descartes.domain.exceptions import ConfigurationError
from descartes.infrastructure.operator_auth_loader import load_local_operator_auth_config


def _write_operator_auth(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")


def test_load_local_operator_auth_config_reads_valid_accounts(tmp_path: Path) -> None:
    _write_operator_auth(
        tmp_path / "operator_auth.yaml",
        """
config_version: 1
realm: Test Realm
users:
  - username: reader
    password_hash: hash-reader
    roles:
      - reader
  - username: operator
    password_hash: hash-operator
    roles:
      - reader
      - operator
""".strip(),
    )

    config = load_local_operator_auth_config(tmp_path)

    assert config.realm == "Test Realm"
    assert [user.username for user in config.users] == ["reader", "operator"]
    assert config.users[0].roles == ("reader",)
    assert config.users[1].roles == ("reader", "operator")


def test_load_local_operator_auth_config_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="Missing operator auth configuration file"):
        load_local_operator_auth_config(tmp_path)


def test_load_local_operator_auth_config_rejects_invalid_role(tmp_path: Path) -> None:
    _write_operator_auth(
        tmp_path / "operator_auth.yaml",
        """
config_version: 1
realm: Test Realm
users:
  - username: reviewer
    password_hash: hash-reviewer
    roles:
      - admin
""".strip(),
    )

    with pytest.raises(ConfigurationError, match="may only include 'reader', 'operator' and 'employee'"):
        load_local_operator_auth_config(tmp_path)


def test_load_local_operator_auth_config_rejects_missing_config_version(tmp_path: Path) -> None:
    _write_operator_auth(
        tmp_path / "operator_auth.yaml",
        """
realm: Test Realm
users:
  - username: reader
    password_hash: hash-reader
    roles:
      - reader
""".strip(),
    )

    with pytest.raises(ConfigurationError, match="must define integer config_version 1"):
        load_local_operator_auth_config(tmp_path)


def test_load_local_operator_auth_config_rejects_unsupported_config_version(tmp_path: Path) -> None:
    _write_operator_auth(
        tmp_path / "operator_auth.yaml",
        """
config_version: 2
realm: Test Realm
users:
  - username: reader
    password_hash: hash-reader
    roles:
      - reader
""".strip(),
    )

    with pytest.raises(ConfigurationError, match="unsupported config_version 2"):
        load_local_operator_auth_config(tmp_path)
