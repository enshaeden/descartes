"""Local operator auth configuration loading."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from descartes.domain.exceptions import ConfigurationError
from descartes.interfaces.auth import LocalOperatorAccount, LocalOperatorAuthConfig


def load_local_operator_auth_config(config_dir: Path) -> LocalOperatorAuthConfig:
    """Load local Basic auth users from operator_auth.yaml."""
    config_path = config_dir / "operator_auth.yaml"
    try:
        with config_path.open("r", encoding="utf-8") as handle:
            loaded = yaml.safe_load(handle)
    except FileNotFoundError as exc:
        raise ConfigurationError(f"Missing operator auth configuration file: {config_path}") from exc
    if not isinstance(loaded, dict):
        raise ConfigurationError(f"Configuration file '{config_path}' must contain a top-level mapping.")

    realm = _require_string(loaded.get("realm", "Descartes"))
    raw_users = loaded.get("users")
    if not isinstance(raw_users, list) or not raw_users:
        raise ConfigurationError("operator_auth.yaml must define at least one user.")

    users: list[LocalOperatorAccount] = []
    for index, raw_user in enumerate(raw_users):
        if not isinstance(raw_user, dict):
            raise ConfigurationError(f"operator_auth.yaml users[{index}] must be a mapping.")
        username = _require_string(raw_user.get("username"))
        password_hash = _require_string(raw_user.get("password_hash"))
        raw_roles = raw_user.get("roles")
        if not isinstance(raw_roles, list) or not raw_roles:
            raise ConfigurationError(f"operator_auth.yaml users[{index}].roles must be a non-empty list.")
        roles = tuple(_require_string(role) for role in raw_roles)
        if any(role not in {"reader", "operator"} for role in roles):
            raise ConfigurationError(
                f"operator_auth.yaml users[{index}].roles may only include 'reader' and 'operator'."
            )
        users.append(
            LocalOperatorAccount(
                username=username,
                password_hash=password_hash,
                roles=roles,
            )
        )
    return LocalOperatorAuthConfig(realm=realm, users=tuple(users))


def _require_string(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigurationError("Expected a non-empty string value in operator auth configuration.")
    return value.strip()
