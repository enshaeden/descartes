"""Shared config-version validation for local YAML files."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from descartes.domain.exceptions import ConfigurationError


RBAC_CONFIG_VERSION = 1
IAM_CONFIG_VERSION = 1
OPERATOR_AUTH_CONFIG_VERSION = 1


def read_versioned_yaml(
    path: Path,
    *,
    expected_version: int,
    missing_ok: bool = False,
    missing_message: str | None = None,
) -> dict[str, Any]:
    """Load a top-level YAML mapping and require a supported config_version."""
    try:
        with path.open("r", encoding="utf-8") as handle:
            loaded = yaml.safe_load(handle)
    except FileNotFoundError as exc:
        if missing_ok:
            return {}
        raise ConfigurationError(missing_message or f"Missing configuration file: {path}") from exc
    if loaded is None:
        loaded = {}
    if not isinstance(loaded, dict):
        raise ConfigurationError(f"Configuration file '{path}' must contain a top-level mapping.")

    raw_version = loaded.get("config_version")
    if not isinstance(raw_version, int):
        raise ConfigurationError(
            f"Configuration file '{path}' must define integer config_version {expected_version}."
        )
    if raw_version != expected_version:
        raise ConfigurationError(
            f"Configuration file '{path}' uses unsupported config_version {raw_version}; "
            f"expected {expected_version}."
        )
    return loaded
