"""YAML configuration loading."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from identity_lifecycle_lab.domain.exceptions import ConfigurationError
from identity_lifecycle_lab.domain.models import PermissionGrant
from identity_lifecycle_lab.domain.rbac import (
    ApplicationDefinition,
    BreakGlassPolicy,
    PermissionModel,
    RbacCatalog,
    RoleDefinition,
    ScopedResourceDefinition,
    require_mapping,
)


def load_catalog(config_dir: Path) -> RbacCatalog:
    """Load the application, role, and policy YAML files into a catalog."""
    applications_payload = _read_yaml(config_dir / "apps.yaml")
    roles_payload = _read_yaml(config_dir / "roles.yaml")
    policies_payload = _read_yaml(config_dir / "policies.yaml")

    applications_root = require_mapping(applications_payload.get("applications"), "applications")
    roles_root = require_mapping(roles_payload.get("roles"), "roles")
    break_glass_root = require_mapping(policies_payload.get("break_glass"), "break_glass")

    applications: dict[str, ApplicationDefinition] = {}
    for app_id, raw_application in applications_root.items():
        app_mapping = require_mapping(raw_application, f"applications.{app_id}")
        display_name = _require_str(app_mapping.get("display_name"), f"applications.{app_id}.display_name")
        permission_model = _parse_permission_model(app_mapping, field_name=f"applications.{app_id}")
        applications[app_id] = ApplicationDefinition(
            app_id=app_id,
            display_name=display_name,
            permission_model=permission_model,
        )

    roles: dict[str, RoleDefinition] = {}
    for role_id, raw_role in roles_root.items():
        role_mapping = require_mapping(raw_role, f"roles.{role_id}")
        description = _require_str(role_mapping.get("description"), f"roles.{role_id}.description")
        baseline_access = _parse_permission_grants(
            role_mapping.get("baseline_access"),
            field_name=f"roles.{role_id}.baseline_access",
        )
        roles[role_id] = RoleDefinition(
            role_id=role_id,
            description=description,
            baseline_access=frozenset(baseline_access),
        )

    max_duration = break_glass_root.get("max_duration_hours")
    if not isinstance(max_duration, int) or max_duration <= 0:
        raise ConfigurationError("break_glass.max_duration_hours must be a positive integer.")

    allowed_permissions = frozenset(
        _parse_permission_grants(
            break_glass_root.get("allowed_permissions", break_glass_root.get("allowed_entitlements")),
            field_name="break_glass.allowed_permissions",
        )
    )

    catalog = RbacCatalog(
        applications=applications,
        roles=roles,
        break_glass_policy=BreakGlassPolicy(
            max_duration_hours=max_duration,
            allowed_permissions=allowed_permissions,
        ),
    )

    for role in catalog.roles.values():
        for grant in role.baseline_access:
            catalog.validate_permission_grant(grant)

    for grant in catalog.break_glass_policy.allowed_permissions:
        catalog.validate_permission_grant(grant)

    return catalog


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            loaded = yaml.safe_load(handle)
    except FileNotFoundError as exc:
        raise ConfigurationError(f"Missing configuration file: {path}") from exc
    if not isinstance(loaded, dict):
        raise ConfigurationError(f"Configuration file '{path}' must contain a top-level mapping.")
    return loaded


def _parse_permission_model(app_mapping: dict[str, object], *, field_name: str) -> PermissionModel:
    raw_model = app_mapping.get("permission_model")
    model_mapping = require_mapping(raw_model, f"{field_name}.permission_model") if raw_model is not None else {}

    raw_legacy = (
        model_mapping.get("legacy_entitlements")
        if model_mapping
        else app_mapping.get("legacy_entitlements", app_mapping.get("supported_entitlements"))
    )
    raw_scoped = (
        model_mapping.get("scoped_resources")
        if model_mapping
        else app_mapping.get("scoped_resources")
    )

    legacy_entitlements = frozenset(
        _require_string_list(raw_legacy, f"{field_name}.permission_model.legacy_entitlements")
    ) if raw_legacy is not None else frozenset()
    scoped_resources = _parse_scoped_resources(
        raw_scoped,
        field_name=f"{field_name}.permission_model.scoped_resources",
    )

    permission_model = PermissionModel(
        legacy_entitlements=legacy_entitlements,
        scoped_resources=scoped_resources,
    )
    if not permission_model.has_definitions():
        raise ConfigurationError(
            f"Application '{field_name}' must define legacy_entitlements, scoped_resources, or both."
        )
    return permission_model


def _parse_scoped_resources(
    value: object,
    *,
    field_name: str,
) -> dict[str, ScopedResourceDefinition]:
    if value is None:
        return {}
    root = require_mapping(value, field_name)
    resource_types: dict[str, ScopedResourceDefinition] = {}
    for resource_type, raw_definition in root.items():
        definition = require_mapping(raw_definition, f"{field_name}.{resource_type}")
        permissions = _require_string_list(
            definition.get("permissions"),
            f"{field_name}.{resource_type}.permissions",
        )
        resource_types[resource_type] = ScopedResourceDefinition(
            resource_type=resource_type,
            permissions=frozenset(permissions),
            resource_id_pattern=_optional_str(
                definition.get("resource_id_pattern"),
                f"{field_name}.{resource_type}.resource_id_pattern",
            ),
            resource_id_description=_optional_str(
                definition.get("resource_id_description"),
                f"{field_name}.{resource_type}.resource_id_description",
            ),
        )
    return resource_types


def _parse_permission_grants(value: object, *, field_name: str) -> list[PermissionGrant]:
    if not isinstance(value, list):
        raise ConfigurationError(f"Expected '{field_name}' to be a list.")
    grants: list[PermissionGrant] = []
    for index, item in enumerate(value):
        item_mapping = require_mapping(item, f"{field_name}[{index}]")
        app_id = _require_str(item_mapping.get("app"), f"{field_name}[{index}].app")
        resource_type = _optional_str(
            item_mapping.get("resource_type"),
            f"{field_name}[{index}].resource_type",
        )
        resource_id = _optional_str(
            item_mapping.get("resource_id"),
            f"{field_name}[{index}].resource_id",
        )
        if (resource_type is None) != (resource_id is None):
            raise ConfigurationError(
                f"{field_name}[{index}] must set resource_type and resource_id together."
            )

        raw_permission = item_mapping.get("permission")
        raw_entitlement = item_mapping.get("entitlement")
        permission = _resolve_permission_name(
            permission=raw_permission,
            entitlement=raw_entitlement,
            field_name=f"{field_name}[{index}]",
        )
        grants.append(
            PermissionGrant(
                app_id=app_id,
                resource_type=resource_type,
                resource_id=resource_id,
                permission=permission,
                attributes=_parse_attributes(
                    item_mapping.get("attributes"),
                    field_name=f"{field_name}[{index}].attributes",
                ),
            )
        )
    return grants


def _parse_attributes(value: object, *, field_name: str) -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    mapping = require_mapping(value, field_name)
    attributes: list[tuple[str, str]] = []
    for key, raw_value in mapping.items():
        if not isinstance(key, str) or not key.strip():
            raise ConfigurationError(f"Expected '{field_name}' keys to be non-empty strings.")
        if not isinstance(raw_value, str) or not raw_value.strip():
            raise ConfigurationError(
                f"Expected '{field_name}.{key}' to be a non-empty string."
            )
        attributes.append((key.strip(), raw_value.strip()))
    return tuple(sorted(attributes))


def _resolve_permission_name(*, permission: object, entitlement: object, field_name: str) -> str:
    if permission is not None:
        permission_value = _require_str(permission, f"{field_name}.permission")
        if entitlement is not None:
            entitlement_value = _require_str(entitlement, f"{field_name}.entitlement")
            if permission_value != entitlement_value:
                raise ConfigurationError(
                    f"{field_name}.permission and {field_name}.entitlement must match when both are set."
                )
        return permission_value
    if entitlement is not None:
        return _require_str(entitlement, f"{field_name}.entitlement")
    raise ConfigurationError(f"Expected '{field_name}' to define permission or entitlement.")


def _require_str(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigurationError(f"Expected '{field_name}' to be a non-empty string.")
    return value.strip()


def _optional_str(value: object, field_name: str) -> str | None:
    if value is None:
        return None
    return _require_str(value, field_name)


def _require_string_list(value: object, field_name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise ConfigurationError(f"Expected '{field_name}' to be a list of non-empty strings.")
    return [item.strip() for item in value]
