"""Canonical IAM configuration loading."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from identity_lifecycle_lab.domain.exceptions import ConfigurationError
from identity_lifecycle_lab.domain.iam import (
    CONTROL_PLANE_SOURCE,
    ExternalGroupMembershipSnapshot,
    ExternalGroupSnapshot,
    ExternalUserSnapshot,
    FieldAuthorityRule,
    IamConfig,
    InboundGroupMapping,
    ProjectionRule,
    ProjectionSourceType,
    ProjectionTargetType,
    ProviderConfig,
    ProviderId,
    ProviderSeedData,
    RelationGrantRule,
)
from identity_lifecycle_lab.domain.models import PermissionGrant
from identity_lifecycle_lab.domain.rbac import require_mapping


DEFAULT_FIELD_AUTHORITY = {
    "name": FieldAuthorityRule(
        field_name="name",
        precedence=(ProviderId.OKTA.value, ProviderId.ENTRA.value, CONTROL_PLANE_SOURCE),
        writeback_providers=(ProviderId.OKTA,),
    ),
    "department": FieldAuthorityRule(
        field_name="department",
        precedence=(ProviderId.ENTRA.value, ProviderId.OKTA.value, CONTROL_PLANE_SOURCE),
        writeback_providers=(ProviderId.ENTRA,),
    ),
    "manager": FieldAuthorityRule(
        field_name="manager",
        precedence=(ProviderId.ENTRA.value, ProviderId.OKTA.value, CONTROL_PLANE_SOURCE),
        writeback_providers=(ProviderId.OKTA, ProviderId.ENTRA),
    ),
    "email": FieldAuthorityRule(
        field_name="email",
        precedence=(ProviderId.OKTA.value, ProviderId.ENTRA.value, CONTROL_PLANE_SOURCE),
        writeback_providers=(ProviderId.OKTA, ProviderId.ENTRA),
    ),
    "status": FieldAuthorityRule(
        field_name="status",
        precedence=(CONTROL_PLANE_SOURCE,),
        writeback_providers=(ProviderId.OKTA, ProviderId.ENTRA),
    ),
}


def load_iam_config(config_dir: Path) -> IamConfig:
    """Load canonical IAM configuration from iam.yaml when present."""
    config_path = config_dir / "iam.yaml"
    if not config_path.exists():
        return IamConfig(
            providers={},
            field_authority=DEFAULT_FIELD_AUTHORITY,
            projection_rules=(),
            inbound_group_mappings=(),
            relation_grants=(),
        )

    payload = _read_yaml(config_path)

    providers_root = require_mapping(payload.get("providers", {}), "providers")
    field_authority_root = require_mapping(payload.get("field_authority", {}), "field_authority")
    projection_root = payload.get("projection_rules", [])
    inbound_group_root = payload.get("inbound_group_mappings", [])
    relation_grants_root = payload.get("relation_grants", [])

    providers: dict[ProviderId, ProviderConfig] = {}
    for provider_name, raw_provider in providers_root.items():
        provider_id = _parse_provider_id(provider_name, f"providers.{provider_name}")
        mapping = require_mapping(raw_provider, f"providers.{provider_name}")
        providers[provider_id] = ProviderConfig(
            provider_id=provider_id,
            enabled=_optional_bool(mapping.get("enabled"), f"providers.{provider_name}.enabled", default=True),
            inbound_enabled=_optional_bool(
                mapping.get("inbound_enabled"),
                f"providers.{provider_name}.inbound_enabled",
                default=True,
            ),
            outbound_enabled=_optional_bool(
                mapping.get("outbound_enabled"),
                f"providers.{provider_name}.outbound_enabled",
                default=True,
            ),
            auto_create_users=_optional_bool(
                mapping.get("auto_create_users"),
                f"providers.{provider_name}.auto_create_users",
                default=False,
            ),
            seed_data=_parse_provider_seed_data(
                mapping.get("mock_data"),
                provider_id=provider_id,
                field_name=f"providers.{provider_name}.mock_data",
            ),
        )

    field_authority = dict(DEFAULT_FIELD_AUTHORITY)
    for field_name, raw_rule in field_authority_root.items():
        field_authority[field_name] = _parse_field_authority_rule(
            field_name=field_name,
            value=raw_rule,
            providers=providers,
        )

    projection_rules = tuple(
        _parse_projection_rule(
            item=item,
            index=index,
            providers=providers,
        )
        for index, item in enumerate(_require_list(projection_root, "projection_rules"))
    )
    inbound_group_mappings = tuple(
        _parse_inbound_group_mapping(item=item, index=index)
        for index, item in enumerate(_require_list(inbound_group_root, "inbound_group_mappings"))
    )
    relation_grants = tuple(
        _parse_relation_grant_rule(item=item, index=index)
        for index, item in enumerate(_require_list(relation_grants_root, "relation_grants"))
    )

    return IamConfig(
        providers=providers,
        field_authority=field_authority,
        projection_rules=projection_rules,
        inbound_group_mappings=inbound_group_mappings,
        relation_grants=relation_grants,
    )


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            loaded = yaml.safe_load(handle)
    except FileNotFoundError as exc:  # pragma: no cover - guarded by exists()
        raise ConfigurationError(f"Missing configuration file: {path}") from exc
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ConfigurationError(f"Configuration file '{path}' must contain a top-level mapping.")
    return loaded


def _parse_provider_seed_data(
    value: object,
    *,
    provider_id: ProviderId,
    field_name: str,
) -> ProviderSeedData:
    if value is None:
        return ProviderSeedData(users=(), groups=(), memberships=())
    mapping = require_mapping(value, field_name)
    users = tuple(
        _parse_external_user_snapshot(
            item=item,
            provider_id=provider_id,
            index=index,
            field_name=f"{field_name}.users",
        )
        for index, item in enumerate(_require_list(mapping.get("users", []), f"{field_name}.users"))
    )
    groups = tuple(
        _parse_external_group_snapshot(
            item=item,
            provider_id=provider_id,
            index=index,
            field_name=f"{field_name}.groups",
        )
        for index, item in enumerate(_require_list(mapping.get("groups", []), f"{field_name}.groups"))
    )
    memberships = tuple(
        _parse_external_membership_snapshot(
            item=item,
            provider_id=provider_id,
            index=index,
            field_name=f"{field_name}.memberships",
        )
        for index, item in enumerate(_require_list(mapping.get("memberships", []), f"{field_name}.memberships"))
    )
    return ProviderSeedData(users=users, groups=groups, memberships=memberships)


def _parse_external_user_snapshot(
    *,
    item: object,
    provider_id: ProviderId,
    index: int,
    field_name: str,
) -> ExternalUserSnapshot:
    mapping = require_mapping(item, f"{field_name}[{index}]")
    return ExternalUserSnapshot(
        provider_id=provider_id,
        external_id=_require_str(mapping.get("external_id"), f"{field_name}[{index}].external_id"),
        username=_require_str(mapping.get("username"), f"{field_name}[{index}].username"),
        email=_optional_str(mapping.get("email"), f"{field_name}[{index}].email"),
        display_name=_optional_str(mapping.get("display_name"), f"{field_name}[{index}].display_name"),
        department=_optional_str(mapping.get("department"), f"{field_name}[{index}].department"),
        manager_external_id=_optional_str(
            mapping.get("manager_external_id"),
            f"{field_name}[{index}].manager_external_id",
        ),
        status=_require_str(mapping.get("status", "active"), f"{field_name}[{index}].status"),
        org_unit_name=_optional_str(mapping.get("org_unit_name"), f"{field_name}[{index}].org_unit_name"),
        attributes=_parse_attributes(mapping.get("attributes"), f"{field_name}[{index}].attributes"),
    )


def _parse_external_group_snapshot(
    *,
    item: object,
    provider_id: ProviderId,
    index: int,
    field_name: str,
) -> ExternalGroupSnapshot:
    mapping = require_mapping(item, f"{field_name}[{index}]")
    return ExternalGroupSnapshot(
        provider_id=provider_id,
        external_id=_require_str(mapping.get("external_id"), f"{field_name}[{index}].external_id"),
        display_name=_require_str(mapping.get("display_name"), f"{field_name}[{index}].display_name"),
        description=_optional_str(mapping.get("description"), f"{field_name}[{index}].description"),
    )


def _parse_external_membership_snapshot(
    *,
    item: object,
    provider_id: ProviderId,
    index: int,
    field_name: str,
) -> ExternalGroupMembershipSnapshot:
    mapping = require_mapping(item, f"{field_name}[{index}]")
    return ExternalGroupMembershipSnapshot(
        provider_id=provider_id,
        group_external_id=_require_str(
            mapping.get("group_external_id"),
            f"{field_name}[{index}].group_external_id",
        ),
        member_external_id=_require_str(
            mapping.get("member_external_id"),
            f"{field_name}[{index}].member_external_id",
        ),
    )


def _parse_field_authority_rule(
    *,
    field_name: str,
    value: object,
    providers: dict[ProviderId, ProviderConfig],
) -> FieldAuthorityRule:
    mapping = require_mapping(value, f"field_authority.{field_name}")
    precedence = tuple(
        _require_str(item, f"field_authority.{field_name}.precedence[{index}]")
        for index, item in enumerate(
            _require_list(mapping.get("precedence"), f"field_authority.{field_name}.precedence")
        )
    )
    if not precedence:
        raise ConfigurationError(f"field_authority.{field_name}.precedence must not be empty.")
    for source in precedence:
        if source != CONTROL_PLANE_SOURCE and source not in {provider.value for provider in providers}:
            raise ConfigurationError(
                f"field_authority.{field_name}.precedence includes unsupported source '{source}'."
            )

    writeback_raw = _require_list(
        mapping.get("writeback_providers", []),
        f"field_authority.{field_name}.writeback_providers",
    )
    writeback_providers = tuple(
        _parse_provider_id(item, f"field_authority.{field_name}.writeback_providers[{index}]")
        for index, item in enumerate(writeback_raw)
    )
    return FieldAuthorityRule(
        field_name=field_name,
        precedence=precedence,
        writeback_providers=writeback_providers,
    )


def _parse_projection_rule(
    *,
    item: object,
    index: int,
    providers: dict[ProviderId, ProviderConfig],
) -> ProjectionRule:
    mapping = require_mapping(item, f"projection_rules[{index}]")
    provider_id = _parse_provider_id(mapping.get("provider"), f"projection_rules[{index}].provider")
    if provider_id not in providers:
        raise ConfigurationError(
            f"projection_rules[{index}].provider references undefined provider '{provider_id.value}'."
        )
    source_type = ProjectionSourceType(
        _require_str(mapping.get("source_type"), f"projection_rules[{index}].source_type")
    )
    target_type = ProjectionTargetType(
        _require_str(mapping.get("target_type"), f"projection_rules[{index}].target_type")
    )
    permission_grant = None
    role_id = None
    canonical_group_id = None
    if source_type == ProjectionSourceType.PERMISSION:
        permission_grant = _parse_permission_grant_mapping(
            require_mapping(
                mapping.get("permission_grant"),
                f"projection_rules[{index}].permission_grant",
            ),
            field_name=f"projection_rules[{index}].permission_grant",
        )
    elif source_type == ProjectionSourceType.ROLE:
        role_id = _require_str(mapping.get("role"), f"projection_rules[{index}].role")
    else:
        canonical_group_id = _require_str(
            mapping.get("canonical_group_id"),
            f"projection_rules[{index}].canonical_group_id",
        )
    return ProjectionRule(
        rule_id=_require_str(mapping.get("rule_id"), f"projection_rules[{index}].rule_id"),
        provider_id=provider_id,
        source_type=source_type,
        target_type=target_type,
        target_id=_require_str(mapping.get("target_id"), f"projection_rules[{index}].target_id"),
        role_id=role_id,
        canonical_group_id=canonical_group_id,
        permission_grant=permission_grant,
    )


def _parse_inbound_group_mapping(*, item: object, index: int) -> InboundGroupMapping:
    mapping = require_mapping(item, f"inbound_group_mappings[{index}]")
    return InboundGroupMapping(
        provider_id=_parse_provider_id(
            mapping.get("provider"),
            f"inbound_group_mappings[{index}].provider",
        ),
        external_group_id=_require_str(
            mapping.get("external_group_id"),
            f"inbound_group_mappings[{index}].external_group_id",
        ),
        canonical_group_id=_require_str(
            mapping.get("canonical_group_id"),
            f"inbound_group_mappings[{index}].canonical_group_id",
        ),
        display_name=_require_str(
            mapping.get("display_name"),
            f"inbound_group_mappings[{index}].display_name",
        ),
        description=_optional_str(
            mapping.get("description"),
            f"inbound_group_mappings[{index}].description",
        ),
    )


def _parse_relation_grant_rule(*, item: object, index: int) -> RelationGrantRule:
    mapping = require_mapping(item, f"relation_grants[{index}]")
    return RelationGrantRule(
        relation=_require_str(mapping.get("relation"), f"relation_grants[{index}].relation"),
        app_id=_require_str(mapping.get("app"), f"relation_grants[{index}].app"),
        permission=_require_str(mapping.get("permission"), f"relation_grants[{index}].permission"),
        resource_type=_require_str(
            mapping.get("resource_type"),
            f"relation_grants[{index}].resource_type",
        ),
        expand_org_unit_resources=_optional_bool(
            mapping.get("expand_org_unit_resources"),
            f"relation_grants[{index}].expand_org_unit_resources",
            default=False,
        ),
        expanded_permission=_optional_str(
            mapping.get("expanded_permission"),
            f"relation_grants[{index}].expanded_permission",
        ),
    )


def _parse_permission_grant_mapping(mapping: dict[str, object], *, field_name: str) -> PermissionGrant:
    app_id = _require_str(mapping.get("app"), f"{field_name}.app")
    resource_type = _optional_str(mapping.get("resource_type"), f"{field_name}.resource_type")
    resource_id = _optional_str(mapping.get("resource_id"), f"{field_name}.resource_id")
    if (resource_type is None) != (resource_id is None):
        raise ConfigurationError(f"{field_name} must set resource_type and resource_id together.")
    permission = _require_str(mapping.get("permission"), f"{field_name}.permission")
    return PermissionGrant(
        app_id=app_id,
        resource_type=resource_type,
        resource_id=resource_id,
        permission=permission,
        attributes=_parse_attributes(mapping.get("attributes"), f"{field_name}.attributes"),
    )


def _parse_attributes(value: object, field_name: str) -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    mapping = require_mapping(value, field_name)
    return tuple(
        sorted(
            (
                _require_str(key, f"{field_name}.<key>"),
                _require_str(raw_value, f"{field_name}.{key}"),
            )
            for key, raw_value in mapping.items()
        )
    )


def _parse_provider_id(value: object, field_name: str) -> ProviderId:
    raw_value = _require_str(value, field_name)
    try:
        return ProviderId(raw_value)
    except ValueError as exc:
        raise ConfigurationError(f"Unsupported provider '{raw_value}' in '{field_name}'.") from exc


def _require_list(value: object, field_name: str) -> list[object]:
    if not isinstance(value, list):
        raise ConfigurationError(f"Expected '{field_name}' to be a list.")
    return value


def _require_str(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigurationError(f"Expected '{field_name}' to be a non-empty string.")
    return value.strip()


def _optional_str(value: object, field_name: str) -> str | None:
    if value is None:
        return None
    return _require_str(value, field_name)


def _optional_bool(value: object, field_name: str, *, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ConfigurationError(f"Expected '{field_name}' to be a boolean.")
    return value
