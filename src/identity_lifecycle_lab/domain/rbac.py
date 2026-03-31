"""RBAC catalog and validation logic."""

from __future__ import annotations

import re
from dataclasses import dataclass

from identity_lifecycle_lab.domain.exceptions import ConfigurationError, DomainValidationError
from identity_lifecycle_lab.domain.models import PermissionGrant


@dataclass(frozen=True)
class ScopedResourceDefinition:
    """Scoped permission schema for a single resource type."""

    resource_type: str
    permissions: frozenset[str]
    resource_id_pattern: str | None = None
    resource_id_description: str | None = None

    def validate(self, grant: PermissionGrant, *, app_id: str) -> None:
        """Raise when a scoped grant does not match this resource schema."""
        if grant.resource_id is None:
            raise DomainValidationError(
                f"Permission '{grant.permission}' for application '{app_id}' requires a resource_id."
            )
        if grant.permission not in self.permissions:
            raise DomainValidationError(
                f"Permission '{grant.permission}' is not valid for "
                f"application '{app_id}' resource type '{self.resource_type}'."
            )
        if self.resource_id_pattern and re.fullmatch(self.resource_id_pattern, grant.resource_id) is None:
            detail = (
                f" Expected format: {self.resource_id_description}."
                if self.resource_id_description
                else ""
            )
            raise DomainValidationError(
                f"Resource identifier '{grant.resource_id}' is not valid for "
                f"application '{app_id}' resource type '{self.resource_type}'.{detail}"
            )


@dataclass(frozen=True)
class PermissionModel:
    """Configured permission schema for an application."""

    legacy_entitlements: frozenset[str]
    scoped_resources: dict[str, ScopedResourceDefinition]

    def has_definitions(self) -> bool:
        """Return True when the model exposes at least one permission shape."""
        return bool(self.legacy_entitlements or self.scoped_resources)


@dataclass(frozen=True)
class ApplicationDefinition:
    """Supported mock SaaS application."""

    app_id: str
    display_name: str
    permission_model: PermissionModel

    def validate_grant(self, grant: PermissionGrant) -> None:
        """Raise when a grant is not valid for this application."""
        if grant.app_id != self.app_id:
            raise DomainValidationError(
                f"Grant application '{grant.app_id}' does not match definition '{self.app_id}'."
            )
        if grant.resource_type is None:
            if grant.permission not in self.permission_model.legacy_entitlements:
                raise DomainValidationError(
                    f"Permission '{grant.permission}' is not valid for application '{self.app_id}'."
                )
            return

        resource_definition = self.permission_model.scoped_resources.get(grant.resource_type)
        if resource_definition is None:
            raise DomainValidationError(
                f"Resource type '{grant.resource_type}' is not valid for application '{self.app_id}'."
            )
        resource_definition.validate(grant, app_id=self.app_id)


@dataclass(frozen=True)
class RoleDefinition:
    """Role mapped to a baseline permission set."""

    role_id: str
    description: str
    baseline_access: frozenset[PermissionGrant]


@dataclass(frozen=True)
class BreakGlassPolicy:
    """Policy controls for emergency access."""

    max_duration_hours: int
    allowed_permissions: frozenset[PermissionGrant]


@dataclass(frozen=True)
class RbacCatalog:
    """Runtime RBAC and permission validation catalog."""

    applications: dict[str, ApplicationDefinition]
    roles: dict[str, RoleDefinition]
    break_glass_policy: BreakGlassPolicy

    def permissions_for_role(self, role_id: str) -> frozenset[PermissionGrant]:
        """Return the baseline permissions for a role."""
        self.validate_role(role_id)
        return self.roles[role_id].baseline_access

    def entitlements_for_role(self, role_id: str) -> frozenset[PermissionGrant]:
        """Backward-compatible alias for baseline permissions."""
        return self.permissions_for_role(role_id)

    def validate_role(self, role_id: str) -> None:
        """Raise when a role is unknown."""
        if role_id not in self.roles:
            raise DomainValidationError(f"Unknown role '{role_id}'.")

    def validate_permission_grant(self, grant: PermissionGrant) -> None:
        """Raise when an app or permission grant is unknown."""
        application = self.applications.get(grant.app_id)
        if application is None:
            raise DomainValidationError(f"Unknown application '{grant.app_id}'.")
        application.validate_grant(grant)

    def validate_app_entitlement(self, app_id: str, entitlement: str) -> None:
        """Backward-compatible alias for legacy flat permission validation."""
        self.validate_permission_grant(PermissionGrant(app_id=app_id, permission=entitlement))

    def validate_break_glass(
        self,
        app_id: str,
        permission: str | None,
        duration_hours: int,
        *,
        resource_type: str | None = None,
        resource_id: str | None = None,
        entitlement: str | None = None,
    ) -> None:
        """Validate a break-glass request against configured guardrails."""
        self.validate_break_glass_grant(
            grant=PermissionGrant(
                app_id=app_id,
                resource_type=resource_type,
                resource_id=resource_id,
                permission=_resolve_permission_name(permission=permission, entitlement=entitlement),
            ),
            duration_hours=duration_hours,
        )

    def validate_break_glass_grant(self, *, grant: PermissionGrant, duration_hours: int) -> None:
        """Validate a break-glass permission grant against configured guardrails."""
        if duration_hours <= 0:
            raise DomainValidationError("Break-glass duration must be greater than zero hours.")
        if duration_hours > self.break_glass_policy.max_duration_hours:
            raise DomainValidationError(
                "Break-glass duration exceeds configured maximum of "
                f"{self.break_glass_policy.max_duration_hours} hours."
            )
        self.validate_permission_grant(grant)
        if grant not in self.break_glass_policy.allowed_permissions:
            raise DomainValidationError(
                "Break-glass permission "
                f"'{_format_grant_for_error(grant)}' is not allowed by policy."
            )


def _resolve_permission_name(*, permission: str | None, entitlement: str | None) -> str:
    if permission and entitlement and permission != entitlement:
        raise DomainValidationError("permission and entitlement must match when both are provided.")
    resolved = permission or entitlement
    if resolved is None:
        raise DomainValidationError("A permission value is required.")
    return resolved


def _format_grant_for_error(grant: PermissionGrant) -> str:
    if grant.resource_type is None:
        return f"{grant.app_id}:{grant.permission}"
    return (
        f"{grant.app_id}:{grant.resource_type}:{grant.resource_id}:{grant.permission}"
    )


def require_mapping(value: object, field_name: str) -> dict[str, object]:
    """Return a mapping or raise a configuration error."""
    if not isinstance(value, dict):
        raise ConfigurationError(f"Expected '{field_name}' to be a mapping.")
    return value
