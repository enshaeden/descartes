"""Domain model definitions."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from identity_lifecycle_lab.domain.exceptions import DomainValidationError


class UserStatus(StrEnum):
    """Allowed lifecycle states for a user."""

    ACTIVE = "active"
    TERMINATED = "terminated"


class AccessSource(StrEnum):
    """Source of a permission grant."""

    ROLE = "role"
    MANUAL = "manual"
    BREAK_GLASS = "break_glass"


@dataclass(frozen=True, order=True)
class PermissionGrant:
    """A generic application permission with optional resource scope."""

    app_id: str
    permission: str
    resource_type: str | None = None
    resource_id: str | None = None
    attributes: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if (self.resource_type is None) != (self.resource_id is None):
            raise DomainValidationError(
                "resource_type and resource_id must both be set or both be omitted."
            )
        object.__setattr__(self, "attributes", tuple(sorted(self.attributes)))

    @property
    def entitlement(self) -> str:
        """Backward-compatible alias for flat permission names."""
        return self.permission

    @property
    def is_scoped(self) -> bool:
        """Return True when the permission is resource-scoped."""
        return self.resource_type is not None

    def key(
        self,
    ) -> tuple[str, str | None, str | None, str, tuple[tuple[str, str], ...]]:
        """Return the full scoped permission key."""
        return (
            self.app_id,
            self.resource_type,
            self.resource_id,
            self.permission,
            self.attributes,
        )

    def to_dict(self) -> dict[str, object]:
        """Serialize the permission grant."""
        payload: dict[str, object] = {
            "app": self.app_id,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "permission": self.permission,
        }
        if self.attributes:
            payload["attributes"] = dict(self.attributes)
        return payload


Entitlement = PermissionGrant


@dataclass(frozen=True)
class UserRecord:
    """Current lifecycle state for a user."""

    user_id: str
    name: str
    email: str | None
    department: str
    role: str
    manager: str
    status: UserStatus
    created_at: datetime
    updated_at: datetime
    terminated_at: datetime | None = None

    @property
    def display_name(self) -> str:
        """Canonical alias for the existing name field."""
        return self.name

    def to_dict(self) -> dict[str, str | None]:
        """Serialize the user for CLI output."""
        return {
            "user_id": self.user_id,
            "name": self.name,
            "display_name": self.display_name,
            "email": self.email,
            "department": self.department,
            "role": self.role,
            "manager": self.manager,
            "status": self.status.value,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "terminated_at": self.terminated_at.isoformat() if self.terminated_at else None,
        }


@dataclass(frozen=True)
class ProvisionedAccess:
    """A currently active mock SaaS permission grant."""

    user_id: str
    app_id: str
    permission: str
    source: AccessSource
    granted_at: datetime
    resource_type: str | None = None
    resource_id: str | None = None
    expires_at: datetime | None = None
    granted_by: str | None = None
    reason: str | None = None
    attributes: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if (self.resource_type is None) != (self.resource_id is None):
            raise DomainValidationError(
                "resource_type and resource_id must both be set or both be omitted."
            )
        object.__setattr__(self, "attributes", tuple(sorted(self.attributes)))

    @property
    def entitlement(self) -> str:
        """Backward-compatible alias for flat permission names."""
        return self.permission

    def key(
        self,
    ) -> tuple[str, str | None, str | None, str, AccessSource, tuple[tuple[str, str], ...]]:
        """Return the unique key used for active grants."""
        return (
            self.app_id,
            self.resource_type,
            self.resource_id,
            self.permission,
            self.source,
            self.attributes,
        )

    def to_permission_grant(self) -> PermissionGrant:
        """Return the scoped permission portion of the active grant."""
        return PermissionGrant(
            app_id=self.app_id,
            resource_type=self.resource_type,
            resource_id=self.resource_id,
            permission=self.permission,
            attributes=self.attributes,
        )

    def to_dict(self) -> dict[str, object]:
        """Serialize the grant for CLI output."""
        payload: dict[str, object] = {
            "app": self.app_id,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "permission": self.permission,
            "source": self.source.value,
            "granted_at": self.granted_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "granted_by": self.granted_by,
            "reason": self.reason,
        }
        if self.attributes:
            payload["attributes"] = dict(self.attributes)
        return payload
