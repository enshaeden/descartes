"""Canonical IAM domain types layered on top of the scoped-permission core."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from descartes.domain.models import PermissionGrant


CONTROL_PLANE_SOURCE = "control_plane"


def _normalize_attributes(
    attributes: tuple[tuple[str, str], ...] | dict[str, str] | None,
) -> tuple[tuple[str, str], ...]:
    if attributes is None:
        return ()
    if isinstance(attributes, dict):
        items = attributes.items()
    else:
        items = attributes
    return tuple(sorted((str(key), str(value)) for key, value in items))


def _metadata_dict(attributes: tuple[tuple[str, str], ...]) -> dict[str, str]:
    return {key: value for key, value in attributes}


class ProviderId(StrEnum):
    """Supported external identity providers."""

    OKTA = "okta"
    ENTRA = "entra"


class ExternalIdentityStatus(StrEnum):
    """Lifecycle state of a linked provider account."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    UNKNOWN = "unknown"


class GroupMemberType(StrEnum):
    """Supported canonical group member types."""

    USER = "user"
    GROUP = "group"


class PrincipalType(StrEnum):
    """Supported relationship tuple principal types."""

    USER = "user"
    GROUP = "group"
    ORG_UNIT = "org_unit"
    RESOURCE = "resource"


class SyncDirection(StrEnum):
    """Provider sync direction."""

    INBOUND = "inbound"
    OUTBOUND = "outbound"


class SyncRunStatus(StrEnum):
    """Provider sync status."""

    IDLE = "idle"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"


class DriftStatus(StrEnum):
    """Drift record state."""

    OPEN = "open"
    RESOLVED = "resolved"


class ProjectionSourceType(StrEnum):
    """Provider projection source kinds."""

    ROLE = "role"
    PERMISSION = "permission"
    GROUP = "group"


class ProjectionTargetType(StrEnum):
    """Provider projection target kinds."""

    GROUP = "group"


class ProviderActionType(StrEnum):
    """Supported outbound provider action kinds."""

    UPSERT_USER = "upsert_user"
    DEACTIVATE_USER = "deactivate_user"
    REACTIVATE_USER = "reactivate_user"
    RECONCILE_GROUP_MEMBERSHIP = "reconcile_group_membership"


class ProviderActionStatus(StrEnum):
    """Provider action outbox state."""

    PENDING = "pending"
    PROCESSING = "processing"
    RETRY_SCHEDULED = "retry_scheduled"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


@dataclass(frozen=True)
class ExternalIdentityLink:
    """Link between a canonical user and an external identity record."""

    user_id: str
    provider_id: ProviderId
    external_id: str
    external_username: str | None
    email: str | None
    status: ExternalIdentityStatus
    last_synced_at: datetime | None
    last_profile_hash: str | None
    last_outbound_hash: str | None
    metadata: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _normalize_attributes(self.metadata))

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "user_id": self.user_id,
            "provider": self.provider_id.value,
            "external_id": self.external_id,
            "external_username": self.external_username,
            "email": self.email,
            "status": self.status.value,
            "last_synced_at": self.last_synced_at.isoformat() if self.last_synced_at else None,
            "last_profile_hash": self.last_profile_hash,
            "last_outbound_hash": self.last_outbound_hash,
        }
        if self.metadata:
            payload["metadata"] = _metadata_dict(self.metadata)
        return payload


@dataclass(frozen=True)
class GroupRecord:
    """Canonical group state."""

    group_id: str
    name: str
    description: str | None
    source: str
    provider_id: ProviderId | None
    external_id: str | None
    org_unit_id: str | None
    created_at: datetime
    updated_at: datetime

    def to_dict(self) -> dict[str, object]:
        return {
            "group_id": self.group_id,
            "name": self.name,
            "description": self.description,
            "source": self.source,
            "provider": self.provider_id.value if self.provider_id else None,
            "external_id": self.external_id,
            "org_unit_id": self.org_unit_id,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


@dataclass(frozen=True)
class GroupMembership:
    """Canonical group membership."""

    group_id: str
    member_type: GroupMemberType
    member_id: str
    source: str
    provider_id: ProviderId | None
    created_at: datetime
    updated_at: datetime

    def to_dict(self) -> dict[str, object]:
        return {
            "group_id": self.group_id,
            "member_type": self.member_type.value,
            "member_id": self.member_id,
            "source": self.source,
            "provider": self.provider_id.value if self.provider_id else None,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


@dataclass(frozen=True)
class OrgUnitRecord:
    """Canonical organizational unit."""

    org_unit_id: str
    name: str
    parent_org_unit_id: str | None
    source: str
    provider_id: ProviderId | None
    external_id: str | None
    created_at: datetime
    updated_at: datetime

    def to_dict(self) -> dict[str, object]:
        return {
            "org_unit_id": self.org_unit_id,
            "name": self.name,
            "parent_org_unit_id": self.parent_org_unit_id,
            "source": self.source,
            "provider": self.provider_id.value if self.provider_id else None,
            "external_id": self.external_id,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


@dataclass(frozen=True)
class ResourceRecord:
    """Canonical resource record used by relationship and projection logic."""

    resource_id: str
    resource_type: str
    display_name: str
    app_id: str | None
    external_resource_id: str | None
    org_unit_id: str | None
    created_at: datetime
    updated_at: datetime
    attributes: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "attributes", _normalize_attributes(self.attributes))

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "display_name": self.display_name,
            "app_id": self.app_id,
            "external_resource_id": self.external_resource_id,
            "org_unit_id": self.org_unit_id,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }
        if self.attributes:
            payload["attributes"] = _metadata_dict(self.attributes)
        return payload


@dataclass(frozen=True)
class RelationshipTuple:
    """Canonical relationship tuple for ReBAC evaluation."""

    subject_type: PrincipalType
    subject_id: str
    relation: str
    object_type: PrincipalType
    object_id: str
    source: str
    provider_id: ProviderId | None
    created_at: datetime
    updated_at: datetime
    attributes: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "attributes", _normalize_attributes(self.attributes))

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "subject_type": self.subject_type.value,
            "subject_id": self.subject_id,
            "relation": self.relation,
            "object_type": self.object_type.value,
            "object_id": self.object_id,
            "source": self.source,
            "provider": self.provider_id.value if self.provider_id else None,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }
        if self.attributes:
            payload["attributes"] = _metadata_dict(self.attributes)
        return payload


@dataclass(frozen=True)
class SyncState:
    """Track the last sync attempt for a provider and direction."""

    provider_id: ProviderId
    direction: SyncDirection
    status: SyncRunStatus
    last_started_at: datetime | None
    last_completed_at: datetime | None
    last_success_at: datetime | None
    cursor: str | None
    last_error: str | None
    run_id: str | None
    details: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", _normalize_attributes(self.details))

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "provider": self.provider_id.value,
            "direction": self.direction.value,
            "status": self.status.value,
            "last_started_at": self.last_started_at.isoformat() if self.last_started_at else None,
            "last_completed_at": self.last_completed_at.isoformat() if self.last_completed_at else None,
            "last_success_at": self.last_success_at.isoformat() if self.last_success_at else None,
            "cursor": self.cursor,
            "last_error": self.last_error,
            "run_id": self.run_id,
        }
        if self.details:
            payload["details"] = _metadata_dict(self.details)
        return payload


@dataclass(frozen=True)
class DriftRecord:
    """Observed drift between canonical and provider state."""

    drift_id: str
    provider_id: ProviderId
    entity_type: str
    entity_id: str
    drift_kind: str
    status: DriftStatus
    detected_at: datetime
    updated_at: datetime
    desired_state: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    observed_state: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    resolution_note: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "desired_state", _normalize_attributes(self.desired_state))
        object.__setattr__(self, "observed_state", _normalize_attributes(self.observed_state))

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "drift_id": self.drift_id,
            "provider": self.provider_id.value,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "drift_kind": self.drift_kind,
            "status": self.status.value,
            "detected_at": self.detected_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "resolution_note": self.resolution_note,
        }
        if self.desired_state:
            payload["desired_state"] = _metadata_dict(self.desired_state)
        if self.observed_state:
            payload["observed_state"] = _metadata_dict(self.observed_state)
        return payload


@dataclass(frozen=True)
class ProviderProjectionBinding:
    """Track a canonical-to-provider projected membership binding."""

    provider_id: ProviderId
    user_id: str
    target_type: ProjectionTargetType
    target_id: str
    binding_key: str
    desired_hash: str
    observed_hash: str | None
    status: str
    last_reconciled_at: datetime | None
    last_correlation_id: str | None
    metadata: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _normalize_attributes(self.metadata))

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "provider": self.provider_id.value,
            "user_id": self.user_id,
            "target_type": self.target_type.value,
            "target_id": self.target_id,
            "binding_key": self.binding_key,
            "desired_hash": self.desired_hash,
            "observed_hash": self.observed_hash,
            "status": self.status,
            "last_reconciled_at": self.last_reconciled_at.isoformat() if self.last_reconciled_at else None,
            "last_correlation_id": self.last_correlation_id,
        }
        if self.metadata:
            payload["metadata"] = _metadata_dict(self.metadata)
        return payload


@dataclass(frozen=True)
class ProviderActionRecord:
    """Durable outbound provider action queued for delivery."""

    action_id: int | None
    provider_id: ProviderId
    action_type: ProviderActionType
    idempotency_key: str
    subject_id: str
    correlation_id: str
    status: ProviderActionStatus
    attempt_count: int
    created_at: datetime
    updated_at: datetime
    payload: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    external_id: str | None = None
    next_attempt_at: datetime | None = None
    last_attempted_at: datetime | None = None
    last_error: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "payload", _normalize_attributes(self.payload))

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "action_id": self.action_id,
            "provider": self.provider_id.value,
            "action_type": self.action_type.value,
            "idempotency_key": self.idempotency_key,
            "subject_id": self.subject_id,
            "correlation_id": self.correlation_id,
            "status": self.status.value,
            "attempt_count": self.attempt_count,
            "external_id": self.external_id,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "next_attempt_at": self.next_attempt_at.isoformat() if self.next_attempt_at else None,
            "last_attempted_at": self.last_attempted_at.isoformat() if self.last_attempted_at else None,
            "last_error": self.last_error,
        }
        if self.payload:
            payload["payload"] = _metadata_dict(self.payload)
        return payload


@dataclass(frozen=True)
class FieldAuthorityRule:
    """Source precedence and writeback settings for a canonical field."""

    field_name: str
    precedence: tuple[str, ...]
    writeback_providers: tuple[ProviderId, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ProjectionRule:
    """Map canonical state into a provider-specific target."""

    rule_id: str
    provider_id: ProviderId
    source_type: ProjectionSourceType
    target_type: ProjectionTargetType
    target_id: str
    role_id: str | None = None
    canonical_group_id: str | None = None
    permission_grant: PermissionGrant | None = None


@dataclass(frozen=True)
class InboundGroupMapping:
    """Map a provider group into a canonical group."""

    provider_id: ProviderId
    external_group_id: str
    canonical_group_id: str
    display_name: str
    description: str | None = None


@dataclass(frozen=True)
class RelationGrantRule:
    """Describe how a relationship tuple yields a scoped permission."""

    relation: str
    app_id: str
    permission: str
    resource_type: str
    expand_org_unit_resources: bool = False
    expanded_permission: str | None = None


@dataclass(frozen=True)
class ExternalUserSnapshot:
    """Observed external user state from a provider."""

    provider_id: ProviderId
    external_id: str
    username: str
    email: str | None
    display_name: str | None
    department: str | None
    manager_external_id: str | None
    status: str
    org_unit_name: str | None
    attributes: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "attributes", _normalize_attributes(self.attributes))

    def profile_hash(self) -> str:
        canonical = json.dumps(
            {
                "provider": self.provider_id.value,
                "external_id": self.external_id,
                "username": self.username,
                "email": self.email,
                "display_name": self.display_name,
                "department": self.department,
                "manager_external_id": self.manager_external_id,
                "status": self.status,
                "org_unit_name": self.org_unit_name,
                "attributes": _metadata_dict(self.attributes),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_profile(self) -> dict[str, str | None]:
        payload = {
            "username": self.username,
            "email": self.email,
            "name": self.display_name,
            "department": self.department,
            "manager": self.manager_external_id,
            "status": self.status,
            "org_unit": self.org_unit_name,
        }
        if self.attributes:
            payload["attributes"] = json.dumps(_metadata_dict(self.attributes), sort_keys=True)
        return payload


@dataclass(frozen=True)
class ExternalGroupSnapshot:
    """Observed external group state from a provider."""

    provider_id: ProviderId
    external_id: str
    display_name: str
    description: str | None


@dataclass(frozen=True)
class ExternalGroupMembershipSnapshot:
    """Observed external group membership from a provider."""

    provider_id: ProviderId
    group_external_id: str
    member_external_id: str


@dataclass(frozen=True)
class DesiredProviderUser:
    """Canonical user state projected toward a provider."""

    user_id: str
    provider_id: ProviderId
    external_id: str | None
    username: str
    email: str | None
    display_name: str
    department: str | None
    manager_external_id: str | None
    status: str
    attributes: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "attributes", _normalize_attributes(self.attributes))

    def desired_hash(self) -> str:
        canonical = json.dumps(
            {
                "user_id": self.user_id,
                "provider": self.provider_id.value,
                "external_id": self.external_id,
                "username": self.username,
                "email": self.email,
                "display_name": self.display_name,
                "department": self.department,
                "manager_external_id": self.manager_external_id,
                "status": self.status,
                "attributes": _metadata_dict(self.attributes),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "user_id": self.user_id,
            "provider": self.provider_id.value,
            "external_id": self.external_id,
            "username": self.username,
            "email": self.email,
            "display_name": self.display_name,
            "department": self.department,
            "manager_external_id": self.manager_external_id,
            "status": self.status,
        }
        if self.attributes:
            payload["attributes"] = _metadata_dict(self.attributes)
        return payload


@dataclass(frozen=True)
class ProviderOperationResult:
    """Outcome from a provider-side action."""

    provider_id: ProviderId
    action: str
    success: bool
    external_id: str | None
    correlation_id: str
    details: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    error: str | None = None
    retryable: bool = True
    error_code: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", _normalize_attributes(self.details))

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "provider": self.provider_id.value,
            "action": self.action,
            "success": self.success,
            "external_id": self.external_id,
            "correlation_id": self.correlation_id,
            "error": self.error,
            "retryable": self.retryable,
            "error_code": self.error_code,
        }
        if self.details:
            payload["details"] = _metadata_dict(self.details)
        return payload


@dataclass(frozen=True)
class ProviderSeedData:
    """Mock seed state for a connector."""

    users: tuple[ExternalUserSnapshot, ...]
    groups: tuple[ExternalGroupSnapshot, ...]
    memberships: tuple[ExternalGroupMembershipSnapshot, ...]


@dataclass(frozen=True)
class ProviderConfig:
    """Connector runtime configuration."""

    provider_id: ProviderId
    enabled: bool
    inbound_enabled: bool
    outbound_enabled: bool
    auto_create_users: bool
    seed_data: ProviderSeedData


@dataclass(frozen=True)
class IamConfig:
    """Top-level canonical IAM configuration."""

    providers: dict[ProviderId, ProviderConfig]
    field_authority: dict[str, FieldAuthorityRule]
    projection_rules: tuple[ProjectionRule, ...]
    inbound_group_mappings: tuple[InboundGroupMapping, ...]
    relation_grants: tuple[RelationGrantRule, ...]
