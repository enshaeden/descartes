"""Provider connector abstractions and fake directory clients."""

from __future__ import annotations

from dataclasses import replace
from typing import Protocol

from identity_lifecycle_lab.domain.iam import (
    DesiredProviderUser,
    ExternalGroupMembershipSnapshot,
    ExternalGroupSnapshot,
    ExternalUserSnapshot,
    ProviderConfig,
    ProviderId,
    ProviderOperationResult,
)


class IdentityProviderConnector(Protocol):
    """Provider-neutral connector contract."""

    provider_id: ProviderId

    def health_check(self) -> dict[str, object]:
        """Return basic connector health information."""

    def fetch_users(self) -> tuple[ExternalUserSnapshot, ...]:
        """Fetch observed provider users."""

    def fetch_groups(self) -> tuple[ExternalGroupSnapshot, ...]:
        """Fetch observed provider groups."""

    def fetch_group_memberships(self) -> tuple[ExternalGroupMembershipSnapshot, ...]:
        """Fetch observed provider group memberships."""

    def upsert_user(
        self,
        desired: DesiredProviderUser,
        *,
        correlation_id: str,
    ) -> ProviderOperationResult:
        """Create or update a provider user."""

    def deactivate_user(
        self,
        *,
        external_id: str,
        correlation_id: str,
        reason: str,
    ) -> ProviderOperationResult:
        """Deactivate a provider user."""

    def reactivate_user(
        self,
        *,
        external_id: str,
        correlation_id: str,
        reason: str,
    ) -> ProviderOperationResult:
        """Reactivate a provider user."""

    def reconcile_group_memberships(
        self,
        *,
        group_external_id: str,
        desired_member_external_ids: set[str],
        correlation_id: str,
    ) -> ProviderOperationResult:
        """Reconcile a provider group's member set."""

    def list_group_members(self, group_external_id: str) -> set[str]:
        """Return the current member external IDs for a provider group."""


class FakeDirectoryClient:
    """In-memory fake provider client used by tests and local demos."""

    def __init__(self, config: ProviderConfig) -> None:
        self.provider_id = config.provider_id
        self._users = {user.external_id: user for user in config.seed_data.users}
        self._groups = {group.external_id: group for group in config.seed_data.groups}
        self._memberships = {
            (membership.group_external_id, membership.member_external_id)
            for membership in config.seed_data.memberships
        }
        self._sequence = len(self._users)

    def health_check(self) -> dict[str, object]:
        return {
            "provider": self.provider_id.value,
            "status": "ok",
            "user_count": len(self._users),
            "group_count": len(self._groups),
            "membership_count": len(self._memberships),
        }

    def fetch_users(self) -> tuple[ExternalUserSnapshot, ...]:
        return tuple(sorted(self._users.values(), key=lambda user: user.external_id))

    def fetch_groups(self) -> tuple[ExternalGroupSnapshot, ...]:
        return tuple(sorted(self._groups.values(), key=lambda group: group.external_id))

    def fetch_group_memberships(self) -> tuple[ExternalGroupMembershipSnapshot, ...]:
        return tuple(
            ExternalGroupMembershipSnapshot(
                provider_id=self.provider_id,
                group_external_id=group_external_id,
                member_external_id=member_external_id,
            )
            for group_external_id, member_external_id in sorted(self._memberships)
        )

    def upsert_user(
        self,
        desired: DesiredProviderUser,
        *,
        correlation_id: str,
    ) -> ProviderOperationResult:
        external_id = desired.external_id or self._next_external_id()
        existing = self._users.get(external_id)
        action = "user_updated" if existing is not None else "user_created"
        self._users[external_id] = ExternalUserSnapshot(
            provider_id=self.provider_id,
            external_id=external_id,
            username=desired.username,
            email=desired.email,
            display_name=desired.display_name,
            department=desired.department,
            manager_external_id=desired.manager_external_id,
            status=desired.status,
            org_unit_name=dict(desired.attributes).get("org_unit"),
            attributes=desired.attributes,
        )
        return ProviderOperationResult(
            provider_id=self.provider_id,
            action=action,
            success=True,
            external_id=external_id,
            correlation_id=correlation_id,
            details=(("status", desired.status),),
        )

    def deactivate_user(
        self,
        *,
        external_id: str,
        correlation_id: str,
        reason: str,
    ) -> ProviderOperationResult:
        snapshot = self._users.get(external_id)
        if snapshot is None:
            return ProviderOperationResult(
                provider_id=self.provider_id,
                action="user_deactivate",
                success=False,
                external_id=external_id,
                correlation_id=correlation_id,
                error="external user not found",
            )
        self._users[external_id] = replace(snapshot, status="inactive")
        return ProviderOperationResult(
            provider_id=self.provider_id,
            action="user_deactivate",
            success=True,
            external_id=external_id,
            correlation_id=correlation_id,
            details=(("reason", reason),),
        )

    def reactivate_user(
        self,
        *,
        external_id: str,
        correlation_id: str,
        reason: str,
    ) -> ProviderOperationResult:
        snapshot = self._users.get(external_id)
        if snapshot is None:
            return ProviderOperationResult(
                provider_id=self.provider_id,
                action="user_reactivate",
                success=False,
                external_id=external_id,
                correlation_id=correlation_id,
                error="external user not found",
            )
        self._users[external_id] = replace(snapshot, status="active")
        return ProviderOperationResult(
            provider_id=self.provider_id,
            action="user_reactivate",
            success=True,
            external_id=external_id,
            correlation_id=correlation_id,
            details=(("reason", reason),),
        )

    def reconcile_group_memberships(
        self,
        *,
        group_external_id: str,
        desired_member_external_ids: set[str],
        correlation_id: str,
    ) -> ProviderOperationResult:
        if group_external_id not in self._groups:
            self._groups[group_external_id] = ExternalGroupSnapshot(
                provider_id=self.provider_id,
                external_id=group_external_id,
                display_name=group_external_id,
                description="Created by projection reconciliation.",
            )
        current = {
            member_external_id
            for existing_group_id, member_external_id in self._memberships
            if existing_group_id == group_external_id
        }
        self._memberships = {
            membership
            for membership in self._memberships
            if membership[0] != group_external_id
        }
        self._memberships.update(
            (group_external_id, member_external_id)
            for member_external_id in sorted(desired_member_external_ids)
        )
        added = desired_member_external_ids.difference(current)
        removed = current.difference(desired_member_external_ids)
        return ProviderOperationResult(
            provider_id=self.provider_id,
            action="group_membership_reconciled",
            success=True,
            external_id=group_external_id,
            correlation_id=correlation_id,
            details=(
                ("added_count", str(len(added))),
                ("removed_count", str(len(removed))),
                ("member_count", str(len(desired_member_external_ids))),
            ),
        )

    def list_group_members(self, group_external_id: str) -> set[str]:
        return {
            member_external_id
            for existing_group_id, member_external_id in self._memberships
            if existing_group_id == group_external_id
        }

    def _next_external_id(self) -> str:
        self._sequence += 1
        return f"{self.provider_id.value}-user-{self._sequence:04d}"


class BaseDirectoryConnector:
    """Common adapter behavior shared by the provider-specific connectors."""

    def __init__(self, config: ProviderConfig, client: FakeDirectoryClient) -> None:
        self.provider_id = config.provider_id
        self.config = config
        self.client = client

    def health_check(self) -> dict[str, object]:
        return self.client.health_check()

    def fetch_users(self) -> tuple[ExternalUserSnapshot, ...]:
        return self.client.fetch_users()

    def fetch_groups(self) -> tuple[ExternalGroupSnapshot, ...]:
        return self.client.fetch_groups()

    def fetch_group_memberships(self) -> tuple[ExternalGroupMembershipSnapshot, ...]:
        return self.client.fetch_group_memberships()

    def upsert_user(
        self,
        desired: DesiredProviderUser,
        *,
        correlation_id: str,
    ) -> ProviderOperationResult:
        return self.client.upsert_user(desired, correlation_id=correlation_id)

    def deactivate_user(
        self,
        *,
        external_id: str,
        correlation_id: str,
        reason: str,
    ) -> ProviderOperationResult:
        return self.client.deactivate_user(
            external_id=external_id,
            correlation_id=correlation_id,
            reason=reason,
        )

    def reactivate_user(
        self,
        *,
        external_id: str,
        correlation_id: str,
        reason: str,
    ) -> ProviderOperationResult:
        return self.client.reactivate_user(
            external_id=external_id,
            correlation_id=correlation_id,
            reason=reason,
        )

    def reconcile_group_memberships(
        self,
        *,
        group_external_id: str,
        desired_member_external_ids: set[str],
        correlation_id: str,
    ) -> ProviderOperationResult:
        return self.client.reconcile_group_memberships(
            group_external_id=group_external_id,
            desired_member_external_ids=desired_member_external_ids,
            correlation_id=correlation_id,
        )

    def list_group_members(self, group_external_id: str) -> set[str]:
        return self.client.list_group_members(group_external_id)
