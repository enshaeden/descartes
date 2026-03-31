"""Application service orchestrating identity lifecycle and IAM control-plane events."""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timedelta, timezone

from identity_lifecycle_lab.application.authorization import AuthorizationEngine
from identity_lifecycle_lab.domain.exceptions import DomainValidationError, NotFoundError
from identity_lifecycle_lab.domain.iam import (
    CONTROL_PLANE_SOURCE,
    DesiredProviderUser,
    DriftRecord,
    DriftStatus,
    ExternalIdentityLink,
    ExternalIdentityStatus,
    GroupMembership,
    GroupMemberType,
    GroupRecord,
    IamConfig,
    InboundGroupMapping,
    OrgUnitRecord,
    PrincipalType,
    ProjectionRule,
    ProjectionTargetType,
    ProviderActionRecord,
    ProviderActionStatus,
    ProviderActionType,
    ProviderId,
    ProviderProjectionBinding,
    RelationshipTuple,
    ResourceRecord,
    SyncDirection,
    SyncRunStatus,
    SyncState,
)
from identity_lifecycle_lab.domain.models import (
    AccessSource,
    PermissionGrant,
    ProvisionedAccess,
    UserRecord,
    UserStatus,
)
from identity_lifecycle_lab.domain.rbac import RbacCatalog
from identity_lifecycle_lab.logging_utils import log_structured


class IdentityLifecycleService:
    """Coordinate lifecycle, reconciliation, sync, and authorization changes."""

    MAX_PROVIDER_ACTION_ATTEMPTS = 3

    def __init__(
        self,
        catalog: RbacCatalog,
        store: object,
        provisioner: object,
        *,
        iam_config: IamConfig | None = None,
        connectors: dict[ProviderId, object] | None = None,
    ) -> None:
        self.catalog = catalog
        self.store = store
        self.provisioner = provisioner
        self.iam_config = iam_config or IamConfig(
            providers={},
            field_authority={},
            projection_rules=(),
            inbound_group_mappings=(),
            relation_grants=(),
        )
        self.connectors = connectors or {}
        self.authorization = AuthorizationEngine(iam_config=self.iam_config, store=store)
        self.logger = logging.getLogger(self.__class__.__name__)

    def initialize(self) -> None:
        """Ensure the backing store schema exists."""
        self.store.initialize_schema()

    def create_user(
        self,
        *,
        user_id: str,
        name: str,
        department: str,
        role: str,
        manager: str,
        email: str | None = None,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Create a user and apply their baseline access."""
        timestamp = occurred_at or self._utcnow()
        normalized = self._normalize_user_fields(
            user_id=user_id,
            name=name,
            department=department,
            role=role,
            manager=manager,
        )
        self.catalog.validate_role(normalized["role"])
        normalized_email = self._normalize_email(email)
        if self.store.get_user(normalized["user_id"]) is not None:
            raise DomainValidationError(f"User '{normalized['user_id']}' already exists.")

        user = UserRecord(
            user_id=normalized["user_id"],
            name=normalized["name"],
            email=normalized_email,
            department=normalized["department"],
            role=normalized["role"],
            manager=normalized["manager"],
            status=UserStatus.ACTIVE,
            created_at=timestamp,
            updated_at=timestamp,
        )

        with self.store.transaction():
            self.store.create_user(user)
            self.store.append_audit_event(
                event_type="USER_CREATED",
                actor=actor,
                subject_id=user.user_id,
                payload={"user": user.to_dict()},
                occurred_at=timestamp,
            )
            self._reconcile_role_access(
                user_id=user.user_id,
                target_role=user.role,
                actor=actor,
                occurred_at=timestamp,
            )

        self._reconcile_user_to_outbound_providers(
            user_id=user.user_id,
            actor=actor,
            occurred_at=timestamp,
            reason="joiner",
        )
        log_structured(self.logger, "user_created", user_id=user.user_id, role=user.role, actor=actor)
        return self.get_user_state(user.user_id)

    def change_role(
        self,
        *,
        user_id: str,
        new_role: str,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Change a user's role and reconcile access."""
        timestamp = occurred_at or self._utcnow()
        new_role = self._normalize_required("new_role", new_role)
        self.catalog.validate_role(new_role)
        user = self._require_active_user(user_id)
        if user.role == new_role:
            return self.get_user_state(user.user_id)

        updated_user = UserRecord(
            user_id=user.user_id,
            name=user.name,
            email=user.email,
            department=user.department,
            role=new_role,
            manager=user.manager,
            status=user.status,
            created_at=user.created_at,
            updated_at=timestamp,
            terminated_at=user.terminated_at,
        )

        with self.store.transaction():
            self.store.update_user(updated_user)
            self.store.append_audit_event(
                event_type="USER_ROLE_CHANGED",
                actor=actor,
                subject_id=user.user_id,
                payload={"previous_role": user.role, "new_role": new_role},
                occurred_at=timestamp,
            )
            self._reconcile_role_access(
                user_id=user.user_id,
                target_role=new_role,
                actor=actor,
                occurred_at=timestamp,
            )

        self._reconcile_user_to_outbound_providers(
            user_id=user.user_id,
            actor=actor,
            occurred_at=timestamp,
            reason="mover",
        )
        log_structured(
            self.logger,
            "role_changed",
            user_id=user.user_id,
            previous_role=user.role,
            new_role=new_role,
            actor=actor,
        )
        return self.get_user_state(user.user_id)

    def terminate_user(
        self,
        *,
        user_id: str,
        actor: str = "system",
        reason: str,
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Terminate a user and revoke all active access."""
        timestamp = occurred_at or self._utcnow()
        reason = self._normalize_required("reason", reason)
        user = self._require_user(user_id)
        if user.status == UserStatus.TERMINATED:
            raise DomainValidationError(f"User '{user.user_id}' is already terminated.")

        terminated_user = UserRecord(
            user_id=user.user_id,
            name=user.name,
            email=user.email,
            department=user.department,
            role=user.role,
            manager=user.manager,
            status=UserStatus.TERMINATED,
            created_at=user.created_at,
            updated_at=timestamp,
            terminated_at=timestamp,
        )

        active_grants = self.provisioner.list_access(user.user_id)
        with self.store.transaction():
            for grant in active_grants:
                self._revoke_access(
                    grant=grant,
                    actor=actor,
                    occurred_at=timestamp,
                    reason=f"termination:{reason}",
                )
            self.store.update_user(terminated_user)
            self.store.append_audit_event(
                event_type="USER_TERMINATED",
                actor=actor,
                subject_id=user.user_id,
                payload={"reason": reason},
                occurred_at=timestamp,
            )

        self._reconcile_user_to_outbound_providers(
            user_id=user.user_id,
            actor=actor,
            occurred_at=timestamp,
            reason=f"leaver:{reason}",
        )
        log_structured(self.logger, "user_terminated", user_id=user.user_id, actor=actor, reason=reason)
        return self.get_user_state(user.user_id)

    def reactivate_user(
        self,
        *,
        user_id: str,
        actor: str = "system",
        reason: str,
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Reactivate a previously terminated user."""
        timestamp = occurred_at or self._utcnow()
        reason = self._normalize_required("reason", reason)
        user = self._require_user(user_id)
        if user.status == UserStatus.ACTIVE:
            raise DomainValidationError(f"User '{user.user_id}' is already active.")

        reactivated_user = UserRecord(
            user_id=user.user_id,
            name=user.name,
            email=user.email,
            department=user.department,
            role=user.role,
            manager=user.manager,
            status=UserStatus.ACTIVE,
            created_at=user.created_at,
            updated_at=timestamp,
            terminated_at=None,
        )

        with self.store.transaction():
            self.store.update_user(reactivated_user)
            self.store.append_audit_event(
                event_type="USER_REACTIVATED",
                actor=actor,
                subject_id=user.user_id,
                payload={"reason": reason},
                occurred_at=timestamp,
            )
            self._reconcile_role_access(
                user_id=user.user_id,
                target_role=user.role,
                actor=actor,
                occurred_at=timestamp,
            )

        self._reconcile_user_to_outbound_providers(
            user_id=user.user_id,
            actor=actor,
            occurred_at=timestamp,
            reason=f"rehire:{reason}",
        )
        return self.get_user_state(user.user_id)

    def grant_break_glass(
        self,
        *,
        user_id: str,
        app_id: str,
        duration_hours: int,
        requested_by: str,
        reason: str,
        permission: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        entitlement: str | None = None,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Grant temporary emergency access with expiry."""
        timestamp = occurred_at or self._utcnow()
        requested_by = self._normalize_required("requested_by", requested_by)
        reason = self._normalize_required("reason", reason)
        user = self._require_active_user(user_id)
        grant_permission = self._build_permission_grant(
            app_id=app_id,
            permission=permission,
            resource_type=resource_type,
            resource_id=resource_id,
            entitlement=entitlement,
        )
        self.catalog.validate_break_glass_grant(grant=grant_permission, duration_hours=duration_hours)
        expires_at = timestamp + timedelta(hours=duration_hours)

        existing = self.provisioner.get_access(
            user_id=user.user_id,
            permission_grant=grant_permission,
            source=AccessSource.BREAK_GLASS,
        )

        grant = ProvisionedAccess(
            user_id=user.user_id,
            app_id=grant_permission.app_id,
            resource_type=grant_permission.resource_type,
            resource_id=grant_permission.resource_id,
            permission=grant_permission.permission,
            source=AccessSource.BREAK_GLASS,
            granted_at=timestamp if existing is None else existing.granted_at,
            expires_at=expires_at,
            granted_by=requested_by,
            reason=reason,
            attributes=grant_permission.attributes,
        )

        with self.store.transaction():
            self.provisioner.grant_access(grant)
            self._record_resource_for_grant(grant_permission, occurred_at=timestamp)
            self.store.append_audit_event(
                event_type="BREAK_GLASS_GRANTED" if existing is None else "BREAK_GLASS_EXTENDED",
                actor=actor,
                subject_id=user.user_id,
                payload={
                    "access": grant_permission.to_dict(),
                    "requested_by": requested_by,
                    "reason": reason,
                    "expires_at": expires_at.isoformat(),
                },
                occurred_at=timestamp,
            )
            if existing is None:
                self.store.append_audit_event(
                    event_type="ACCESS_GRANTED",
                    actor=actor,
                    subject_id=user.user_id,
                    payload={
                        "access": grant_permission.to_dict(),
                        "source": AccessSource.BREAK_GLASS.value,
                        "reason": reason,
                    },
                    occurred_at=timestamp,
                )

        self._reconcile_user_to_outbound_providers(
            user_id=user.user_id,
            actor=actor,
            occurred_at=timestamp,
            reason=f"break_glass:{grant_permission.app_id}",
        )
        log_structured(
            self.logger,
            "break_glass_granted",
            user_id=user.user_id,
            app=grant_permission.app_id,
            resource_type=grant_permission.resource_type,
            resource_id=grant_permission.resource_id,
            permission=grant_permission.permission,
            actor=actor,
            expires_at=expires_at.isoformat(),
        )
        return self.get_user_state(user.user_id)

    def expire_access(
        self,
        *,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Revoke any expired break-glass grants."""
        timestamp = occurred_at or self._utcnow()
        expired = self.provisioner.list_expired_break_glass(timestamp)
        expired_count = 0
        touched_users: set[str] = set()
        with self.store.transaction():
            for grant in expired:
                self._revoke_access(
                    grant=grant,
                    actor=actor,
                    occurred_at=timestamp,
                    reason="break_glass_expired",
                )
                self.store.append_audit_event(
                    event_type="BREAK_GLASS_EXPIRED",
                    actor=actor,
                    subject_id=grant.user_id,
                    payload={"access": grant.to_permission_grant().to_dict()},
                    occurred_at=timestamp,
                )
                touched_users.add(grant.user_id)
                expired_count += 1
        for user_id in sorted(touched_users):
            self._reconcile_user_to_outbound_providers(
                user_id=user_id,
                actor=actor,
                occurred_at=timestamp,
                reason="break_glass_expired",
            )

        log_structured(self.logger, "expired_access_processed", actor=actor, expired_count=expired_count)
        return {"expired_count": expired_count}

    def sync_provider(
        self,
        *,
        provider_id: str,
        direction: str = "both",
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Run inbound and/or outbound sync for a provider."""
        timestamp = occurred_at or self._utcnow()
        resolved_provider = self._resolve_provider_id(provider_id)
        summary: dict[str, object] = {"provider": resolved_provider.value}
        if direction not in {"inbound", "outbound", "both"}:
            raise DomainValidationError("direction must be inbound, outbound, or both.")
        if direction in {"inbound", "both"}:
            summary["inbound"] = self._sync_provider_inbound(
                provider_id=resolved_provider,
                actor=actor,
                occurred_at=timestamp,
            )
        if direction in {"outbound", "both"}:
            summary["outbound"] = self._sync_provider_outbound(
                provider_id=resolved_provider,
                actor=actor,
                occurred_at=timestamp,
            )
        return summary

    def sync_all_providers(
        self,
        *,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Run sync for every enabled provider connector."""
        timestamp = occurred_at or self._utcnow()
        results = [
            self.sync_provider(
                provider_id=provider_id.value,
                actor=actor,
                occurred_at=timestamp,
            )
            for provider_id in sorted(self.connectors.keys(), key=lambda item: item.value)
        ]
        return {"providers": results}

    def list_sync_status(self) -> dict[str, object]:
        """Return connector health, sync state, and drift summaries."""
        return {
            "connector_health": self.list_connector_health(),
            "sync_states": [state.to_dict() for state in self.store.list_sync_states()],
            "provider_action_backlog": self.store.provider_action_backlog_summary(),
            "open_drift_count": sum(
                1 for record in self.store.list_drift_records() if record.status == DriftStatus.OPEN
            ),
        }

    def list_connector_health(self) -> list[dict[str, object]]:
        """Return connector health for enabled providers."""
        return [
            connector.health_check()
            for _, connector in sorted(self.connectors.items(), key=lambda item: item[0].value)
        ]

    def get_user_state(self, user_id: str) -> dict[str, object]:
        """Return the user, active grants, effective access, and canonical identity state."""
        user = self._require_user(user_id)
        grants = sorted(self.provisioner.list_access(user.user_id), key=self._provisioned_access_sort_key)
        relationship_derived = sorted(
            self.authorization.relationship_derived_access(user.user_id),
            key=lambda item: self._permission_sort_key(
                PermissionGrant(
                    app_id=str(item["app"]),
                    resource_type=item["resource_type"],
                    resource_id=item["resource_id"],
                    permission=str(item["permission"]),
                )
            ),
        )
        effective = sorted(
            {
                grant.to_permission_grant() for grant in grants
            }
            | {
                PermissionGrant(
                    app_id=str(item["app"]),
                    resource_type=item["resource_type"],
                    resource_id=item["resource_id"],
                    permission=str(item["permission"]),
                )
                for item in relationship_derived
            },
            key=self._permission_sort_key,
        )
        memberships = self.store.list_group_memberships(member_id=user.user_id)
        relationships = self.store.list_relationships(subject_id=user.user_id)
        inverse_relationships = self.store.list_relationships(object_id=user.user_id)
        linked_identities = self.store.list_external_identity_links(user_id=user.user_id)
        linked_provider_ids = {link.provider_id.value for link in linked_identities}
        projection_bindings = self.store.list_projection_bindings(user_id=user.user_id)
        provider_actions = self.store.list_provider_actions(subject_id=user.user_id)
        drift_records = [
            record.to_dict()
            for record in self.store.list_drift_records()
            if record.entity_id == user.user_id
            or any(binding.target_id == record.entity_id for binding in projection_bindings)
        ]
        return {
            "user": user.to_dict(),
            "active_grants": [grant.to_dict() for grant in grants],
            "effective_access": [permission.to_dict() for permission in effective],
            "relationship_derived_access": relationship_derived,
            "linked_identities": [link.to_dict() for link in linked_identities],
            "field_sources": self.store.list_user_field_sources(user.user_id),
            "group_memberships": [membership.to_dict() for membership in memberships],
            "relationships": [relationship.to_dict() for relationship in relationships],
            "inverse_relationships": [relationship.to_dict() for relationship in inverse_relationships],
            "drift_records": drift_records,
            "projection_bindings": [binding.to_dict() for binding in projection_bindings],
            "provider_actions": [action.to_dict() for action in provider_actions],
            "sync_states": [
                state.to_dict()
                for state in self.store.list_sync_states()
                if state.provider_id.value in linked_provider_ids
            ],
        }

    def list_users(self) -> list[dict[str, str | None]]:
        """Return all users in the system."""
        return [user.to_dict() for user in self.store.list_users()]

    def list_roles(self) -> list[dict[str, object]]:
        """Return configured roles and their baseline access."""
        return [
            {
                "role_id": role.role_id,
                "description": role.description,
                "baseline_access": [
                    permission.to_dict()
                    for permission in sorted(role.baseline_access, key=self._permission_sort_key)
                ],
            }
            for role in sorted(self.catalog.roles.values(), key=lambda role: role.role_id)
        ]

    def list_break_glass_options(self) -> list[dict[str, object]]:
        """Return the configured break-glass permission options."""
        return [
            permission.to_dict()
            for permission in sorted(
                self.catalog.break_glass_policy.allowed_permissions,
                key=self._permission_sort_key,
            )
        ]

    def show_audit(self, *, limit: int = 50) -> list[dict[str, object]]:
        """Return recent audit events."""
        if limit <= 0:
            raise DomainValidationError("Audit limit must be greater than zero.")
        return self.store.list_audit_events(limit=limit)

    def verify_audit(self) -> dict[str, object]:
        """Verify the append-only audit chain."""
        result = self.store.verify_audit_chain()
        return {"audit_chain_valid": result}

    def _sync_provider_inbound(
        self,
        *,
        provider_id: ProviderId,
        actor: str,
        occurred_at: datetime,
    ) -> dict[str, object]:
        connector = self._require_connector(provider_id)
        config = self.iam_config.providers.get(provider_id)
        if config is None or not config.inbound_enabled:
            raise DomainValidationError(f"Inbound sync is not enabled for provider '{provider_id.value}'.")
        run_id = self._sync_run_id(provider_id, SyncDirection.INBOUND, occurred_at)
        self._record_sync_state(
            provider_id=provider_id,
            direction=SyncDirection.INBOUND,
            status=SyncRunStatus.RUNNING,
            occurred_at=occurred_at,
            run_id=run_id,
            last_error=None,
            details={"actor": actor},
        )
        self.store.append_audit_event(
            event_type="SYNC_RUN_STARTED",
            actor=actor,
            subject_id=provider_id.value,
            payload={"provider": provider_id.value, "direction": SyncDirection.INBOUND.value, "run_id": run_id},
            occurred_at=occurred_at,
        )
        try:
            user_snapshots = connector.fetch_users()
            group_snapshots = connector.fetch_groups()
            membership_snapshots = connector.fetch_group_memberships()
            external_user_map: dict[str, str] = {}
            for snapshot in user_snapshots:
                user = self._find_or_create_user_from_snapshot(snapshot=snapshot, actor=actor, occurred_at=occurred_at)
                link = ExternalIdentityLink(
                    user_id=user.user_id,
                    provider_id=provider_id,
                    external_id=snapshot.external_id,
                    external_username=snapshot.username,
                    email=snapshot.email.lower() if snapshot.email else None,
                    status=self._external_status(snapshot.status),
                    last_synced_at=occurred_at,
                    last_profile_hash=snapshot.profile_hash(),
                    last_outbound_hash=self.store.get_external_identity_link(
                        user_id=user.user_id,
                        provider_id=provider_id,
                    ).last_outbound_hash
                    if self.store.get_external_identity_link(user_id=user.user_id, provider_id=provider_id)
                    else None,
                    metadata=self._snapshot_metadata(snapshot),
                )
                with self.store.transaction():
                    self.store.upsert_external_identity_link(link)
                external_user_map[snapshot.external_id] = user.user_id

            relationships: list[RelationshipTuple] = []
            for snapshot in user_snapshots:
                user_id = external_user_map[snapshot.external_id]
                user = self._require_user(user_id)
                updated_user, merge_decisions = self._merge_user_from_authority(
                    user=user,
                    occurred_at=occurred_at,
                )
                with self.store.transaction():
                    if updated_user != user:
                        self.store.update_user(updated_user)
                    if merge_decisions:
                        self.store.append_audit_event(
                            event_type="IDENTITY_FIELDS_MERGED",
                            actor=actor,
                            subject_id=user_id,
                            payload={
                                "provider": provider_id.value,
                                "decisions": merge_decisions,
                            },
                            occurred_at=occurred_at,
                        )
                relationships.extend(
                    self._provider_relationships_from_snapshot(
                        snapshot=snapshot,
                        canonical_user_id=user_id,
                        provider_id=provider_id,
                        external_user_map=external_user_map,
                        occurred_at=occurred_at,
                    )
                )

            group_memberships = self._provider_group_memberships(
                provider_id=provider_id,
                group_snapshots=group_snapshots,
                membership_snapshots=membership_snapshots,
                external_user_map=external_user_map,
                occurred_at=occurred_at,
            )

            source = f"provider_sync:{provider_id.value}"
            with self.store.transaction():
                self.store.replace_relationships_for_source(
                    source=source,
                    provider_id=provider_id,
                    relationships=relationships,
                )
                self.store.replace_group_memberships_for_source(
                    source=source,
                    provider_id=provider_id,
                    memberships=group_memberships,
                )
            self._recalculate_provider_drift(provider_id=provider_id, occurred_at=occurred_at)
            self._record_sync_state(
                provider_id=provider_id,
                direction=SyncDirection.INBOUND,
                status=SyncRunStatus.SUCCESS,
                occurred_at=occurred_at,
                run_id=run_id,
                last_error=None,
                details={
                    "users": str(len(user_snapshots)),
                    "groups": str(len(group_snapshots)),
                    "memberships": str(len(group_memberships)),
                },
            )
            self.store.append_audit_event(
                event_type="SYNC_RUN_COMPLETED",
                actor=actor,
                subject_id=provider_id.value,
                payload={
                    "provider": provider_id.value,
                    "direction": SyncDirection.INBOUND.value,
                    "run_id": run_id,
                    "users": len(user_snapshots),
                    "groups": len(group_snapshots),
                    "memberships": len(group_memberships),
                },
                occurred_at=occurred_at,
            )
            return {
                "status": "success",
                "run_id": run_id,
                "users": len(user_snapshots),
                "groups": len(group_snapshots),
                "memberships": len(group_memberships),
            }
        except Exception as exc:
            self._record_sync_state(
                provider_id=provider_id,
                direction=SyncDirection.INBOUND,
                status=SyncRunStatus.FAILED,
                occurred_at=occurred_at,
                run_id=run_id,
                last_error=str(exc),
                details={"actor": actor},
            )
            self.store.append_audit_event(
                event_type="SYNC_RUN_FAILED",
                actor=actor,
                subject_id=provider_id.value,
                payload={
                    "provider": provider_id.value,
                    "direction": SyncDirection.INBOUND.value,
                    "run_id": run_id,
                    "error": str(exc),
                },
                occurred_at=occurred_at,
            )
            raise

    def _sync_provider_outbound(
        self,
        *,
        provider_id: ProviderId,
        actor: str,
        occurred_at: datetime,
        user_ids: set[str] | None = None,
        force_retry: bool = True,
    ) -> dict[str, object]:
        config = self.iam_config.providers.get(provider_id)
        if config is None or not config.outbound_enabled:
            raise DomainValidationError(f"Outbound sync is not enabled for provider '{provider_id.value}'.")
        run_id = self._sync_run_id(provider_id, SyncDirection.OUTBOUND, occurred_at)
        self._record_sync_state(
            provider_id=provider_id,
            direction=SyncDirection.OUTBOUND,
            status=SyncRunStatus.RUNNING,
            occurred_at=occurred_at,
            run_id=run_id,
            last_error=None,
            details={"actor": actor},
        )
        self.store.append_audit_event(
            event_type="SYNC_RUN_STARTED",
            actor=actor,
            subject_id=provider_id.value,
            payload={"provider": provider_id.value, "direction": SyncDirection.OUTBOUND.value, "run_id": run_id},
            occurred_at=occurred_at,
        )
        try:
            target_users = self.store.list_users()
            if user_ids is not None:
                target_users = [user for user in target_users if user.user_id in user_ids]
            staged_user_actions = 0
            for user in target_users:
                if self._stage_provider_user_actions(
                    provider_id=provider_id,
                    user=user,
                    actor=actor,
                    occurred_at=occurred_at,
                    run_id=run_id,
                ):
                    staged_user_actions += 1

            user_action_results = self._process_provider_action_queue(
                provider_id=provider_id,
                actor=actor,
                occurred_at=occurred_at,
                run_id=run_id,
                action_types=(
                    ProviderActionType.UPSERT_USER,
                    ProviderActionType.REACTIVATE_USER,
                    ProviderActionType.DEACTIVATE_USER,
                ),
                force_retry=force_retry,
            )

            desired_group_memberships = self._desired_group_memberships(provider_id)
            matched_bindings: list[ProviderProjectionBinding] = []
            for user in target_users:
                link = self.store.get_external_identity_link(user_id=user.user_id, provider_id=provider_id)
                if link is None or link.external_id is None or user.status != UserStatus.ACTIVE:
                    continue
                for rule in self._matching_projection_rules_for_user(user=user, provider_id=provider_id):
                    matched_bindings.append(
                        ProviderProjectionBinding(
                            provider_id=provider_id,
                            user_id=user.user_id,
                            target_type=ProjectionTargetType.GROUP,
                            target_id=rule.target_id,
                            binding_key=rule.rule_id,
                            desired_hash=self._hash_values([link.external_id]),
                            observed_hash=None,
                            status="pending",
                            last_reconciled_at=None,
                            last_correlation_id=run_id,
                        )
                    )

            staged_group_actions = 0
            for group_external_id, desired_member_external_ids in sorted(desired_group_memberships.items()):
                self._enqueue_provider_action(
                    provider_id=provider_id,
                    action_type=ProviderActionType.RECONCILE_GROUP_MEMBERSHIP,
                    idempotency_key=f"group:{group_external_id}:membership",
                    subject_id=group_external_id,
                    correlation_id=run_id,
                    occurred_at=occurred_at,
                    payload={
                        "group_external_id": group_external_id,
                        "members": ",".join(sorted(desired_member_external_ids)),
                    },
                    actor=actor,
                )
                staged_group_actions += 1

            group_action_results = self._process_provider_action_queue(
                provider_id=provider_id,
                actor=actor,
                occurred_at=occurred_at,
                run_id=run_id,
                action_types=(ProviderActionType.RECONCILE_GROUP_MEMBERSHIP,),
                force_retry=force_retry,
            )

            connector = self._require_connector(provider_id)
            for binding in matched_bindings:
                link = self.store.get_external_identity_link(user_id=binding.user_id, provider_id=provider_id)
                if link is None or link.external_id is None:
                    continue
                group_action = self.store.get_provider_action(
                    provider_id=provider_id,
                    idempotency_key=f"group:{binding.target_id}:membership",
                )
                observed_member_ids = connector.list_group_members(binding.target_id)
                self.store.upsert_projection_binding(
                    ProviderProjectionBinding(
                        provider_id=binding.provider_id,
                        user_id=binding.user_id,
                        target_type=binding.target_type,
                        target_id=binding.target_id,
                        binding_key=binding.binding_key,
                        desired_hash=binding.desired_hash,
                        observed_hash=self._hash_values(sorted(observed_member_ids)),
                        status=(
                            "in_sync"
                            if link.external_id in observed_member_ids
                            else group_action.status.value if group_action else "pending"
                        ),
                        last_reconciled_at=occurred_at,
                        last_correlation_id=run_id,
                    )
                )
            self._recalculate_provider_drift(provider_id=provider_id, occurred_at=occurred_at)
            self._record_sync_state(
                provider_id=provider_id,
                direction=SyncDirection.OUTBOUND,
                status=SyncRunStatus.SUCCESS,
                occurred_at=occurred_at,
                run_id=run_id,
                last_error=None,
                details={
                    "staged_user_actions": str(staged_user_actions),
                    "processed_user_actions": str(user_action_results["processed"]),
                    "staged_group_actions": str(staged_group_actions),
                    "processed_group_actions": str(group_action_results["processed"]),
                },
            )
            self.store.append_audit_event(
                event_type="SYNC_RUN_COMPLETED",
                actor=actor,
                subject_id=provider_id.value,
                payload={
                    "provider": provider_id.value,
                    "direction": SyncDirection.OUTBOUND.value,
                    "run_id": run_id,
                    "staged_user_actions": staged_user_actions,
                    "processed_user_actions": user_action_results["processed"],
                    "staged_group_actions": staged_group_actions,
                    "processed_group_actions": group_action_results["processed"],
                },
                occurred_at=occurred_at,
            )
            return {
                "status": "success",
                "run_id": run_id,
                "staged_user_actions": staged_user_actions,
                "processed_user_actions": user_action_results["processed"],
                "staged_group_actions": staged_group_actions,
                "processed_group_actions": group_action_results["processed"],
            }
        except Exception as exc:
            self._record_sync_state(
                provider_id=provider_id,
                direction=SyncDirection.OUTBOUND,
                status=SyncRunStatus.FAILED,
                occurred_at=occurred_at,
                run_id=run_id,
                last_error=str(exc),
                details={"actor": actor},
            )
            self.store.append_audit_event(
                event_type="SYNC_RUN_FAILED",
                actor=actor,
                subject_id=provider_id.value,
                payload={
                    "provider": provider_id.value,
                    "direction": SyncDirection.OUTBOUND.value,
                    "run_id": run_id,
                    "error": str(exc),
                },
                occurred_at=occurred_at,
            )
            raise

    def _stage_provider_user_actions(
        self,
        *,
        provider_id: ProviderId,
        user: UserRecord,
        actor: str,
        occurred_at: datetime,
        run_id: str,
    ) -> bool:
        config = self.iam_config.providers[provider_id]
        link = self.store.get_external_identity_link(user_id=user.user_id, provider_id=provider_id)
        if user.status == UserStatus.TERMINATED:
            if link is None:
                return False
            self._enqueue_provider_action(
                provider_id=provider_id,
                action_type=ProviderActionType.DEACTIVATE_USER,
                idempotency_key=f"user:{user.user_id}:deactivate",
                subject_id=user.user_id,
                correlation_id=run_id,
                occurred_at=occurred_at,
                external_id=link.external_id,
                payload={
                    "external_id": link.external_id,
                    "reason": "canonical lifecycle terminated",
                },
                actor=actor,
            )
            return True

        desired = self._build_desired_provider_user(user=user, provider_id=provider_id)
        if link is None and not config.auto_create_users:
            return False
        staged = False
        if link is not None and link.status == ExternalIdentityStatus.INACTIVE:
            self._enqueue_provider_action(
                provider_id=provider_id,
                action_type=ProviderActionType.REACTIVATE_USER,
                idempotency_key=f"user:{user.user_id}:reactivate",
                subject_id=user.user_id,
                correlation_id=run_id,
                occurred_at=occurred_at,
                external_id=link.external_id,
                payload={
                    "external_id": link.external_id,
                    "reason": "canonical lifecycle active",
                },
                actor=actor,
            )
            staged = True
        if link is None or link.last_outbound_hash != desired.desired_hash() or link.status != ExternalIdentityStatus.ACTIVE:
            self._enqueue_provider_action(
                provider_id=provider_id,
                action_type=ProviderActionType.UPSERT_USER,
                idempotency_key=f"user:{user.user_id}:upsert",
                subject_id=user.user_id,
                correlation_id=run_id,
                occurred_at=occurred_at,
                external_id=link.external_id if link else None,
                payload=self._serialize_desired_provider_user(desired),
                actor=actor,
            )
            staged = True
        return staged

    def _enqueue_provider_action(
        self,
        *,
        provider_id: ProviderId,
        action_type: ProviderActionType,
        idempotency_key: str,
        subject_id: str,
        correlation_id: str,
        occurred_at: datetime,
        payload: dict[str, str],
        actor: str,
        external_id: str | None = None,
    ) -> ProviderActionRecord:
        payload_items = tuple(sorted(payload.items()))
        existing = self.store.get_provider_action(provider_id=provider_id, idempotency_key=idempotency_key)
        if existing is None:
            action = self.store.create_provider_action(
                ProviderActionRecord(
                    action_id=None,
                    provider_id=provider_id,
                    action_type=action_type,
                    idempotency_key=idempotency_key,
                    subject_id=subject_id,
                    correlation_id=correlation_id,
                    status=ProviderActionStatus.PENDING,
                    attempt_count=0,
                    payload=payload_items,
                    external_id=external_id,
                    next_attempt_at=occurred_at,
                    created_at=occurred_at,
                    updated_at=occurred_at,
                )
            )
            self.store.append_audit_event(
                event_type="PROVIDER_ACTION_QUEUED",
                actor=actor,
                subject_id=subject_id,
                payload={
                    "provider": provider_id.value,
                    "action_id": action.action_id,
                    "requested_action": action_type.value,
                    "idempotency_key": idempotency_key,
                    "payload": payload,
                },
                occurred_at=occurred_at,
            )
            return action

        same_payload = (
            existing.action_type == action_type
            and existing.payload == payload_items
            and existing.external_id == external_id
        )
        if same_payload and existing.status == ProviderActionStatus.SUCCEEDED:
            return existing

        updated = ProviderActionRecord(
            action_id=existing.action_id,
            provider_id=provider_id,
            action_type=action_type,
            idempotency_key=idempotency_key,
            subject_id=subject_id,
            correlation_id=correlation_id,
            status=ProviderActionStatus.PENDING,
            attempt_count=existing.attempt_count if same_payload else 0,
            payload=payload_items,
            external_id=external_id,
            next_attempt_at=occurred_at,
            last_attempted_at=existing.last_attempted_at,
            last_error=None,
            created_at=existing.created_at,
            updated_at=occurred_at,
        )
        self.store.update_provider_action(updated)
        self.store.append_audit_event(
            event_type="PROVIDER_ACTION_QUEUED",
            actor=actor,
            subject_id=subject_id,
            payload={
                "provider": provider_id.value,
                "action_id": existing.action_id,
                "requested_action": action_type.value,
                "idempotency_key": idempotency_key,
                "payload": payload,
                "requeued": True,
            },
            occurred_at=occurred_at,
        )
        return updated

    def _process_provider_action_queue(
        self,
        *,
        provider_id: ProviderId,
        actor: str,
        occurred_at: datetime,
        run_id: str,
        action_types: tuple[ProviderActionType, ...],
        force_retry: bool,
    ) -> dict[str, int]:
        processed = 0
        succeeded = 0
        retried = 0
        failed = 0
        queued_actions = self.store.list_provider_actions(
            provider_id=provider_id,
            statuses=(ProviderActionStatus.PENDING, ProviderActionStatus.RETRY_SCHEDULED),
        )
        for action in queued_actions:
            if action.action_type not in action_types:
                continue
            if (
                action.status == ProviderActionStatus.RETRY_SCHEDULED
                and not force_retry
                and action.next_attempt_at is not None
                and action.next_attempt_at > occurred_at
            ):
                continue
            processed += 1
            processing = ProviderActionRecord(
                action_id=action.action_id,
                provider_id=action.provider_id,
                action_type=action.action_type,
                idempotency_key=action.idempotency_key,
                subject_id=action.subject_id,
                correlation_id=run_id,
                status=ProviderActionStatus.PROCESSING,
                attempt_count=action.attempt_count,
                payload=action.payload,
                external_id=action.external_id,
                next_attempt_at=action.next_attempt_at,
                last_attempted_at=occurred_at,
                last_error=action.last_error,
                created_at=action.created_at,
                updated_at=occurred_at,
            )
            self.store.update_provider_action(processing)
            result = self._execute_provider_action(
                action=processing,
                actor=actor,
                occurred_at=occurred_at,
                correlation_id=run_id,
            )
            attempts = action.attempt_count + 1
            if result.success:
                succeeded += 1
                self.store.update_provider_action(
                    ProviderActionRecord(
                        action_id=processing.action_id,
                        provider_id=processing.provider_id,
                        action_type=processing.action_type,
                        idempotency_key=processing.idempotency_key,
                        subject_id=processing.subject_id,
                        correlation_id=run_id,
                        status=ProviderActionStatus.SUCCEEDED,
                        attempt_count=attempts,
                        payload=processing.payload,
                        external_id=result.external_id or processing.external_id,
                        next_attempt_at=None,
                        last_attempted_at=occurred_at,
                        last_error=None,
                        created_at=processing.created_at,
                        updated_at=occurred_at,
                    )
                )
            else:
                retry_status = (
                    ProviderActionStatus.FAILED
                    if attempts >= self.MAX_PROVIDER_ACTION_ATTEMPTS
                    else ProviderActionStatus.RETRY_SCHEDULED
                )
                if retry_status == ProviderActionStatus.RETRY_SCHEDULED:
                    retried += 1
                else:
                    failed += 1
                self.store.update_provider_action(
                    ProviderActionRecord(
                        action_id=processing.action_id,
                        provider_id=processing.provider_id,
                        action_type=processing.action_type,
                        idempotency_key=processing.idempotency_key,
                        subject_id=processing.subject_id,
                        correlation_id=run_id,
                        status=retry_status,
                        attempt_count=attempts,
                        payload=processing.payload,
                        external_id=processing.external_id,
                        next_attempt_at=(
                            occurred_at + timedelta(seconds=self._provider_action_retry_delay_seconds(attempts))
                            if retry_status == ProviderActionStatus.RETRY_SCHEDULED
                            else None
                        ),
                        last_attempted_at=occurred_at,
                        last_error=result.error or "provider action failed",
                        created_at=processing.created_at,
                        updated_at=occurred_at,
                    )
                )
            self.store.append_audit_event(
                event_type="PROVIDER_ACTION_RESULT",
                actor=actor,
                subject_id=processing.subject_id,
                payload={
                    "provider": provider_id.value,
                    "action_id": processing.action_id,
                    "requested_action": processing.action_type.value,
                    "attempt_count": attempts,
                    "result": result.to_dict(),
                },
                occurred_at=occurred_at,
            )
        return {
            "processed": processed,
            "succeeded": succeeded,
            "retried": retried,
            "failed": failed,
        }

    def _execute_provider_action(
        self,
        *,
        action: ProviderActionRecord,
        actor: str,
        occurred_at: datetime,
        correlation_id: str,
    ) -> object:
        connector = self._require_connector(action.provider_id)
        payload = dict(action.payload)
        if action.action_type == ProviderActionType.UPSERT_USER:
            desired = self._deserialize_desired_provider_user(action.provider_id, payload)
            result = connector.upsert_user(desired, correlation_id=correlation_id)
            if result.success and result.external_id is not None:
                link = self.store.get_external_identity_link(
                    user_id=desired.user_id,
                    provider_id=action.provider_id,
                )
                self.store.upsert_external_identity_link(
                    ExternalIdentityLink(
                        user_id=desired.user_id,
                        provider_id=action.provider_id,
                        external_id=result.external_id,
                        external_username=desired.username,
                        email=desired.email,
                        status=ExternalIdentityStatus.ACTIVE,
                        last_synced_at=occurred_at,
                        last_profile_hash=link.last_profile_hash if link else None,
                        last_outbound_hash=desired.desired_hash(),
                        metadata=self._desired_metadata(desired),
                    )
                )
            return result

        if action.action_type == ProviderActionType.DEACTIVATE_USER:
            result = connector.deactivate_user(
                external_id=payload["external_id"],
                correlation_id=correlation_id,
                reason=payload["reason"],
            )
            if result.success:
                link = self.store.get_external_identity_link(
                    user_id=action.subject_id,
                    provider_id=action.provider_id,
                )
                if link is not None:
                    self.store.upsert_external_identity_link(
                        ExternalIdentityLink(
                            user_id=link.user_id,
                            provider_id=link.provider_id,
                            external_id=link.external_id,
                            external_username=link.external_username,
                            email=link.email,
                            status=ExternalIdentityStatus.INACTIVE,
                            last_synced_at=occurred_at,
                            last_profile_hash=link.last_profile_hash,
                            last_outbound_hash=link.last_outbound_hash,
                            metadata=link.metadata,
                        )
                    )
            return result

        if action.action_type == ProviderActionType.REACTIVATE_USER:
            result = connector.reactivate_user(
                external_id=payload["external_id"],
                correlation_id=correlation_id,
                reason=payload["reason"],
            )
            if result.success:
                link = self.store.get_external_identity_link(
                    user_id=action.subject_id,
                    provider_id=action.provider_id,
                )
                if link is not None:
                    self.store.upsert_external_identity_link(
                        ExternalIdentityLink(
                            user_id=link.user_id,
                            provider_id=link.provider_id,
                            external_id=link.external_id,
                            external_username=link.external_username,
                            email=link.email,
                            status=ExternalIdentityStatus.ACTIVE,
                            last_synced_at=occurred_at,
                            last_profile_hash=link.last_profile_hash,
                            last_outbound_hash=link.last_outbound_hash,
                            metadata=link.metadata,
                        )
                    )
            return result

        result = connector.reconcile_group_memberships(
            group_external_id=payload["group_external_id"],
            desired_member_external_ids=set(
                item for item in payload.get("members", "").split(",") if item
            ),
            correlation_id=correlation_id,
        )
        self.store.append_audit_event(
            event_type="PROVIDER_GROUP_RECONCILED",
            actor=actor,
            subject_id=payload["group_external_id"],
            payload={
                "provider": action.provider_id.value,
                "result": result.to_dict(),
            },
            occurred_at=occurred_at,
        )
        return result

    def _serialize_desired_provider_user(self, desired: DesiredProviderUser) -> dict[str, str]:
        payload = {
            "user_id": desired.user_id,
            "username": desired.username,
            "display_name": desired.display_name,
            "status": desired.status,
        }
        if desired.external_id:
            payload["external_id"] = desired.external_id
        if desired.email:
            payload["email"] = desired.email
        if desired.department:
            payload["department"] = desired.department
        if desired.manager_external_id:
            payload["manager_external_id"] = desired.manager_external_id
        for key, value in desired.attributes:
            payload[f"attr:{key}"] = value
        return payload

    def _deserialize_desired_provider_user(
        self,
        provider_id: ProviderId,
        payload: dict[str, str],
    ) -> DesiredProviderUser:
        return DesiredProviderUser(
            user_id=payload["user_id"],
            provider_id=provider_id,
            external_id=payload.get("external_id"),
            username=payload["username"],
            email=payload.get("email"),
            display_name=payload["display_name"],
            department=payload.get("department"),
            manager_external_id=payload.get("manager_external_id"),
            status=payload["status"],
            attributes=tuple(
                sorted(
                    (key.removeprefix("attr:"), value)
                    for key, value in payload.items()
                    if key.startswith("attr:")
                )
            ),
        )

    def _reconcile_user_to_outbound_providers(
        self,
        *,
        user_id: str,
        actor: str,
        occurred_at: datetime,
        reason: str,
    ) -> None:
        if not self.connectors:
            return
        for provider_id, config in sorted(self.iam_config.providers.items(), key=lambda item: item[0].value):
            if not config.enabled or not config.outbound_enabled or provider_id not in self.connectors:
                continue
            self._sync_provider_outbound(
                provider_id=provider_id,
                actor=actor,
                occurred_at=occurred_at,
                user_ids={user_id},
                force_retry=False,
            )
            log_structured(
                self.logger,
                "provider_reconciled",
                user_id=user_id,
                provider=provider_id.value,
                reason=reason,
                actor=actor,
            )

    def _recalculate_provider_drift(self, *, provider_id: ProviderId, occurred_at: datetime) -> None:
        connector = self._require_connector(provider_id)
        active_drift_ids: set[str] = set()
        observed_user_status = {snapshot.external_id: snapshot.status for snapshot in connector.fetch_users()}
        desired_group_memberships = self._desired_group_memberships(provider_id)
        observed_group_memberships: dict[str, set[str]] = {}
        for membership in connector.fetch_group_memberships():
            observed_group_memberships.setdefault(membership.group_external_id, set()).add(
                membership.member_external_id
            )
        for group_external_id in sorted(set(desired_group_memberships) | set(observed_group_memberships)):
            desired = desired_group_memberships.get(group_external_id, set())
            observed = observed_group_memberships.get(group_external_id, set())
            if desired == observed:
                continue
            drift_id = f"{provider_id.value}:group:{group_external_id}:membership"
            self.store.upsert_drift_record(
                DriftRecord(
                    drift_id=drift_id,
                    provider_id=provider_id,
                    entity_type="group",
                    entity_id=group_external_id,
                    drift_kind="membership",
                    status=DriftStatus.OPEN,
                    detected_at=occurred_at,
                    updated_at=occurred_at,
                    desired_state=(("members", ",".join(sorted(desired))),),
                    observed_state=(("members", ",".join(sorted(observed))),),
                )
            )
            active_drift_ids.add(drift_id)
        for link in self.store.list_external_identity_links():
            if link.provider_id != provider_id:
                continue
            user = self.store.get_user(link.user_id)
            if user is None:
                continue
            desired_status = "inactive" if user.status == UserStatus.TERMINATED else "active"
            observed_status = observed_user_status.get(link.external_id)
            if observed_status is None or observed_status == desired_status:
                continue
            drift_id = f"{provider_id.value}:user:{link.external_id}:status"
            self.store.upsert_drift_record(
                DriftRecord(
                    drift_id=drift_id,
                    provider_id=provider_id,
                    entity_type="user",
                    entity_id=user.user_id,
                    drift_kind="status",
                    status=DriftStatus.OPEN,
                    detected_at=occurred_at,
                    updated_at=occurred_at,
                    desired_state=(("status", desired_status),),
                    observed_state=(("status", observed_status),),
                )
            )
            active_drift_ids.add(drift_id)
        self.store.resolve_drift_records(
            provider_id=provider_id,
            active_drift_ids=active_drift_ids,
            occurred_at=occurred_at,
        )

    def _find_or_create_user_from_snapshot(
        self,
        *,
        snapshot: object,
        actor: str,
        occurred_at: datetime,
    ) -> UserRecord:
        existing_user_id = self.store.find_user_id_by_external_identity(
            provider_id=snapshot.provider_id,
            external_id=snapshot.external_id,
        )
        if existing_user_id:
            return self._require_user(existing_user_id)
        if snapshot.email:
            existing_user = self.store.get_user_by_email(snapshot.email.lower())
            if existing_user is not None:
                return existing_user
        generated_user_id = self._generate_user_id(snapshot.provider_id.value, snapshot.email or snapshot.username)
        if self.store.get_user(generated_user_id) is not None:
            generated_user_id = self._generate_user_id(
                snapshot.provider_id.value,
                f"{snapshot.email or snapshot.username}-{snapshot.external_id}",
            )
        imported_user = UserRecord(
            user_id=generated_user_id,
            name=snapshot.display_name or snapshot.username,
            email=snapshot.email.lower() if snapshot.email else None,
            department=snapshot.department or "Unassigned",
            role="external_identity_only",
            manager="unassigned",
            status=UserStatus.ACTIVE,
            created_at=occurred_at,
            updated_at=occurred_at,
        )
        with self.store.transaction():
            self.store.create_user(imported_user)
            self.store.append_audit_event(
                event_type="USER_IMPORTED_FROM_PROVIDER",
                actor=actor,
                subject_id=imported_user.user_id,
                payload={
                    "provider": snapshot.provider_id.value,
                    "external_id": snapshot.external_id,
                    "user": imported_user.to_dict(),
                },
                occurred_at=occurred_at,
            )
        return imported_user

    def _provider_relationships_from_snapshot(
        self,
        *,
        snapshot: object,
        canonical_user_id: str,
        provider_id: ProviderId,
        external_user_map: dict[str, str],
        occurred_at: datetime,
    ) -> list[RelationshipTuple]:
        relationships: list[RelationshipTuple] = []
        source = f"provider_sync:{provider_id.value}"
        if snapshot.org_unit_name:
            org_unit = self._ensure_org_unit(
                provider_id=provider_id,
                name=snapshot.org_unit_name,
                occurred_at=occurred_at,
            )
            relationships.append(
                RelationshipTuple(
                    subject_type=PrincipalType.USER,
                    subject_id=canonical_user_id,
                    relation="belongs_to_org_unit",
                    object_type=PrincipalType.ORG_UNIT,
                    object_id=org_unit.org_unit_id,
                    source=source,
                    provider_id=provider_id,
                    created_at=occurred_at,
                    updated_at=occurred_at,
                )
            )
        if snapshot.manager_external_id and snapshot.manager_external_id in external_user_map:
            manager_user_id = external_user_map[snapshot.manager_external_id]
            relationships.extend(
                [
                    RelationshipTuple(
                        subject_type=PrincipalType.USER,
                        subject_id=canonical_user_id,
                        relation="reports_to",
                        object_type=PrincipalType.USER,
                        object_id=manager_user_id,
                        source=source,
                        provider_id=provider_id,
                        created_at=occurred_at,
                        updated_at=occurred_at,
                    ),
                    RelationshipTuple(
                        subject_type=PrincipalType.USER,
                        subject_id=manager_user_id,
                        relation="manages",
                        object_type=PrincipalType.USER,
                        object_id=canonical_user_id,
                        source=source,
                        provider_id=provider_id,
                        created_at=occurred_at,
                        updated_at=occurred_at,
                    ),
                ]
            )
        return relationships

    def _provider_group_memberships(
        self,
        *,
        provider_id: ProviderId,
        group_snapshots: tuple[object, ...],
        membership_snapshots: tuple[object, ...],
        external_user_map: dict[str, str],
        occurred_at: datetime,
    ) -> list[GroupMembership]:
        group_mapping = {
            snapshot.external_id: self._ensure_canonical_group(
                provider_id=provider_id,
                external_id=snapshot.external_id,
                display_name=snapshot.display_name,
                description=snapshot.description,
                occurred_at=occurred_at,
            ).group_id
            for snapshot in group_snapshots
        }
        memberships: list[GroupMembership] = []
        source = f"provider_sync:{provider_id.value}"
        for membership in membership_snapshots:
            canonical_group_id = group_mapping.get(membership.group_external_id)
            canonical_user_id = external_user_map.get(membership.member_external_id)
            if canonical_group_id is None or canonical_user_id is None:
                continue
            memberships.append(
                GroupMembership(
                    group_id=canonical_group_id,
                    member_type=GroupMemberType.USER,
                    member_id=canonical_user_id,
                    source=source,
                    provider_id=provider_id,
                    created_at=occurred_at,
                    updated_at=occurred_at,
                )
            )
        return memberships

    def _merge_user_from_authority(
        self,
        *,
        user: UserRecord,
        occurred_at: datetime,
    ) -> tuple[UserRecord, list[dict[str, object]]]:
        links = self.store.list_external_identity_links(user_id=user.user_id)
        provider_profiles = {link.provider_id.value: dict(link.metadata) for link in links}
        current_fields = {
            "name": user.name,
            "department": user.department,
            "manager": user.manager,
            "email": user.email,
            "status": user.status.value,
        }
        merged = dict(current_fields)
        decisions: list[dict[str, object]] = []
        for field_name, rule in self.iam_config.field_authority.items():
            selected_source = CONTROL_PLANE_SOURCE
            selected_value = current_fields.get(field_name)
            ordered_candidates: list[tuple[str, str]] = []
            for precedence_rank, source in enumerate(rule.precedence):
                if source == CONTROL_PLANE_SOURCE:
                    value = current_fields.get(field_name)
                else:
                    value = provider_profiles.get(source, {}).get(field_name)
                if value is None or not str(value).strip():
                    continue
                ordered_candidates.append((source, str(value).strip()))
                selected_source = source
                selected_value = str(value).strip()
                self.store.upsert_user_field_source(
                    user_id=user.user_id,
                    field_name=field_name,
                    source=selected_source,
                    source_value=selected_value,
                    observed_at=occurred_at,
                    precedence_rank=precedence_rank,
                )
                break
            if selected_value is None:
                continue
            if field_name == "email":
                selected_value = selected_value.lower()
            if field_name == "manager" and selected_source != CONTROL_PLANE_SOURCE:
                mapped_user_id = self.store.find_user_id_by_external_identity(
                    provider_id=ProviderId(selected_source),
                    external_id=selected_value,
                )
                if mapped_user_id is not None:
                    selected_value = mapped_user_id
            merged[field_name] = selected_value
            distinct_values = {candidate[1] for candidate in ordered_candidates}
            if len(distinct_values) > 1:
                decisions.append(
                    {
                        "field": field_name,
                        "selected_source": selected_source,
                        "selected_value": selected_value,
                        "candidates": [
                            {"source": source, "value": value} for source, value in ordered_candidates
                        ],
                    }
                )
        updated_user = UserRecord(
            user_id=user.user_id,
            name=str(merged["name"]),
            email=merged.get("email"),
            department=str(merged["department"]),
            role=user.role,
            manager=str(merged["manager"]),
            status=user.status,
            created_at=user.created_at,
            updated_at=occurred_at if merged != current_fields else user.updated_at,
            terminated_at=user.terminated_at,
        )
        return updated_user, decisions

    def _matching_projection_rules_for_user(
        self,
        *,
        user: UserRecord,
        provider_id: ProviderId,
    ) -> list[ProjectionRule]:
        effective_access = self._effective_permission_set(user.user_id)
        group_ids = self._expanded_group_ids(user.user_id)
        matches: list[ProjectionRule] = []
        for rule in self.iam_config.projection_rules:
            if rule.provider_id != provider_id:
                continue
            if rule.source_type.value == "role" and rule.role_id == user.role:
                matches.append(rule)
            elif rule.source_type.value == "group" and rule.canonical_group_id in group_ids:
                matches.append(rule)
            elif rule.source_type.value == "permission" and rule.permission_grant in effective_access:
                matches.append(rule)
        return matches

    def _desired_group_memberships(self, provider_id: ProviderId) -> dict[str, set[str]]:
        desired: dict[str, set[str]] = {}
        for user in self.store.list_users():
            if user.status != UserStatus.ACTIVE:
                continue
            link = self.store.get_external_identity_link(user_id=user.user_id, provider_id=provider_id)
            if link is None:
                continue
            for rule in self._matching_projection_rules_for_user(user=user, provider_id=provider_id):
                desired.setdefault(rule.target_id, set()).add(link.external_id)
        return desired

    def _build_desired_provider_user(self, *, user: UserRecord, provider_id: ProviderId) -> DesiredProviderUser:
        link = self.store.get_external_identity_link(user_id=user.user_id, provider_id=provider_id)
        metadata = dict(link.metadata) if link else {}
        manager_external_id = None
        manager_user = self.store.get_user(user.manager) if user.manager and self.store.get_user(user.manager) else None
        if manager_user is not None:
            manager_link = self.store.get_external_identity_link(user_id=manager_user.user_id, provider_id=provider_id)
            manager_external_id = manager_link.external_id if manager_link else None
        attributes: list[tuple[str, str]] = []
        org_unit_relationships = [
            relationship
            for relationship in self.store.list_relationships(subject_id=user.user_id)
            if relationship.relation == "belongs_to_org_unit"
            and relationship.object_type == PrincipalType.ORG_UNIT
        ]
        if org_unit_relationships:
            org_unit = self.store.get_org_unit(org_unit_relationships[0].object_id)
            if org_unit is not None:
                attributes.append(("org_unit", org_unit.name))
        for field_name, rule in self.iam_config.field_authority.items():
            if provider_id not in rule.writeback_providers:
                continue
            if field_name == "department" and user.department:
                metadata["department"] = user.department
            elif field_name == "name" and user.name:
                metadata["name"] = user.name
            elif field_name == "email" and user.email:
                metadata["email"] = user.email
        username = link.external_username if link and link.external_username else user.email or f"{user.user_id}@local.example"
        return DesiredProviderUser(
            user_id=user.user_id,
            provider_id=provider_id,
            external_id=link.external_id if link else None,
            username=username,
            email=user.email,
            display_name=user.display_name,
            department=user.department if provider_id in self.iam_config.field_authority["department"].writeback_providers else metadata.get("department"),
            manager_external_id=manager_external_id,
            status="inactive" if user.status == UserStatus.TERMINATED else "active",
            attributes=tuple(sorted(attributes)),
        )

    def _effective_permission_set(self, user_id: str) -> set[PermissionGrant]:
        grants = {grant.to_permission_grant() for grant in self.provisioner.list_access(user_id)}
        grants.update(
            PermissionGrant(
                app_id=str(item["app"]),
                resource_type=item["resource_type"],
                resource_id=item["resource_id"],
                permission=str(item["permission"]),
            )
            for item in self.authorization.relationship_derived_access(user_id)
        )
        return grants

    def _expanded_group_ids(self, user_id: str) -> set[str]:
        memberships = self.store.list_group_memberships(member_id=user_id)
        expanded = {membership.group_id for membership in memberships}
        changed = True
        all_memberships = self.store.list_group_memberships()
        while changed:
            changed = False
            for membership in all_memberships:
                if membership.member_type != GroupMemberType.GROUP:
                    continue
                if membership.member_id not in expanded or membership.group_id in expanded:
                    continue
                expanded.add(membership.group_id)
                changed = True
        return expanded

    def _ensure_canonical_group(
        self,
        *,
        provider_id: ProviderId,
        external_id: str,
        display_name: str,
        description: str | None,
        occurred_at: datetime,
    ) -> GroupRecord:
        mapping = self._inbound_group_mapping(provider_id=provider_id, external_group_id=external_id)
        if mapping is None:
            group_id = f"{provider_id.value}:group:{external_id}"
            group_name = display_name
            group_description = description
        else:
            group_id = mapping.canonical_group_id
            group_name = mapping.display_name
            group_description = mapping.description
        existing = self.store.get_group(group_id)
        group = GroupRecord(
            group_id=group_id,
            name=group_name,
            description=group_description,
            source=f"provider_sync:{provider_id.value}",
            provider_id=provider_id,
            external_id=external_id,
            org_unit_id=None,
            created_at=existing.created_at if existing else occurred_at,
            updated_at=occurred_at,
        )
        self.store.upsert_group(group)
        return group

    def _ensure_org_unit(self, *, provider_id: ProviderId, name: str, occurred_at: datetime) -> OrgUnitRecord:
        existing = self.store.find_org_unit_by_name(name)
        if existing is not None:
            return existing
        org_unit = OrgUnitRecord(
            org_unit_id=self._slugify(name),
            name=name,
            parent_org_unit_id=None,
            source=f"provider_sync:{provider_id.value}",
            provider_id=provider_id,
            external_id=None,
            created_at=occurred_at,
            updated_at=occurred_at,
        )
        self.store.upsert_org_unit(org_unit)
        return org_unit

    def _record_sync_state(
        self,
        *,
        provider_id: ProviderId,
        direction: SyncDirection,
        status: SyncRunStatus,
        occurred_at: datetime,
        run_id: str,
        last_error: str | None,
        details: dict[str, str],
    ) -> None:
        existing = {
            (state.provider_id, state.direction): state
            for state in self.store.list_sync_states()
        }.get((provider_id, direction))
        self.store.upsert_sync_state(
            SyncState(
                provider_id=provider_id,
                direction=direction,
                status=status,
                last_started_at=occurred_at if status == SyncRunStatus.RUNNING else existing.last_started_at if existing else occurred_at,
                last_completed_at=occurred_at if status != SyncRunStatus.RUNNING else existing.last_completed_at if existing else None,
                last_success_at=occurred_at if status == SyncRunStatus.SUCCESS else existing.last_success_at if existing else None,
                cursor=existing.cursor if existing else None,
                last_error=last_error,
                run_id=run_id,
                details=tuple(sorted(details.items())),
            )
        )

    def _reconcile_role_access(
        self,
        *,
        user_id: str,
        target_role: str,
        actor: str,
        occurred_at: datetime,
    ) -> None:
        expected = self.catalog.permissions_for_role(target_role)
        current_role_grants = {
            grant.to_permission_grant(): grant
            for grant in self.provisioner.list_access(user_id, source=AccessSource.ROLE)
        }
        to_add = expected.difference(current_role_grants.keys())
        to_remove = set(current_role_grants.keys()).difference(expected)

        for permission_grant in sorted(to_add, key=self._permission_sort_key):
            self._grant_access(
                user_id=user_id,
                permission_grant=permission_grant,
                source=AccessSource.ROLE,
                actor=actor,
                occurred_at=occurred_at,
                granted_by=actor,
                reason=f"role:{target_role}",
            )

        for permission_grant in sorted(to_remove, key=self._permission_sort_key):
            self._revoke_access(
                grant=current_role_grants[permission_grant],
                actor=actor,
                occurred_at=occurred_at,
                reason=f"role_reconciliation:{target_role}",
            )

    def _grant_access(
        self,
        *,
        user_id: str,
        permission_grant: PermissionGrant,
        source: AccessSource,
        actor: str,
        occurred_at: datetime,
        granted_by: str | None,
        reason: str | None,
    ) -> None:
        grant = ProvisionedAccess(
            user_id=user_id,
            app_id=permission_grant.app_id,
            resource_type=permission_grant.resource_type,
            resource_id=permission_grant.resource_id,
            permission=permission_grant.permission,
            source=source,
            granted_at=occurred_at,
            expires_at=None,
            granted_by=granted_by,
            reason=reason,
            attributes=permission_grant.attributes,
        )
        self.provisioner.grant_access(grant)
        self._record_resource_for_grant(permission_grant, occurred_at=occurred_at)
        self.store.append_audit_event(
            event_type="ACCESS_GRANTED",
            actor=actor,
            subject_id=user_id,
            payload={
                "access": permission_grant.to_dict(),
                "source": source.value,
                "reason": reason,
            },
            occurred_at=occurred_at,
        )

    def _revoke_access(
        self,
        *,
        grant: ProvisionedAccess,
        actor: str,
        occurred_at: datetime,
        reason: str,
    ) -> None:
        self.provisioner.revoke_access(
            user_id=grant.user_id,
            permission_grant=grant.to_permission_grant(),
            source=grant.source,
        )
        self.store.append_audit_event(
            event_type="ACCESS_REVOKED",
            actor=actor,
            subject_id=grant.user_id,
            payload={
                "access": grant.to_permission_grant().to_dict(),
                "source": grant.source.value,
                "reason": reason,
            },
            occurred_at=occurred_at,
        )

    def _record_resource_for_grant(self, grant: PermissionGrant, *, occurred_at: datetime) -> None:
        if grant.resource_type is None or grant.resource_id is None:
            return
        canonical_id = self._canonical_resource_id(grant)
        existing = self.store.get_resource(canonical_id)
        resource = ResourceRecord(
            resource_id=canonical_id,
            resource_type=grant.resource_type,
            display_name=f"{grant.app_id} {grant.resource_type} {grant.resource_id}",
            app_id=grant.app_id,
            external_resource_id=grant.resource_id,
            org_unit_id=None,
            created_at=existing.created_at if existing else occurred_at,
            updated_at=occurred_at,
        )
        self.store.upsert_resource(resource)

    def _build_permission_grant(
        self,
        *,
        app_id: str,
        permission: str | None,
        resource_type: str | None,
        resource_id: str | None,
        entitlement: str | None,
    ) -> PermissionGrant:
        normalized_resource_type = self._normalize_optional("resource_type", resource_type)
        normalized_resource_id = self._normalize_optional("resource_id", resource_id)
        resolved_permission = self._resolve_permission_name(permission=permission, entitlement=entitlement)
        return PermissionGrant(
            app_id=self._normalize_required("app_id", app_id),
            resource_type=normalized_resource_type,
            resource_id=normalized_resource_id,
            permission=resolved_permission,
        )

    def _resolve_permission_name(self, *, permission: str | None, entitlement: str | None) -> str:
        normalized_permission = self._normalize_optional("permission", permission)
        normalized_entitlement = self._normalize_optional("entitlement", entitlement)
        if normalized_permission and normalized_entitlement and normalized_permission != normalized_entitlement:
            raise DomainValidationError("permission and entitlement must match when both are provided.")
        resolved = normalized_permission or normalized_entitlement
        if resolved is None:
            raise DomainValidationError("Field 'permission' is required.")
        return resolved

    def _normalize_user_fields(self, **fields: str) -> dict[str, str]:
        return {field_name: self._normalize_required(field_name, value) for field_name, value in fields.items()}

    def _normalize_required(self, field_name: str, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise DomainValidationError(f"Field '{field_name}' is required.")
        return normalized

    def _normalize_optional(self, field_name: str, value: str | None) -> str | None:
        if value is None:
            return None
        return self._normalize_required(field_name, value)

    def _normalize_email(self, value: str | None) -> str | None:
        normalized = self._normalize_optional("email", value)
        return normalized.lower() if normalized else None

    def _require_user(self, user_id: str) -> UserRecord:
        user = self.store.get_user(self._normalize_required("user_id", user_id))
        if user is None:
            raise NotFoundError(f"User '{user_id}' was not found.")
        return user

    def _require_active_user(self, user_id: str) -> UserRecord:
        user = self._require_user(user_id)
        if user.status != UserStatus.ACTIVE:
            raise DomainValidationError(f"User '{user.user_id}' is not active.")
        return user

    def _resolve_provider_id(self, value: str) -> ProviderId:
        normalized = self._normalize_required("provider_id", value)
        try:
            return ProviderId(normalized)
        except ValueError as exc:
            raise DomainValidationError(f"Unsupported provider '{normalized}'.") from exc

    def _require_connector(self, provider_id: ProviderId) -> object:
        connector = self.connectors.get(provider_id)
        if connector is None:
            raise DomainValidationError(f"Provider '{provider_id.value}' is not configured.")
        return connector

    def _inbound_group_mapping(
        self,
        *,
        provider_id: ProviderId,
        external_group_id: str,
    ) -> InboundGroupMapping | None:
        for mapping in self.iam_config.inbound_group_mappings:
            if mapping.provider_id == provider_id and mapping.external_group_id == external_group_id:
                return mapping
        return None

    def _external_status(self, value: str) -> ExternalIdentityStatus:
        normalized = value.strip().lower()
        if normalized == "active":
            return ExternalIdentityStatus.ACTIVE
        if normalized in {"inactive", "disabled", "suspended"}:
            return ExternalIdentityStatus.INACTIVE
        return ExternalIdentityStatus.UNKNOWN

    def _snapshot_metadata(self, snapshot: object) -> tuple[tuple[str, str], ...]:
        metadata: list[tuple[str, str]] = [
            ("username", snapshot.username),
            ("status", snapshot.status),
        ]
        if snapshot.email:
            metadata.append(("email", snapshot.email.lower()))
        if snapshot.display_name:
            metadata.append(("name", snapshot.display_name))
        if snapshot.department:
            metadata.append(("department", snapshot.department))
        if snapshot.manager_external_id:
            metadata.append(("manager", snapshot.manager_external_id))
        if snapshot.org_unit_name:
            metadata.append(("org_unit", snapshot.org_unit_name))
        return tuple(sorted(metadata))

    def _desired_metadata(self, desired: DesiredProviderUser) -> tuple[tuple[str, str], ...]:
        metadata: list[tuple[str, str]] = [("username", desired.username), ("status", desired.status)]
        if desired.email:
            metadata.append(("email", desired.email))
        if desired.display_name:
            metadata.append(("name", desired.display_name))
        if desired.department:
            metadata.append(("department", desired.department))
        if desired.manager_external_id:
            metadata.append(("manager", desired.manager_external_id))
        metadata.extend(desired.attributes)
        return tuple(sorted(metadata))

    def _sync_run_id(self, provider_id: ProviderId, direction: SyncDirection, occurred_at: datetime) -> str:
        return f"{provider_id.value}:{direction.value}:{occurred_at.isoformat()}"

    @staticmethod
    def _permission_sort_key(permission: PermissionGrant) -> tuple[str, str, str, str]:
        return (
            permission.app_id,
            permission.resource_type or "",
            permission.resource_id or "",
            permission.permission,
        )

    @staticmethod
    def _provisioned_access_sort_key(grant: ProvisionedAccess) -> tuple[str, str, str, str, str]:
        return (
            grant.app_id,
            grant.resource_type or "",
            grant.resource_id or "",
            grant.permission,
            grant.source.value,
        )

    @staticmethod
    def _slugify(value: str) -> str:
        slug = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
        return slug or "item"

    def _generate_user_id(self, provider_name: str, seed: str) -> str:
        slug = self._slugify(seed.split("@", 1)[0])
        return f"{provider_name}-{slug}"

    @staticmethod
    def _canonical_resource_id(grant: PermissionGrant) -> str:
        return f"{grant.app_id}:{grant.resource_type}:{grant.resource_id}"

    @staticmethod
    def _hash_values(values: list[str]) -> str:
        canonical = "|".join(sorted(values))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _provider_action_retry_delay_seconds(attempt_count: int) -> int:
        return min(300, 30 * (2 ** max(0, attempt_count - 1)))

    @staticmethod
    def _utcnow() -> datetime:
        return datetime.now(timezone.utc).replace(microsecond=0)
