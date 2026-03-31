"""Application service orchestrating identity lifecycle events."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from identity_lifecycle_lab.domain.exceptions import DomainValidationError, NotFoundError
from identity_lifecycle_lab.domain.models import AccessSource, PermissionGrant, ProvisionedAccess, UserRecord, UserStatus
from identity_lifecycle_lab.domain.rbac import RbacCatalog
from identity_lifecycle_lab.logging_utils import log_structured


class IdentityLifecycleService:
    """Coordinate identity lifecycle changes across policy, state, and audit systems."""

    def __init__(self, catalog: RbacCatalog, store: object, provisioner: object) -> None:
        self.catalog = catalog
        self.store = store
        self.provisioner = provisioner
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
        if self.store.get_user(normalized["user_id"]) is not None:
            raise DomainValidationError(f"User '{normalized['user_id']}' already exists.")

        user = UserRecord(
            user_id=normalized["user_id"],
            name=normalized["name"],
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

        log_structured(self.logger, "user_terminated", user_id=user.user_id, actor=actor, reason=reason)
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
                expired_count += 1

        log_structured(self.logger, "expired_access_processed", actor=actor, expired_count=expired_count)
        return {"expired_count": expired_count}

    def get_user_state(self, user_id: str) -> dict[str, object]:
        """Return the user, active grants, and effective access."""
        user = self._require_user(user_id)
        grants = sorted(self.provisioner.list_access(user.user_id), key=self._provisioned_access_sort_key)
        effective = sorted(
            {grant.to_permission_grant() for grant in grants},
            key=self._permission_sort_key,
        )
        return {
            "user": user.to_dict(),
            "active_grants": [grant.to_dict() for grant in grants],
            "effective_access": [permission.to_dict() for permission in effective],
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
    def _utcnow() -> datetime:
        return datetime.now(timezone.utc).replace(microsecond=0)
