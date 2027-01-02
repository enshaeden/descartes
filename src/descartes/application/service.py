"""Application service orchestrating identity lifecycle and IAM control-plane events."""

from __future__ import annotations

from typing import TYPE_CHECKING, TypeVar

if TYPE_CHECKING:
    from descartes.infrastructure.sqlite_store import SqliteStateStore

import hashlib
import logging
import re
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from descartes.application.authorization import AuthorizationEngine
from descartes.application.directory import Directory, PROFILE_FIELDS
from descartes.application.provider_actions import InlineProviderActionRunner, ProviderActionRunner
from descartes.domain.exceptions import DomainValidationError, NotFoundError
from descartes.domain.iam import (
    CONTROL_PLANE_SOURCE,
    DesiredProviderUser,
    DriftRecord,
    DriftStatus,
    ExternalIdentityLink,
    ExternalIdentityStatus,
    ExternalUserSnapshot,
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
    ProviderOperationResult,
    ProviderId,
    ProviderProjectionBinding,
    RelationshipTuple,
    ResourceRecord,
    SyncDirection,
    SyncRunStatus,
    SyncState,
)
from descartes.domain.models import (
    AccessSource,
    PermissionGrant,
    ProvisionedAccess,
    UserRecord,
    UserStatus,
)
from descartes.domain.rbac import RbacCatalog
from descartes.logging_utils import log_structured
from descartes.runtime import (
    SCHEDULED_OPERATION_SEAMS,
    ScheduledOperationSeam,
    WorkerRunStatus,
    WorkerStateRecord,
)


_MISSING = object()
_Item = TypeVar("_Item")


class IdentityLifecycleService:
    """Coordinate lifecycle, reconciliation, sync, and authorization changes."""

    MAX_PROVIDER_ACTION_ATTEMPTS = 3

    def __init__(
        self,
        catalog: RbacCatalog,
        store: SqliteStateStore,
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
        self.provider_action_runner: ProviderActionRunner | None = None
        self.authorization = AuthorizationEngine(iam_config=self.iam_config, store=store)
        self.directory = Directory(self)
        self.logger = logging.getLogger(self.__class__.__name__)

    def initialize(self) -> None:
        """Apply pending schema migrations through the backing store."""
        self.store.initialize_schema()

    def _set_provider_action_runner(self, runner: ProviderActionRunner) -> None:
        """Inject the provider action runner used for outbound execution."""
        self.provider_action_runner = runner

    def _require_provider_action_runner(self) -> ProviderActionRunner:
        if self.provider_action_runner is None:
            self.provider_action_runner = InlineProviderActionRunner(
                store=self.store,
                execute_action=self._execute_provider_action,
                retry_delay_seconds=self._provider_action_retry_delay_seconds,
                max_attempts=self.MAX_PROVIDER_ACTION_ATTEMPTS,
            )
        return self.provider_action_runner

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

            self.directory.refresh_enrollments()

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

            self.directory.refresh_enrollments()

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

            self.directory.refresh_enrollments()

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

            self.directory.refresh_enrollments()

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

    def run_worker_cycle(
        self,
        *,
        provider_id: str | None = None,
        actor: str = "worker",
        worker_id: str = "descartes-worker",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Run one worker cycle against queued provider actions."""
        timestamp = occurred_at or self._utcnow()
        provider_ids = (
            (self._resolve_provider_id(provider_id),)
            if provider_id is not None
            else tuple(
                current_provider_id
                for current_provider_id, config in sorted(
                    self.iam_config.providers.items(),
                    key=lambda item: item[0].value,
                )
                if config.enabled and config.outbound_enabled and current_provider_id in self.connectors
            )
        )
        run_id = self._worker_run_id(worker_id, timestamp)
        self._record_worker_state(
            worker_id=worker_id,
            status=WorkerRunStatus.RUNNING,
            occurred_at=timestamp,
            run_id=run_id,
            last_error=None,
            claimed_action_count=0,
            details={"actor": actor},
        )
        self.store.append_audit_event(
            event_type="WORKER_RUN_STARTED",
            actor=actor,
            subject_id=worker_id,
            payload={"worker_id": worker_id, "run_id": run_id},
            occurred_at=timestamp,
        )
        try:
            if provider_id is None:
                self.directory.work()
            provider_results = [
                self._run_worker_cycle_for_provider(
                    provider_id=current_provider_id,
                    actor=actor,
                    occurred_at=timestamp,
                    run_id=run_id,
                )
                for current_provider_id in provider_ids
            ]
            total_claimed = sum(int(result["claimed_action_count"]) for result in provider_results)
            total_processed = sum(
                int(result["processed_user_actions"]) + int(result["processed_group_actions"])
                for result in provider_results
            )
            self._record_worker_state(
                worker_id=worker_id,
                status=WorkerRunStatus.SUCCESS,
                occurred_at=timestamp,
                run_id=run_id,
                last_error=None,
                claimed_action_count=total_claimed,
                details={
                    "actor": actor,
                    "provider_count": str(len(provider_results)),
                    "processed_actions": str(total_processed),
                },
            )
            self.store.append_audit_event(
                event_type="WORKER_RUN_COMPLETED",
                actor=actor,
                subject_id=worker_id,
                payload={
                    "worker_id": worker_id,
                    "run_id": run_id,
                    "provider_results": provider_results,
                },
                occurred_at=timestamp,
            )
            return {
                "status": "success",
                "worker_id": worker_id,
                "run_id": run_id,
                "providers": provider_results,
            }
        except Exception as exc:
            self._record_worker_state(
                worker_id=worker_id,
                status=WorkerRunStatus.FAILED,
                occurred_at=timestamp,
                run_id=run_id,
                last_error=str(exc),
                claimed_action_count=0,
                details={"actor": actor},
            )
            self.store.append_audit_event(
                event_type="WORKER_RUN_FAILED",
                actor=actor,
                subject_id=worker_id,
                payload={"worker_id": worker_id, "run_id": run_id, "error": str(exc)},
                occurred_at=timestamp,
            )
            raise

    def run_scheduler_cycle(
        self,
        *,
        actor: str = "scheduler",
        scheduler_id: str = "descartes-scheduler",
        occurred_at: datetime | None = None,
        run_expire_access: bool = True,
        run_provider_sync: bool = True,
    ) -> dict[str, object]:
        """Run one scheduled maintenance cycle through the existing service seams."""
        timestamp = occurred_at or self._utcnow()
        run_id = self._scheduler_run_id(scheduler_id, timestamp)
        failures: list[dict[str, str]] = []
        jobs: list[dict[str, object]] = []
        available_jobs = {seam.operation_id: seam for seam in SCHEDULED_OPERATION_SEAMS}
        enabled_jobs = [
            operation_id
            for operation_id, enabled in (
                ("expire_break_glass", run_expire_access),
                ("reconcile_providers", run_provider_sync),
            )
            if enabled
        ]
        self.store.append_audit_event(
            event_type="SCHEDULER_RUN_STARTED",
            actor=actor,
            subject_id=scheduler_id,
            payload={
                "scheduler_id": scheduler_id,
                "run_id": run_id,
                "jobs": enabled_jobs,
            },
            occurred_at=timestamp,
        )

        if run_expire_access:
            jobs.append(
                self._run_scheduled_operation(
                    actor=actor,
                    scheduler_id=scheduler_id,
                    run_id=run_id,
                    occurred_at=timestamp,
                    seam=available_jobs["expire_break_glass"],
                    operation=lambda: self.expire_access(actor=actor, occurred_at=timestamp),
                    failures=failures,
                )
            )
        if run_provider_sync:
            jobs.append(
                self._run_scheduled_operation(
                    actor=actor,
                    scheduler_id=scheduler_id,
                    run_id=run_id,
                    occurred_at=timestamp,
                    seam=available_jobs["reconcile_providers"],
                    operation=lambda: self.sync_all_providers(actor=actor, occurred_at=timestamp),
                    failures=failures,
                )
            )

        result: dict[str, object] = {
            "status": "failed" if failures else "success",
            "scheduler_id": scheduler_id,
            "run_id": run_id,
            "jobs": jobs,
            "failure_count": len(failures),
        }
        self.store.append_audit_event(
            event_type="SCHEDULER_RUN_FAILED" if failures else "SCHEDULER_RUN_COMPLETED",
            actor=actor,
            subject_id=scheduler_id,
            payload=result,
            occurred_at=timestamp,
        )
        log_structured(
            self.logger,
            "scheduler_cycle_completed",
            actor=actor,
            scheduler_id=scheduler_id,
            run_id=run_id,
            job_count=len(jobs),
            failure_count=len(failures),
        )
        return result

    def list_sync_status(self) -> dict[str, object]:
        """Return connector health, sync state, and drift summaries."""
        drift_records = [record.to_dict() for record in self.store.list_drift_records()]
        return {
            "connector_health": self.list_connector_health(),
            "sync_states": [state.to_dict() for state in self.store.list_sync_states()],
            "worker_states": [state.to_dict() for state in self.store.list_worker_states()],
            "provider_action_backlog": self.store.provider_action_backlog_summary(),
            "provider_actions": [action.to_dict() for action in self.store.list_provider_actions()],
            "drift_records": drift_records,
            "open_drift_count": sum(
                1 for record in drift_records if record["status"] == DriftStatus.OPEN.value
            ),
        }

    def list_connector_health(self) -> list[dict[str, object]]:
        """Return connector health for enabled providers."""
        return [
            connector.health_check()
            for _, connector in sorted(self.connectors.items(), key=lambda item: item[0].value)
        ]

    def retry_provider_action(
        self,
        *,
        action_id: int,
        actor: str = "system",
        reason: str,
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Re-queue a failed provider action for worker processing."""
        timestamp = occurred_at or self._utcnow()
        normalized_reason = self._normalize_required("reason", reason)
        action = self._require_provider_action_record(action_id)
        if action.status not in {ProviderActionStatus.FAILED, ProviderActionStatus.RETRY_SCHEDULED}:
            raise DomainValidationError(
                f"Provider action {action_id} is not eligible for retry from status '{action.status.value}'."
            )

        updated = ProviderActionRecord(
            action_id=action.action_id,
            provider_id=action.provider_id,
            action_type=action.action_type,
            idempotency_key=action.idempotency_key,
            subject_id=action.subject_id,
            correlation_id=self._remediation_correlation_id(
                remediation_type="provider_action_retry",
                identifier=str(action_id),
                occurred_at=timestamp,
            ),
            status=ProviderActionStatus.PENDING,
            attempt_count=action.attempt_count,
            created_at=action.created_at,
            updated_at=timestamp,
            payload=action.payload,
            external_id=action.external_id,
            next_attempt_at=timestamp,
            last_attempted_at=action.last_attempted_at,
            last_error=action.last_error,
        )
        with self.store.transaction():
            self.store.update_provider_action(updated)
            self.store.append_audit_event(
                event_type="PROVIDER_ACTION_RETRY_REQUESTED",
                actor=actor,
                subject_id=action.subject_id,
                payload={
                    "action_id": action.action_id,
                    "provider": action.provider_id.value,
                    "action_type": action.action_type.value,
                    "previous_status": action.status.value,
                    "attempt_count": action.attempt_count,
                    "reason": normalized_reason,
                    "previous_error": action.last_error,
                },
                occurred_at=timestamp,
            )
        log_structured(
            self.logger,
            "provider_action_retry_requested",
            action_id=action.action_id,
            provider=action.provider_id.value,
            actor=actor,
            previous_status=action.status.value,
        )
        return updated.to_dict()

    def quarantine_provider_action(
        self,
        *,
        action_id: int,
        actor: str = "system",
        reason: str,
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Explicitly stop retrying a failed provider action until an operator intervenes again."""
        timestamp = occurred_at or self._utcnow()
        normalized_reason = self._normalize_required("reason", reason)
        action = self._require_provider_action_record(action_id)
        if action.status not in {ProviderActionStatus.FAILED, ProviderActionStatus.RETRY_SCHEDULED}:
            raise DomainValidationError(
                f"Provider action {action_id} is not eligible for quarantine from status '{action.status.value}'."
            )
        quarantine_note = f"Operator quarantined action: {normalized_reason}"
        if action.last_error:
            quarantine_note = f"{quarantine_note}. Previous error: {action.last_error}"

        updated = ProviderActionRecord(
            action_id=action.action_id,
            provider_id=action.provider_id,
            action_type=action.action_type,
            idempotency_key=action.idempotency_key,
            subject_id=action.subject_id,
            correlation_id=self._remediation_correlation_id(
                remediation_type="provider_action_quarantine",
                identifier=str(action_id),
                occurred_at=timestamp,
            ),
            status=ProviderActionStatus.FAILED,
            attempt_count=action.attempt_count,
            created_at=action.created_at,
            updated_at=timestamp,
            payload=action.payload,
            external_id=action.external_id,
            next_attempt_at=None,
            last_attempted_at=action.last_attempted_at,
            last_error=quarantine_note,
        )
        with self.store.transaction():
            self.store.update_provider_action(updated)
            self.store.append_audit_event(
                event_type="PROVIDER_ACTION_QUARANTINED",
                actor=actor,
                subject_id=action.subject_id,
                payload={
                    "action_id": action.action_id,
                    "provider": action.provider_id.value,
                    "action_type": action.action_type.value,
                    "previous_status": action.status.value,
                    "attempt_count": action.attempt_count,
                    "reason": normalized_reason,
                    "previous_error": action.last_error,
                },
                occurred_at=timestamp,
            )
        log_structured(
            self.logger,
            "provider_action_quarantined",
            action_id=action.action_id,
            provider=action.provider_id.value,
            actor=actor,
            previous_status=action.status.value,
        )
        return updated.to_dict()

    def acknowledge_drift(
        self,
        *,
        drift_id: str,
        actor: str = "system",
        reason: str,
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Acknowledge open drift with explicit operator intent."""
        timestamp = occurred_at or self._utcnow()
        normalized_reason = self._normalize_required("reason", reason)
        record = self._require_drift_record(drift_id)
        if record.status != DriftStatus.OPEN:
            raise DomainValidationError(
                f"Drift record '{drift_id}' is not open and cannot be acknowledged."
            )
        updated = DriftRecord(
            drift_id=record.drift_id,
            provider_id=record.provider_id,
            entity_type=record.entity_type,
            entity_id=record.entity_id,
            drift_kind=record.drift_kind,
            status=DriftStatus.RESOLVED,
            detected_at=record.detected_at,
            updated_at=timestamp,
            desired_state=record.desired_state,
            observed_state=record.observed_state,
            resolution_note=f"Acknowledged by {actor}: {normalized_reason}",
        )
        with self.store.transaction():
            self.store.upsert_drift_record(updated)
            self.store.append_audit_event(
                event_type="DRIFT_RECORD_ACKNOWLEDGED",
                actor=actor,
                subject_id=record.entity_id,
                payload={
                    "drift_id": record.drift_id,
                    "provider": record.provider_id.value,
                    "entity_type": record.entity_type,
                    "entity_id": record.entity_id,
                    "drift_kind": record.drift_kind,
                    "reason": normalized_reason,
                },
                occurred_at=timestamp,
            )
        log_structured(
            self.logger,
            "drift_record_acknowledged",
            drift_id=record.drift_id,
            provider=record.provider_id.value,
            actor=actor,
            entity_id=record.entity_id,
            drift_kind=record.drift_kind,
        )
        return updated.to_dict()

    def search_users(
        self,
        *,
        user_id: str | None = None,
        name: str | None = None,
        email: str | None = None,
        role: str | None = None,
        status: str | None = None,
        department: str | None = None,
        manager: str | None = None,
        linked_provider: str | None = None,
        page: int | None = None,
        per_page: int | None = None,
    ) -> dict[str, object]:
        """Return users filtered for operator lookup workflows."""
        filters = {
            "user_id": self._normalize_filter_value(user_id),
            "name": self._normalize_filter_value(name),
            "email": self._normalize_filter_value(email),
            "role": self._normalize_filter_value(role),
            "status": self._normalize_filter_value(status),
            "department": self._normalize_filter_value(department),
            "manager": self._normalize_filter_value(manager),
            "linked_provider": self._normalize_filter_value(linked_provider),
        }
        linked_provider_map: dict[str, set[str]] = {}
        for link in self.store.list_external_identity_links():
            linked_provider_map.setdefault(link.user_id, set()).add(link.provider_id.value)

        all_users = [self._enrich_user_summary(user, linked_provider_map) for user in self.store.list_users()]
        matched = [
            user
            for user in all_users
            if self._matches_user_filters(user=user, filters=filters)
        ]
        page_items, pagination = self._paginate_items(matched, page=page, per_page=per_page)
        return {
            "filters": filters,
            "users": page_items,
            "result_count": len(matched),
            "page_count": len(page_items),
            "total_count": len(all_users),
            "pagination": pagination,
        }

    def get_user_state(self, user_id: str) -> dict[str, object]:
        """Return the user, active grants, effective access, and canonical identity state."""
        user = self._require_user(user_id)
        grants = self._active_grants_for_user(user.user_id)
        relationship_derived = self._relationship_derived_for_user(user.user_id)
        effective = self._effective_access_for_user(
            user.user_id,
            grants=grants,
            relationship_derived=relationship_derived,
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

    def update_user_profile(
        self,
        *,
        user_id: str,
        name: str,
        email: str | None,
        department: str,
        manager: str,
        role: str,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Update canonical user profile fields and reconcile side effects."""
        timestamp = occurred_at or self._utcnow()
        user = self._require_user(user_id)
        normalized_name = self._normalize_required("name", name)
        normalized_email = self._normalize_email(email)
        normalized_department = self._normalize_required("department", department)
        normalized_manager = self._normalize_required("manager", manager)
        normalized_role = self._normalize_required("role", role)
        self.catalog.validate_role(normalized_role)

        updated_user = UserRecord(
            user_id=user.user_id,
            name=normalized_name,
            email=normalized_email,
            department=normalized_department,
            role=normalized_role,
            manager=normalized_manager,
            status=user.status,
            created_at=user.created_at,
            updated_at=timestamp,
            terminated_at=user.terminated_at,
        )
        changes = self._user_profile_changes(previous=user, updated=updated_user)
        if not changes:
            return self.get_user_state(user.user_id)

        with self.store.transaction():
            self.store.update_user(updated_user)
            for field_name, change in changes.items():
                if field_name not in self.iam_config.field_authority:
                    continue
                self.store.upsert_user_field_source(
                    user_id=user.user_id,
                    field_name=field_name,
                    source=CONTROL_PLANE_SOURCE,
                    source_value=change["new"],
                    observed_at=timestamp,
                    precedence_rank=self._control_plane_precedence_rank(field_name),
                )
            self.store.append_audit_event(
                event_type="USER_PROFILE_UPDATED",
                actor=actor,
                subject_id=user.user_id,
                payload={"changes": changes},
                occurred_at=timestamp,
            )
            if "role" in changes:
                self.store.append_audit_event(
                    event_type="USER_ROLE_CHANGED",
                    actor=actor,
                    subject_id=user.user_id,
                    payload={
                        "previous_role": user.role,
                        "new_role": updated_user.role,
                        "change_origin": "profile_update",
                    },
                    occurred_at=timestamp,
                )
                if user.status == UserStatus.ACTIVE:
                    self._reconcile_role_access(
                        user_id=user.user_id,
                        target_role=updated_user.role,
                        actor=actor,
                        occurred_at=timestamp,
                    )

            self.directory.refresh_enrollments()

        if updated_user.status == UserStatus.ACTIVE:
            self._reconcile_user_to_outbound_providers(
                user_id=user.user_id,
                actor=actor,
                occurred_at=timestamp,
                reason="profile_update",
            )
        log_structured(self.logger, "user_profile_updated", user_id=user.user_id, actor=actor)
        return self.get_user_state(user.user_id)

    def patch_user_profile(
        self,
        *,
        user_id: str,
        name: str | None = None,
        email: str | None | object = _MISSING,
        department: str | None = None,
        manager: str | None = None,
        role: str | None = None,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Apply a partial user-profile update through the canonical update flow."""
        user = self._require_user(user_id)
        return self.update_user_profile(
            user_id=user.user_id,
            name=user.name if name is None else name,
            email=user.email if email is _MISSING else email,
            department=user.department if department is None else department,
            manager=user.manager if manager is None else manager,
            role=user.role if role is None else role,
            actor=actor,
            occurred_at=occurred_at,
        )

    def list_users(self) -> list[dict[str, str | None]]:
        """Return all users in the system."""
        return [user.to_dict() for user in self.store.list_users()]

    def list_applications(self) -> list[dict[str, object]]:
        """Return configured applications and permission schema."""
        applications: list[dict[str, object]] = []
        for app in sorted(self.catalog.applications.values(), key=lambda item: item.app_id):
            applications.append(
                {
                    "app_id": app.app_id,
                    "display_name": app.display_name,
                    "legacy_permissions": sorted(app.permission_model.legacy_entitlements),
                    "scoped_resources": [
                        {
                            "resource_type": resource.resource_type,
                            "permissions": sorted(resource.permissions),
                            "resource_id_pattern": resource.resource_id_pattern,
                            "resource_id_description": resource.resource_id_description,
                        }
                        for resource in sorted(
                            app.permission_model.scoped_resources.values(),
                            key=lambda item: item.resource_type,
                        )
                    ],
                }
            )
        return applications

    def list_org_units(self) -> list[dict[str, object]]:
        """Return canonical org units for filters and edit forms."""
        org_units = self.store.list_org_units()
        org_unit_groups = self.store.list_groups()
        child_map: dict[str, int] = {}
        group_map: dict[str, int] = {}
        for org_unit in org_units:
            child_map.setdefault(org_unit.org_unit_id, 0)
            group_map.setdefault(org_unit.org_unit_id, 0)
        for org_unit in org_units:
            if org_unit.parent_org_unit_id:
                child_map[org_unit.parent_org_unit_id] = child_map.get(org_unit.parent_org_unit_id, 0) + 1
        for group in org_unit_groups:
            if group.org_unit_id:
                group_map[group.org_unit_id] = group_map.get(group.org_unit_id, 0) + 1

        payload = []
        for org_unit in org_units:
            item = org_unit.to_dict()
            item["group_count"] = group_map.get(org_unit.org_unit_id, 0)
            item["child_count"] = child_map.get(org_unit.org_unit_id, 0)
            item["is_editable"] = self._org_unit_is_editable(org_unit)
            payload.append(item)
        return payload

    def get_org_unit_state(self, org_unit_id: str) -> dict[str, object]:
        """Return org unit details and related groups."""
        org_unit = self._require_org_unit(org_unit_id)
        related_groups = [
            group.to_dict()
            for group in self.store.list_groups()
            if group.org_unit_id == org_unit.org_unit_id
        ]
        child_org_units = [
            item.to_dict()
            for item in self.store.list_org_units()
            if item.parent_org_unit_id == org_unit.org_unit_id
        ]
        parent = self.store.get_org_unit(org_unit.parent_org_unit_id) if org_unit.parent_org_unit_id else None
        return {
            "org_unit": org_unit.to_dict(),
            "is_editable": self._org_unit_is_editable(org_unit),
            "parent_org_unit": parent.to_dict() if parent else None,
            "child_org_units": child_org_units,
            "groups": related_groups,
        }

    def create_org_unit(
        self,
        *,
        name: str,
        parent_org_unit_id: str | None,
        source: str | None = None,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Create a canonical org unit managed by the control plane."""
        timestamp = occurred_at or self._utcnow()
        normalized_name = self._normalize_required("name", name)
        normalized_parent = self._normalize_optional("parent_org_unit_id", parent_org_unit_id)
        normalized_source = self._normalize_optional("source", source) or AccessSource.MANUAL.value
        generated_org_unit_id = self._slugify(normalized_name)
        if self.store.get_org_unit(generated_org_unit_id) is not None:
            raise DomainValidationError(f"Org unit '{generated_org_unit_id}' already exists.")
        existing_by_name = self.store.find_org_unit_by_name(normalized_name)
        if existing_by_name is not None:
            raise DomainValidationError(f"Org unit name '{normalized_name}' already exists.")
        if normalized_parent is not None:
            self._require_org_unit(normalized_parent)

        org_unit = OrgUnitRecord(
            org_unit_id=generated_org_unit_id,
            name=normalized_name,
            parent_org_unit_id=normalized_parent,
            source=normalized_source,
            provider_id=None,
            external_id=None,
            created_at=timestamp,
            updated_at=timestamp,
        )
        with self.store.transaction():
            self.store.upsert_org_unit(org_unit)
            self.store.append_audit_event(
                event_type="ORG_UNIT_CREATED",
                actor=actor,
                subject_id=org_unit.org_unit_id,
                payload={"org_unit": org_unit.to_dict()},
                occurred_at=timestamp,
            )
        return self.get_org_unit_state(org_unit.org_unit_id)

    def update_org_unit(
        self,
        *,
        org_unit_id: str,
        name: str,
        parent_org_unit_id: str | None,
        source: str | None,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Update a canonical org unit that is not provider-managed."""
        timestamp = occurred_at or self._utcnow()
        existing = self._require_org_unit(org_unit_id)
        if not self._org_unit_is_editable(existing):
            raise DomainValidationError("Provider-managed org units are read-only in the operator UI.")
        normalized_name = self._normalize_required("name", name)
        normalized_parent = self._normalize_optional("parent_org_unit_id", parent_org_unit_id)
        normalized_source = self._normalize_optional("source", source) or existing.source
        if normalized_parent is not None:
            if normalized_parent == existing.org_unit_id:
                raise DomainValidationError("An org unit cannot be its own parent.")
            self._require_org_unit(normalized_parent)
            if self._org_unit_parent_creates_cycle(
                org_unit_id=existing.org_unit_id,
                parent_org_unit_id=normalized_parent,
            ):
                raise DomainValidationError("Updating this parent would create an org unit cycle.")
        existing_by_name = self.store.find_org_unit_by_name(normalized_name)
        if existing_by_name is not None and existing_by_name.org_unit_id != existing.org_unit_id:
            raise DomainValidationError(f"Org unit name '{normalized_name}' already exists.")

        updated = OrgUnitRecord(
            org_unit_id=existing.org_unit_id,
            name=normalized_name,
            parent_org_unit_id=normalized_parent,
            source=normalized_source,
            provider_id=existing.provider_id,
            external_id=existing.external_id,
            created_at=existing.created_at,
            updated_at=timestamp,
        )
        changes = self._org_unit_changes(previous=existing, updated=updated)
        if not changes:
            return self.get_org_unit_state(existing.org_unit_id)

        with self.store.transaction():
            self.store.upsert_org_unit(updated)
            self.store.append_audit_event(
                event_type="ORG_UNIT_UPDATED",
                actor=actor,
                subject_id=existing.org_unit_id,
                payload={"changes": changes},
                occurred_at=timestamp,
            )
        return self.get_org_unit_state(existing.org_unit_id)

    def list_groups(
        self,
        *,
        group_id: str | None = None,
        name: str | None = None,
        provider: str | None = None,
        source: str | None = None,
        org_unit: str | None = None,
        page: int | None = None,
        per_page: int | None = None,
    ) -> dict[str, object]:
        """Return canonical groups filtered for operator workflows."""
        filters = {
            "group_id": self._normalize_filter_value(group_id),
            "name": self._normalize_filter_value(name),
            "provider": self._normalize_filter_value(provider),
            "source": self._normalize_filter_value(source),
            "org_unit": self._normalize_filter_value(org_unit),
        }
        org_units = {org_unit.org_unit_id: org_unit.name for org_unit in self.store.list_org_units()}
        memberships = self.store.list_group_memberships()
        projection_rule_counts: dict[str, int] = {}
        for rule in self.iam_config.projection_rules:
            if rule.canonical_group_id is None:
                continue
            projection_rule_counts[rule.canonical_group_id] = projection_rule_counts.get(rule.canonical_group_id, 0) + 1
        drift_counts: dict[str, int] = {}
        for record in self.store.list_drift_records():
            drift_counts[record.entity_id] = drift_counts.get(record.entity_id, 0) + 1

        groups = []
        for group in self.store.list_groups():
            summary = group.to_dict()
            summary["org_unit_name"] = org_units.get(group.org_unit_id) if group.org_unit_id else None
            summary["direct_user_members"] = len({
                membership.member_id
                for membership in memberships
                if membership.group_id == group.group_id and membership.member_type == GroupMemberType.USER
            })
            summary["nested_group_members"] = sum(
                1
                for membership in memberships
                if membership.group_id == group.group_id and membership.member_type == GroupMemberType.GROUP
            )
            summary["projection_rule_count"] = projection_rule_counts.get(group.group_id, 0)
            summary["open_drift_count"] = drift_counts.get(group.group_id, 0) + (
                drift_counts.get(group.external_id, 0) if group.external_id else 0
            )
            summary["is_editable"] = self._group_is_editable(group)
            summary["membership_editable"] = self._membership_is_editable(group)
            if self._matches_group_filters(group=summary, filters=filters):
                groups.append(summary)
        page_items, pagination = self._paginate_items(groups, page=page, per_page=per_page)

        return {
            "filters": filters,
            "groups": page_items,
            "result_count": len(groups),
            "page_count": len(page_items),
            "total_count": len(self.store.list_groups()),
            "pagination": pagination,
        }

    def get_group_state(self, group_id: str) -> dict[str, object]:
        """Return canonical group metadata, memberships, and related control-plane state."""
        group = self._require_group(group_id)
        memberships = self.store.list_group_memberships(group_id=group.group_id)
        parent_memberships = self.store.list_group_memberships(member_id=group.group_id)
        direct_user_members: dict[str, dict] = {}
        nested_groups = []
        for membership in memberships:
            payload = membership.to_dict()
            if membership.member_type == GroupMemberType.USER:
                member = self.store.get_user(membership.member_id)
                payload["member"] = member.to_dict() if member else None
                row = direct_user_members.setdefault(membership.member_id, {**payload, "sources": []})
                row["sources"].append(membership.source)
            else:
                nested = self.store.get_group(membership.member_id)
                payload["member"] = nested.to_dict() if nested else None
                nested_groups.append(payload)

        projection_rules = [
            self._projection_rule_to_dict(rule)
            for rule in self.iam_config.projection_rules
            if rule.canonical_group_id == group.group_id
        ]
        projection_targets = {
            (rule["provider"], rule["target_type"], rule["target_id"])
            for rule in projection_rules
        }
        projection_bindings = [
            binding.to_dict()
            for binding in self.store.list_projection_bindings()
            if (binding.provider_id.value, binding.target_type.value, binding.target_id) in projection_targets
        ]
        inbound_mappings = [
            {
                "provider": mapping.provider_id.value,
                "external_group_id": mapping.external_group_id,
                "display_name": mapping.display_name,
                "description": mapping.description,
            }
            for mapping in self.iam_config.inbound_group_mappings
            if mapping.canonical_group_id == group.group_id
        ]
        relationships = [
            relationship.to_dict()
            for relationship in self.store.list_relationships(subject_id=group.group_id)
            if relationship.subject_type == PrincipalType.GROUP
        ]
        inverse_relationships = [
            relationship.to_dict()
            for relationship in self.store.list_relationships(object_id=group.group_id)
            if relationship.object_type == PrincipalType.GROUP
        ]
        drift_entity_ids = {group.group_id}
        if group.external_id:
            drift_entity_ids.add(group.external_id)
        drift_records = [
            record.to_dict()
            for record in self.store.list_drift_records()
            if record.entity_id in drift_entity_ids
        ]
        parent_groups = []
        for membership in parent_memberships:
            if membership.member_type != GroupMemberType.GROUP:
                continue
            parent_group = self.store.get_group(membership.group_id)
            payload = membership.to_dict()
            payload["group"] = parent_group.to_dict() if parent_group else None
            parent_groups.append(payload)

        return {
            "group": group.to_dict(),
            "is_editable": self._group_is_editable(group),
            "membership_editable": self._membership_is_editable(group),
            "direct_members": list(direct_user_members.values()),
            "nested_groups": nested_groups,
            "parent_groups": parent_groups,
            "memberships": [membership.to_dict() for membership in memberships],
            "inbound_mappings": inbound_mappings,
            "projection_rules": projection_rules,
            "projection_bindings": projection_bindings,
            "relationships": relationships,
            "inverse_relationships": inverse_relationships,
            "drift_records": drift_records,
        }

    def create_group(
        self,
        *,
        group_id: str,
        name: str,
        description: str | None,
        org_unit_id: str | None,
        source: str | None = None,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Create a canonical group managed by the control plane."""
        timestamp = occurred_at or self._utcnow()
        normalized_group_id = self._normalize_required("group_id", group_id)
        normalized_name = self._normalize_required("name", name)
        normalized_description = self._normalize_optional("description", description)
        normalized_org_unit_id = self._normalize_optional("org_unit_id", org_unit_id)
        normalized_source = self._normalize_optional("source", source) or AccessSource.MANUAL.value
        if self.store.get_group(normalized_group_id) is not None:
            raise DomainValidationError(f"Group '{normalized_group_id}' already exists.")
        if normalized_org_unit_id is not None and self.store.get_org_unit(normalized_org_unit_id) is None:
            raise NotFoundError(f"Org unit '{normalized_org_unit_id}' was not found.")

        group = GroupRecord(
            group_id=normalized_group_id,
            name=normalized_name,
            description=normalized_description,
            source=normalized_source,
            provider_id=None,
            external_id=None,
            org_unit_id=normalized_org_unit_id,
            created_at=timestamp,
            updated_at=timestamp,
        )
        with self.store.transaction():
            self.store.upsert_group(group)
            self.store.append_audit_event(
                event_type="GROUP_CREATED",
                actor=actor,
                subject_id=group.group_id,
                payload={"group": group.to_dict()},
                occurred_at=timestamp,
            )
        return self.get_group_state(group.group_id)

    def update_group(
        self,
        *,
        group_id: str,
        name: str,
        description: str | None,
        org_unit_id: str | None,
        source: str | None,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Update a canonical group that is not provider-managed."""
        timestamp = occurred_at or self._utcnow()
        existing = self._require_group(group_id)
        if not self._group_is_editable(existing):
            raise DomainValidationError("Provider-managed groups are read-only in the operator UI.")
        normalized_name = self._normalize_required("name", name)
        normalized_description = self._normalize_optional("description", description)
        normalized_org_unit_id = self._normalize_optional("org_unit_id", org_unit_id)
        normalized_source = self._normalize_optional("source", source) or existing.source
        if normalized_org_unit_id is not None and self.store.get_org_unit(normalized_org_unit_id) is None:
            raise NotFoundError(f"Org unit '{normalized_org_unit_id}' was not found.")

        updated = GroupRecord(
            group_id=existing.group_id,
            name=normalized_name,
            description=normalized_description,
            source=normalized_source,
            provider_id=existing.provider_id,
            external_id=existing.external_id,
            org_unit_id=normalized_org_unit_id,
            created_at=existing.created_at,
            updated_at=timestamp,
        )
        changes = self._group_changes(previous=existing, updated=updated)
        if not changes:
            return self.get_group_state(existing.group_id)

        with self.store.transaction():
            self.store.upsert_group(updated)
            self.store.append_audit_event(
                event_type="GROUP_UPDATED",
                actor=actor,
                subject_id=existing.group_id,
                payload={"changes": changes},
                occurred_at=timestamp,
            )
        return self.get_group_state(existing.group_id)

    def patch_group(
        self,
        *,
        group_id: str,
        name: str | None = None,
        description: str | None | object = _MISSING,
        org_unit_id: str | None | object = _MISSING,
        source: str | object = _MISSING,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Apply a partial group update through the canonical group-edit flow."""
        group = self._require_group(group_id)
        return self.update_group(
            group_id=group.group_id,
            name=group.name if name is None else name,
            description=group.description if description is _MISSING else description,
            org_unit_id=group.org_unit_id if org_unit_id is _MISSING else org_unit_id,
            source=group.source if source is _MISSING else str(source),
            actor=actor,
            occurred_at=occurred_at,
        )

    def add_group_member(
        self,
        *,
        group_id: str,
        member_id: str,
        member_type: str,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Add a direct user or group member to a canonical group."""
        timestamp = occurred_at or self._utcnow()
        group = self._require_manual_group(group_id)
        resolved_member_type = self._resolve_group_member_type(member_type)
        normalized_member_id = self._normalize_required("member_id", member_id)
        if resolved_member_type == GroupMemberType.USER:
            self._require_user(normalized_member_id)
        else:
            if normalized_member_id == group.group_id:
                raise DomainValidationError("A group cannot be nested inside itself.")
            self._require_group(normalized_member_id)

        existing = [
            membership
            for membership in self.store.list_group_memberships(group_id=group.group_id)
            if membership.member_type == resolved_member_type and membership.member_id == normalized_member_id
        ]
        manual_membership = next(
            (membership for membership in existing if membership.source == AccessSource.MANUAL.value),
            None,
        )
        if manual_membership is not None:
            return self.get_group_state(group.group_id)
        if existing:
            raise DomainValidationError(
                f"Membership already exists from source '{existing[0].source}' and cannot be duplicated."
            )

        membership = GroupMembership(
            group_id=group.group_id,
            member_type=resolved_member_type,
            member_id=normalized_member_id,
            source=AccessSource.MANUAL.value,
            provider_id=None,
            created_at=timestamp,
            updated_at=timestamp,
        )
        with self.store.transaction():
            self._require_manual_group(group.group_id)
            self.store.upsert_group_membership(membership)
            self.store.append_audit_event(
                event_type="GROUP_MEMBER_ADDED",
                actor=actor,
                subject_id=group.group_id,
                payload={
                    "member_type": resolved_member_type.value,
                    "member_id": normalized_member_id,
                    "source": AccessSource.MANUAL.value,
                },
                occurred_at=timestamp,
            )
        return self.get_group_state(group.group_id)

    def remove_group_member(
        self,
        *,
        group_id: str,
        member_id: str,
        member_type: str,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Remove a manual direct user or group member from a canonical group."""
        timestamp = occurred_at or self._utcnow()
        group = self._require_manual_group(group_id)
        resolved_member_type = self._resolve_group_member_type(member_type)
        normalized_member_id = self._normalize_required("member_id", member_id)
        existing = [
            membership
            for membership in self.store.list_group_memberships(group_id=group.group_id)
            if membership.member_type == resolved_member_type and membership.member_id == normalized_member_id
        ]
        manual_membership = next(
            (membership for membership in existing if membership.source == AccessSource.MANUAL.value),
            None,
        )
        if manual_membership is None:
            if existing:
                raise DomainValidationError(
                    f"Membership is managed by source '{existing[0].source}' and cannot be removed manually."
                )
            raise NotFoundError(
                f"Membership '{group.group_id}:{resolved_member_type.value}:{normalized_member_id}' was not found."
            )

        with self.store.transaction():
            self._require_manual_group(group.group_id)
            self.store.delete_group_membership(
                group_id=group.group_id,
                member_type=resolved_member_type,
                member_id=normalized_member_id,
                source=AccessSource.MANUAL.value,
                provider_id=None,
            )
            self.store.append_audit_event(
                event_type="GROUP_MEMBER_REMOVED",
                actor=actor,
                subject_id=group.group_id,
                payload={
                    "member_type": resolved_member_type.value,
                    "member_id": normalized_member_id,
                    "source": AccessSource.MANUAL.value,
                },
                occurred_at=timestamp,
            )
        return self.get_group_state(group.group_id)

    def list_permissions(self, **filters: object) -> dict[str, object]:
        """Return permissions using the same filter surface as search_permissions."""
        return self.search_permissions(**filters)

    def search_permissions(
        self,
        *,
        view: str = "effective_access",
        principal: str | None = None,
        app: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        permission: str | None = None,
        source: str | None = None,
        page: int | None = None,
        per_page: int | None = None,
    ) -> dict[str, object]:
        """Return permission records grouped by operator view."""
        normalized_view = self._normalize_filter_value(view) or "effective_access"
        allowed_views = {
            "effective_access",
            "direct_grants",
            "role_derived_access",
            "relationship_derived_access",
            "break_glass_grants",
            "resource_scoped_permissions",
        }
        if normalized_view not in allowed_views:
            raise DomainValidationError(
                "Permission view must be one of effective_access, direct_grants, role_derived_access, "
                "relationship_derived_access, break_glass_grants, or resource_scoped_permissions."
            )

        filters = {
            "view": normalized_view,
            "principal": self._normalize_filter_value(principal),
            "app": self._normalize_filter_value(app),
            "resource_type": self._normalize_filter_value(resource_type),
            "resource_id": self._normalize_filter_value(resource_id),
            "permission": self._normalize_filter_value(permission),
            "source": self._normalize_filter_value(source),
        }
        records: list[dict[str, object]] = []
        for user in self.store.list_users():
            records.extend(self._permission_records_for_user(user=user, view=normalized_view))

        matched = [
            record
            for record in records
            if self._matches_permission_filters(record=record, filters=filters)
        ]
        page_items, pagination = self._paginate_items(matched, page=page, per_page=per_page)
        return {
            "filters": filters,
            "view": normalized_view,
            "views": sorted(allowed_views),
            "permissions": page_items,
            "result_count": len(matched),
            "page_count": len(page_items),
            "total_count": len(records),
            "pagination": pagination,
            "resource_catalog": self.search_resources(
                app=filters["app"],
                resource_type=filters["resource_type"],
                resource_id=filters["resource_id"],
            )["resources"],
        }

    def search_resources(
        self,
        *,
        app: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        query: str | None = None,
    ) -> dict[str, object]:
        """Return canonical resources filtered for permission workflows."""
        filters = {
            "app": self._normalize_filter_value(app),
            "resource_type": self._normalize_filter_value(resource_type),
            "resource_id": self._normalize_filter_value(resource_id),
            "query": self._normalize_filter_value(query),
        }
        resources = []
        for resource in self.store.list_resources():
            payload = resource.to_dict()
            if filters["app"] and not self._matches_filter_value(payload.get("app_id"), filters["app"]):
                continue
            if filters["resource_type"] and not self._matches_filter_value(
                payload.get("resource_type"),
                filters["resource_type"],
            ):
                continue
            if filters["resource_id"] and not self._matches_filter_value(
                payload.get("external_resource_id") or payload.get("resource_id"),
                filters["resource_id"],
            ):
                continue
            if filters["query"] and not (
                self._matches_filter_value(payload.get("display_name"), filters["query"])
                or self._matches_filter_value(payload.get("resource_id"), filters["query"])
            ):
                continue
            resources.append(payload)
        return {"filters": filters, "resources": resources}

    def update_resource_metadata(
        self,
        *,
        resource_id: str,
        display_name: str | None = None,
        external_resource_id: str | None | object = _MISSING,
        org_unit_id: str | None | object = _MISSING,
        attributes: dict[str, str] | None | object = _MISSING,
        actor: str = "system",
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Update editable canonical resource metadata."""
        timestamp = occurred_at or self._utcnow()
        resource = self._require_resource(resource_id)
        normalized_display_name = (
            resource.display_name
            if display_name is None
            else self._normalize_required("display_name", display_name)
        )
        normalized_external_resource_id = (
            resource.external_resource_id
            if external_resource_id is _MISSING
            else self._normalize_optional("external_resource_id", external_resource_id)
        )
        normalized_org_unit_id = (
            resource.org_unit_id
            if org_unit_id is _MISSING
            else self._normalize_optional("org_unit_id", org_unit_id)
        )
        if normalized_org_unit_id is not None and self.store.get_org_unit(normalized_org_unit_id) is None:
            raise NotFoundError(f"Org unit '{normalized_org_unit_id}' was not found.")
        normalized_attributes = (
            resource.attributes
            if attributes is _MISSING
            else self._normalize_string_mapping("attributes", attributes)
        )

        updated = ResourceRecord(
            resource_id=resource.resource_id,
            resource_type=resource.resource_type,
            display_name=normalized_display_name,
            app_id=resource.app_id,
            external_resource_id=normalized_external_resource_id,
            org_unit_id=normalized_org_unit_id,
            created_at=resource.created_at,
            updated_at=timestamp,
            attributes=normalized_attributes,
        )
        changes = self._resource_changes(previous=resource, updated=updated)
        if not changes:
            return {"resource": resource.to_dict()}

        with self.store.transaction():
            self.store.upsert_resource(updated)
            self.store.append_audit_event(
                event_type="RESOURCE_UPDATED",
                actor=actor,
                subject_id=resource.resource_id,
                payload={"changes": changes},
                occurred_at=timestamp,
            )
        return {"resource": updated.to_dict()}

    def add_manual_permission_grant(
        self,
        *,
        user_id: str,
        app_id: str,
        permission: str | None,
        resource_type: str | None,
        resource_id: str | None,
        actor: str = "system",
        reason: str | None = None,
        entitlement: str | None = None,
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Grant durable operator-managed access without using break-glass."""
        timestamp = occurred_at or self._utcnow()
        user = self._require_active_user(user_id)
        normalized_reason = self._normalize_optional("reason", reason)
        grant_permission = self._build_permission_grant(
            app_id=app_id,
            permission=permission,
            resource_type=resource_type,
            resource_id=resource_id,
            entitlement=entitlement,
        )
        self.catalog.validate_permission_grant(grant_permission)
        existing = self.provisioner.get_access(
            user_id=user.user_id,
            permission_grant=grant_permission,
            source=AccessSource.MANUAL,
        )
        grant = ProvisionedAccess(
            user_id=user.user_id,
            app_id=grant_permission.app_id,
            resource_type=grant_permission.resource_type,
            resource_id=grant_permission.resource_id,
            permission=grant_permission.permission,
            source=AccessSource.MANUAL,
            granted_at=timestamp if existing is None else existing.granted_at,
            expires_at=None,
            granted_by=actor,
            reason=normalized_reason,
            attributes=grant_permission.attributes,
        )
        with self.store.transaction():
            self.provisioner.grant_access(grant)
            self._record_resource_for_grant(grant_permission, occurred_at=timestamp)
            self.store.append_audit_event(
                event_type="MANUAL_PERMISSION_GRANTED" if existing is None else "MANUAL_PERMISSION_UPDATED",
                actor=actor,
                subject_id=user.user_id,
                payload={
                    "access": grant_permission.to_dict(),
                    "reason": normalized_reason,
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
                        "source": AccessSource.MANUAL.value,
                        "reason": normalized_reason,
                    },
                    occurred_at=timestamp,
                )
        self._reconcile_user_to_outbound_providers(
            user_id=user.user_id,
            actor=actor,
            occurred_at=timestamp,
            reason="manual_access_grant",
        )
        return self.get_user_state(user.user_id)

    def remove_manual_permission_grant(
        self,
        *,
        user_id: str,
        app_id: str,
        permission: str | None,
        resource_type: str | None,
        resource_id: str | None,
        actor: str = "system",
        entitlement: str | None = None,
        occurred_at: datetime | None = None,
    ) -> dict[str, object]:
        """Revoke durable operator-managed access."""
        timestamp = occurred_at or self._utcnow()
        user = self._require_user(user_id)
        grant_permission = self._build_permission_grant(
            app_id=app_id,
            permission=permission,
            resource_type=resource_type,
            resource_id=resource_id,
            entitlement=entitlement,
        )
        existing = self.provisioner.get_access(
            user_id=user.user_id,
            permission_grant=grant_permission,
            source=AccessSource.MANUAL,
        )
        if existing is None:
            raise NotFoundError(
                "Manual permission grant "
                f"'{self._permission_identifier(grant_permission.to_dict())}' was not found for user '{user.user_id}'."
            )
        with self.store.transaction():
            self._revoke_access(
                grant=existing,
                actor=actor,
                occurred_at=timestamp,
                reason="manual_access_removed",
            )
            self.store.append_audit_event(
                event_type="MANUAL_PERMISSION_REMOVED",
                actor=actor,
                subject_id=user.user_id,
                payload={"access": grant_permission.to_dict()},
                occurred_at=timestamp,
            )
        if user.status == UserStatus.ACTIVE:
            self._reconcile_user_to_outbound_providers(
                user_id=user.user_id,
                actor=actor,
                occurred_at=timestamp,
                reason="manual_access_removed",
            )
        return self.get_user_state(user.user_id)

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

    def show_audit(
        self,
        *,
        limit: int = 50,
        event_type: str | None = None,
        actor: str | None = None,
        subject_id: str | None = None,
    ) -> list[dict[str, object]]:
        """Return recent audit events."""
        if limit <= 0:
            raise DomainValidationError("Audit limit must be greater than zero.")
        return self.store.list_audit_events(
            limit=limit,
            event_type=self._normalize_filter_value(event_type),
            actor=self._normalize_filter_value(actor),
            subject_id=self._normalize_filter_value(subject_id),
        )

    def compare_entities(
        self,
        *,
        mode: str,
        left_id: str | None = None,
        right_id: str | None = None,
        provider: str | None = None,
    ) -> dict[str, object]:
        """Dispatch compare workflows used by the operator console."""
        if mode == "user_vs_user":
            if not left_id or not right_id:
                raise DomainValidationError("user_vs_user comparison requires left_id and right_id.")
            return self.compare_user_access(left_user_id=left_id, right_user_id=right_id)
        if mode == "user_vs_role_baseline":
            if not left_id or not right_id:
                raise DomainValidationError("user_vs_role_baseline comparison requires left_id and right_id.")
            return self.compare_user_to_role_baseline(user_id=left_id, role_id=right_id)
        if mode == "user_vs_provider_linked_state":
            if not left_id or not provider:
                raise DomainValidationError("user_vs_provider_linked_state comparison requires left_id and provider.")
            return self.compare_user_to_provider_state(user_id=left_id, provider_id=provider)
        if mode == "group_vs_group":
            if not left_id or not right_id:
                raise DomainValidationError("group_vs_group comparison requires left_id and right_id.")
            return self.compare_group_membership(left_group_id=left_id, right_group_id=right_id)
        if mode == "effective_access_vs_projection":
            if not left_id or not provider:
                raise DomainValidationError("effective_access_vs_projection comparison requires left_id and provider.")
            return self.compare_user_to_projection(user_id=left_id, provider_id=provider)
        raise DomainValidationError(
            "Unsupported compare mode. Expected user_vs_user, user_vs_role_baseline, "
            "user_vs_provider_linked_state, group_vs_group, or effective_access_vs_projection."
        )

    def compare_user_access(self, *, left_user_id: str, right_user_id: str) -> dict[str, object]:
        """Compare two users across profile, access, groups, relationships, and drift."""
        left_state = self.get_user_state(left_user_id)
        right_state = self.get_user_state(right_user_id)
        return {
            "mode": "user_vs_user",
            "left": {"label": left_user_id, "type": "user", "summary": left_state["user"]},
            "right": {"label": right_user_id, "type": "user", "summary": right_state["user"]},
            "attributes": self._compare_mappings(
                left={
                    key: left_state["user"].get(key)
                    for key in ("name", "email", "department", "manager", "role", "status")
                },
                right={
                    key: right_state["user"].get(key)
                    for key in ("name", "email", "department", "manager", "role", "status")
                },
            ),
            "permissions": self._compare_permission_lists(
                left_state["effective_access"],
                right_state["effective_access"],
            ),
            "groups": self._compare_identifier_lists(
                [
                    {"id": membership["group_id"], "label": membership["group_id"], "source": membership["source"]}
                    for membership in left_state["group_memberships"]
                ],
                [
                    {"id": membership["group_id"], "label": membership["group_id"], "source": membership["source"]}
                    for membership in right_state["group_memberships"]
                ],
            ),
            "relationships": self._compare_identifier_lists(
                [
                    {
                        "id": self._relationship_identifier(relationship),
                        "label": self._relationship_identifier(relationship),
                    }
                    for relationship in left_state["relationships"]
                ],
                [
                    {
                        "id": self._relationship_identifier(relationship),
                        "label": self._relationship_identifier(relationship),
                    }
                    for relationship in right_state["relationships"]
                ],
            ),
            "drift": self._compare_identifier_lists(
                [
                    {
                        "id": self._drift_identifier(drift),
                        "label": self._drift_identifier(drift),
                    }
                    for drift in left_state["drift_records"]
                ],
                [
                    {
                        "id": self._drift_identifier(drift),
                        "label": self._drift_identifier(drift),
                    }
                    for drift in right_state["drift_records"]
                ],
            ),
        }

    def compare_user_to_role_baseline(self, *, user_id: str, role_id: str) -> dict[str, object]:
        """Compare a user's effective access with a role baseline."""
        state = self.get_user_state(user_id)
        self.catalog.validate_role(role_id)
        baseline = [
            permission.to_dict()
            for permission in sorted(self.catalog.permissions_for_role(role_id), key=self._permission_sort_key)
        ]
        return {
            "mode": "user_vs_role_baseline",
            "left": {"label": user_id, "type": "user", "summary": state["user"]},
            "right": {"label": role_id, "type": "role_baseline", "summary": {"role": role_id}},
            "attributes": self._compare_mappings(
                left={"role": state["user"]["role"], "status": state["user"]["status"]},
                right={"role": role_id, "status": "baseline"},
            ),
            "permissions": self._compare_permission_lists(state["effective_access"], baseline),
            "groups": self._empty_diff(),
            "relationships": self._empty_diff(),
            "drift": self._empty_diff(),
        }

    def compare_user_to_provider_state(self, *, user_id: str, provider_id: str) -> dict[str, object]:
        """Compare canonical user state to the last linked provider snapshot."""
        state = self.get_user_state(user_id)
        provider = self._resolve_provider_id(provider_id)
        link = next(
            (item for item in state["linked_identities"] if item["provider"] == provider.value),
            None,
        )
        if link is None:
            raise NotFoundError(f"User '{user_id}' is not linked to provider '{provider.value}'.")
        profile = dict(link.get("metadata", {}))
        provider_attributes = {
            "external_id": link["external_id"],
            "external_username": link["external_username"],
            "email": profile.get("email"),
            "name": profile.get("name"),
            "department": profile.get("department"),
            "manager": profile.get("manager"),
            "status": profile.get("status") or link["status"],
            "org_unit": profile.get("org_unit"),
        }
        provider_groups = [
            membership
            for membership in state["group_memberships"]
            if membership["provider"] == provider.value
        ]
        provider_drift = [
            drift for drift in state["drift_records"] if drift["provider"] == provider.value
        ]
        return {
            "mode": "user_vs_provider_linked_state",
            "left": {"label": user_id, "type": "user", "summary": state["user"]},
            "right": {
                "label": provider.value,
                "type": "provider_link",
                "summary": {"provider": provider.value, "external_id": link["external_id"]},
            },
            "attributes": self._compare_mappings(
                left={
                    "email": state["user"]["email"],
                    "name": state["user"]["name"],
                    "department": state["user"]["department"],
                    "manager": state["user"]["manager"],
                    "status": state["user"]["status"],
                },
                right=provider_attributes,
            ),
            "permissions": self._empty_diff(),
            "groups": self._compare_identifier_lists(
                [
                    {"id": membership["group_id"], "label": membership["group_id"], "source": membership["source"]}
                    for membership in state["group_memberships"]
                    if membership["provider"] in {None, provider.value}
                ],
                [
                    {"id": membership["group_id"], "label": membership["group_id"], "source": membership["source"]}
                    for membership in provider_groups
                ],
            ),
            "relationships": self._empty_diff(),
            "drift": self._compare_identifier_lists(
                [],
                [{"id": self._drift_identifier(drift), "label": self._drift_identifier(drift)} for drift in provider_drift],
            ),
        }

    def compare_group_membership(self, *, left_group_id: str, right_group_id: str) -> dict[str, object]:
        """Compare two groups across metadata, membership, relationships, and drift."""
        left_state = self.get_group_state(left_group_id)
        right_state = self.get_group_state(right_group_id)
        return {
            "mode": "group_vs_group",
            "left": {"label": left_group_id, "type": "group", "summary": left_state["group"]},
            "right": {"label": right_group_id, "type": "group", "summary": right_state["group"]},
            "attributes": self._compare_mappings(
                left={
                    key: left_state["group"].get(key)
                    for key in ("name", "description", "source", "provider", "org_unit_id")
                },
                right={
                    key: right_state["group"].get(key)
                    for key in ("name", "description", "source", "provider", "org_unit_id")
                },
            ),
            "permissions": self._compare_identifier_lists(
                [
                    {
                        "id": f"{rule['provider']}:{rule['target_id']}",
                        "label": f"{rule['provider']} {rule['target_type']} {rule['target_id']}",
                    }
                    for rule in left_state["projection_rules"]
                ],
                [
                    {
                        "id": f"{rule['provider']}:{rule['target_id']}",
                        "label": f"{rule['provider']} {rule['target_type']} {rule['target_id']}",
                    }
                    for rule in right_state["projection_rules"]
                ],
            ),
            "groups": self._compare_identifier_lists(
                [
                    {"id": member["member_id"], "label": member["member_id"], "source": member["source"]}
                    for member in left_state["memberships"]
                ],
                [
                    {"id": member["member_id"], "label": member["member_id"], "source": member["source"]}
                    for member in right_state["memberships"]
                ],
            ),
            "relationships": self._compare_identifier_lists(
                [
                    {
                        "id": self._relationship_identifier(relationship),
                        "label": self._relationship_identifier(relationship),
                    }
                    for relationship in left_state["relationships"]
                ],
                [
                    {
                        "id": self._relationship_identifier(relationship),
                        "label": self._relationship_identifier(relationship),
                    }
                    for relationship in right_state["relationships"]
                ],
            ),
            "drift": self._compare_identifier_lists(
                [
                    {"id": self._drift_identifier(drift), "label": self._drift_identifier(drift)}
                    for drift in left_state["drift_records"]
                ],
                [
                    {"id": self._drift_identifier(drift), "label": self._drift_identifier(drift)}
                    for drift in right_state["drift_records"]
                ],
            ),
        }

    def compare_user_to_projection(self, *, user_id: str, provider_id: str) -> dict[str, object]:
        """Compare a user's current provider projection bindings with desired targets."""
        user = self._require_user(user_id)
        provider = self._resolve_provider_id(provider_id)
        state = self.get_user_state(user.user_id)
        desired_rules = [
            self._projection_rule_to_dict(rule)
            for rule in self._matching_projection_rules_for_user(user=user, provider_id=provider)
        ]
        desired_targets = [
            {
                "id": f"{rule['provider']}:{rule['target_type']}:{rule['target_id']}",
                "label": f"{rule['provider']} {rule['target_type']} {rule['target_id']}",
                "rule_id": rule["rule_id"],
                "source_type": rule["source_type"],
            }
            for rule in desired_rules
        ]
        observed_targets = [
            {
                "id": f"{binding['provider']}:{binding['target_type']}:{binding['target_id']}",
                "label": f"{binding['provider']} {binding['target_type']} {binding['target_id']}",
                "status": binding["status"],
            }
            for binding in state["projection_bindings"]
            if binding["provider"] == provider.value
        ]
        drift = [drift for drift in state["drift_records"] if drift["provider"] == provider.value]
        return {
            "mode": "effective_access_vs_projection",
            "left": {"label": user.user_id, "type": "effective_access", "summary": state["user"]},
            "right": {
                "label": provider.value,
                "type": "desired_projection",
                "summary": {"provider": provider.value},
            },
            "attributes": self._compare_mappings(
                left={"effective_access_count": len(state["effective_access"])},
                right={"desired_projection_target_count": len(desired_targets)},
            ),
            "permissions": self._compare_permission_lists(state["effective_access"], []),
            "groups": self._compare_identifier_lists(observed_targets, desired_targets),
            "relationships": self._empty_diff(),
            "drift": self._compare_identifier_lists(
                [],
                [{"id": self._drift_identifier(item), "label": self._drift_identifier(item)} for item in drift],
            ),
        }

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
            # Preflight before importing users. Recheck inside the group write transaction.
            for snapshot in group_snapshots:
                mapping = self._inbound_group_mapping(
                    provider_id=provider_id, external_group_id=snapshot.external_id
                )
                group_id = mapping.canonical_group_id if mapping else f"{provider_id.value}:group:{snapshot.external_id}"
                self._check_group_owner(group_id, provider_id, snapshot.external_id)
            external_user_map: dict[str, str] = {}
            for snapshot in user_snapshots:
                user = self._find_or_create_user_from_snapshot(snapshot=snapshot, actor=actor, occurred_at=occurred_at)
                previous_link = self.store.get_external_identity_link(user_id=user.user_id, provider_id=provider_id)
                link = ExternalIdentityLink(
                    user_id=user.user_id,
                    provider_id=provider_id,
                    external_id=snapshot.external_id,
                    external_username=snapshot.username,
                    email=snapshot.email.lower() if snapshot.email else None,
                    status=self._external_status(snapshot.status),
                    last_synced_at=occurred_at,
                    last_profile_hash=snapshot.profile_hash(),
                    last_outbound_hash=previous_link.last_outbound_hash if previous_link else None,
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

            source = f"provider_sync:{provider_id.value}"
            with self.store.transaction():
                group_memberships = self._provider_group_memberships(
                    provider_id=provider_id,
                    group_snapshots=group_snapshots,
                    membership_snapshots=membership_snapshots,
                    external_user_map=external_user_map,
                    occurred_at=occurred_at,
                )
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
            self.directory.refresh()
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
            target_users = self._outbound_target_users(user_ids=user_ids)
            staged_user_actions = self._stage_outbound_user_actions(
                provider_id=provider_id,
                actor=actor,
                occurred_at=occurred_at,
                run_id=run_id,
                target_users=target_users,
            )
            staged_group_actions, matched_bindings = self._stage_outbound_group_actions(
                provider_id=provider_id,
                actor=actor,
                occurred_at=occurred_at,
                run_id=run_id,
                target_users=target_users,
            )
            self._refresh_projection_bindings(
                provider_id=provider_id,
                occurred_at=occurred_at,
                run_id=run_id,
                matched_bindings=matched_bindings,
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
                    "processed_user_actions": "0",
                    "staged_group_actions": str(staged_group_actions),
                    "processed_group_actions": "0",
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
                    "processed_user_actions": 0,
                    "staged_group_actions": staged_group_actions,
                    "processed_group_actions": 0,
                },
                occurred_at=occurred_at,
            )
            return {
                "status": "success",
                "run_id": run_id,
                "staged_user_actions": staged_user_actions,
                "processed_user_actions": 0,
                "staged_group_actions": staged_group_actions,
                "processed_group_actions": 0,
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

    def _outbound_target_users(self, *, user_ids: set[str] | None) -> list[UserRecord]:
        target_users = self.store.list_users()
        if user_ids is None:
            return target_users
        return [user for user in target_users if user.user_id in user_ids]

    def _stage_outbound_user_actions(
        self,
        *,
        provider_id: ProviderId,
        actor: str,
        occurred_at: datetime,
        run_id: str,
        target_users: list[UserRecord],
    ) -> int:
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
        return staged_user_actions

    def _stage_outbound_group_actions(
        self,
        *,
        provider_id: ProviderId,
        actor: str,
        occurred_at: datetime,
        run_id: str,
        target_users: list[UserRecord],
    ) -> tuple[int, list[ProviderProjectionBinding]]:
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
        return staged_group_actions, matched_bindings

    def _refresh_projection_bindings(
        self,
        *,
        provider_id: ProviderId,
        occurred_at: datetime,
        run_id: str,
        matched_bindings: list[ProviderProjectionBinding],
    ) -> None:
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
        force: bool = False,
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
        if not force and same_payload and existing.status == ProviderActionStatus.SUCCEEDED:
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
    ):
        return self._require_provider_action_runner().run_pending_actions(
            provider_id=provider_id,
            actor=actor,
            occurred_at=occurred_at,
            run_id=run_id,
            action_types=action_types,
            force_retry=force_retry,
        )

    def _run_worker_cycle_for_provider(
        self,
        *,
        provider_id: ProviderId,
        actor: str,
        occurred_at: datetime,
        run_id: str,
    ) -> dict[str, object]:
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
            force_retry=False,
        )
        processed_user_ids = set(user_action_results.processed_subject_ids)
        staged_group_actions = 0
        matched_bindings: list[ProviderProjectionBinding] = []
        if processed_user_ids:
            staged_group_actions, matched_bindings = self._stage_outbound_group_actions(
                provider_id=provider_id,
                actor=actor,
                occurred_at=occurred_at,
                run_id=run_id,
                target_users=self._outbound_target_users(user_ids=processed_user_ids),
            )
        group_action_results = self._process_provider_action_queue(
            provider_id=provider_id,
            actor=actor,
            occurred_at=occurred_at,
            run_id=run_id,
            action_types=(ProviderActionType.RECONCILE_GROUP_MEMBERSHIP,),
            force_retry=False,
        )
        if matched_bindings or group_action_results.processed:
            self._refresh_projection_bindings(
                provider_id=provider_id,
                occurred_at=occurred_at,
                run_id=run_id,
                matched_bindings=matched_bindings,
            )
            self._recalculate_provider_drift(provider_id=provider_id, occurred_at=occurred_at)
        return {
            "provider": provider_id.value,
            "claimed_action_count": (
                user_action_results.claimed_action_count + group_action_results.claimed_action_count
            ),
            "processed_user_actions": user_action_results.processed,
            "processed_group_actions": group_action_results.processed,
            "succeeded_actions": user_action_results.succeeded + group_action_results.succeeded,
            "retried_actions": user_action_results.retried + group_action_results.retried,
            "failed_actions": user_action_results.failed + group_action_results.failed,
            "staged_group_actions": staged_group_actions,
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

        # Never apply stale membership snapshots to an unmapped target.
        if not any(rule.provider_id == action.provider_id and rule.target_id == payload["group_external_id"]
                   for rule in self.iam_config.projection_rules):
            return ProviderOperationResult(
                provider_id=action.provider_id,
                action=action.action_type.value,
                success=False,
                external_id=payload["group_external_id"],
                correlation_id=correlation_id,
                retryable=False,
                error="Group projection is no longer configured.",
                error_code="projection_removed",
            )
        if not self.directory.projection_allowed(action.provider_id.value, payload["group_external_id"]):
            return ProviderOperationResult(
                provider_id=action.provider_id,
                action=action.action_type.value,
                success=False,
                external_id=payload["group_external_id"],
                correlation_id=correlation_id,
                retryable=False,
                error="Projection configuration changed. Administrator review required.",
                error_code="projection_review_required",
            )
        current = self._desired_group_memberships(action.provider_id)
        result = connector.reconcile_group_memberships(
            group_external_id=payload["group_external_id"],
            desired_member_external_ids=current.get(payload["group_external_id"], set()),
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
            if field_name in PROFILE_FIELDS:
                continue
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
        effective_access = self._effective_permission_set(user.user_id, provider_id=provider_id)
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
        attributes = [(k, v) for k, v in metadata.items() if k in PROFILE_FIELDS]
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

    def _effective_permission_set(self, user_id: str, *, provider_id: ProviderId | None = None) -> set[PermissionGrant]:
        grants = {grant.to_permission_grant() for grant in self._active_grants_for_user(user_id)}
        grants.update(
            PermissionGrant(
                app_id=str(item["app"]),
                resource_type=item["resource_type"],
                resource_id=item["resource_id"],
                permission=str(item["permission"]),
            )
            for item in self._relationship_derived_for_user(user_id)
            if provider_id is None or item.get("route", provider_id.value) == provider_id.value
        )
        return grants

    def _expanded_group_ids(self, user_id: str) -> set[str]:
        memberships = self.store.list_group_memberships(member_id=user_id)
        expanded = {m.group_id for m in memberships if m.member_type == GroupMemberType.USER}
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
        # A conflicting local ID cannot stand in for an inbound projection source.
        for mapping in self.iam_config.inbound_group_mappings:
            if mapping.canonical_group_id in expanded:
                group = self.store.get_group(mapping.canonical_group_id)
                if not group or (group.provider_id, group.external_id) != (
                    mapping.provider_id, mapping.external_group_id
                ):
                    expanded.discard(mapping.canonical_group_id)
        return expanded

    def _check_group_owner(self, group_id: str, provider_id: ProviderId, external_id: str) -> GroupRecord | None:
        existing = self.store.get_group(group_id)
        if existing and (existing.provider_id != provider_id or existing.external_id != external_id):
            raise DomainValidationError(f"Group ownership conflict for '{group_id}'. Resolve the inbound mapping.")
        return existing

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
        existing = self._check_group_owner(group_id, provider_id, external_id)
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

    def _record_worker_state(
        self,
        *,
        worker_id: str,
        status: WorkerRunStatus,
        occurred_at: datetime,
        run_id: str,
        last_error: str | None,
        claimed_action_count: int,
        details: dict[str, str],
    ) -> None:
        existing = {state.worker_id: state for state in self.store.list_worker_states()}.get(worker_id)
        self.store.upsert_worker_state(
            WorkerStateRecord(
                worker_id=worker_id,
                status=status,
                last_started_at=(
                    occurred_at
                    if status == WorkerRunStatus.RUNNING
                    else existing.last_started_at if existing else occurred_at
                ),
                last_completed_at=(
                    occurred_at
                    if status != WorkerRunStatus.RUNNING
                    else existing.last_completed_at if existing else None
                ),
                last_success_at=(
                    occurred_at
                    if status == WorkerRunStatus.SUCCESS
                    else existing.last_success_at if existing else None
                ),
                last_heartbeat_at=occurred_at,
                claimed_action_count=claimed_action_count,
                last_error=last_error,
                run_id=run_id,
                details=tuple(sorted(details.items())),
            )
        )

    def _run_scheduled_operation(
        self,
        *,
        actor: str,
        scheduler_id: str,
        run_id: str,
        occurred_at: datetime,
        seam: ScheduledOperationSeam,
        operation: Callable[[], dict[str, object]],
        failures: list[dict[str, str]],
    ) -> dict[str, object]:
        try:
            result = operation()
        except Exception as exc:
            payload = {
                "operation_id": seam.operation_id,
                "service_method": seam.service_method,
                "status": "failed",
                "error": str(exc),
            }
            failures.append({"operation_id": seam.operation_id, "error": str(exc)})
            self.store.append_audit_event(
                event_type="SCHEDULER_JOB_FAILED",
                actor=actor,
                subject_id=scheduler_id,
                payload={
                    "scheduler_id": scheduler_id,
                    "run_id": run_id,
                    **payload,
                },
                occurred_at=occurred_at,
            )
            log_structured(
                self.logger,
                "scheduler_job_failed",
                actor=actor,
                scheduler_id=scheduler_id,
                run_id=run_id,
                operation_id=seam.operation_id,
                error=str(exc),
            )
            return payload

        payload = {
            "operation_id": seam.operation_id,
            "service_method": seam.service_method,
            "status": "success",
            "result": result,
        }
        self.store.append_audit_event(
            event_type="SCHEDULER_JOB_COMPLETED",
            actor=actor,
            subject_id=scheduler_id,
            payload={
                "scheduler_id": scheduler_id,
                "run_id": run_id,
                **payload,
            },
            occurred_at=occurred_at,
        )
        log_structured(
            self.logger,
            "scheduler_job_completed",
            actor=actor,
            scheduler_id=scheduler_id,
            run_id=run_id,
            operation_id=seam.operation_id,
        )
        return payload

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

    def _normalize_filter_value(self, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        return normalized or None

    def _matches_filter_value(self, actual: object, expected: str | None) -> bool:
        if expected is None:
            return True
        if actual is None:
            return False
        return expected.lower() in str(actual).lower()

    def _enrich_user_summary(
        self,
        user: UserRecord,
        linked_provider_map: dict[str, set[str]],
    ) -> dict[str, object]:
        payload = user.to_dict()
        linked_providers = sorted(linked_provider_map.get(user.user_id, set()))
        payload["linked_providers"] = linked_providers
        payload["has_linked_provider"] = bool(linked_providers)
        return payload

    def _matches_user_filters(self, *, user: dict[str, object], filters: dict[str, str | None]) -> bool:
        if not self._matches_filter_value(user.get("user_id"), filters["user_id"]):
            return False
        if not self._matches_filter_value(user.get("name"), filters["name"]):
            return False
        if not self._matches_filter_value(user.get("email"), filters["email"]):
            return False
        if not self._matches_filter_value(user.get("role"), filters["role"]):
            return False
        if not self._matches_filter_value(user.get("status"), filters["status"]):
            return False
        if not self._matches_filter_value(user.get("department"), filters["department"]):
            return False
        if not self._matches_filter_value(user.get("manager"), filters["manager"]):
            return False
        linked_provider_filter = filters["linked_provider"]
        if linked_provider_filter is None:
            return True
        normalized = linked_provider_filter.lower()
        linked_providers = [str(item) for item in user.get("linked_providers", [])]
        if normalized in {"yes", "true", "linked", "present"}:
            return bool(linked_providers)
        if normalized in {"no", "false", "unlinked", "none"}:
            return not linked_providers
        return any(normalized in provider.lower() for provider in linked_providers)

    def _active_grants_for_user(self, user_id: str) -> list[ProvisionedAccess]:
        return sorted(self.provisioner.list_access(user_id), key=self._provisioned_access_sort_key)

    def _relationship_derived_for_user(self, user_id: str) -> list[dict[str, object]]:
        return sorted(
            self.authorization.relationship_derived_access(user_id),
            key=lambda item: self._permission_sort_key(
                PermissionGrant(
                    app_id=str(item["app"]),
                    resource_type=item["resource_type"],
                    resource_id=item["resource_id"],
                    permission=str(item["permission"]),
                )
            ),
        )

    def _effective_access_for_user(
        self,
        user_id: str,
        *,
        grants: list[ProvisionedAccess] | None = None,
        relationship_derived: list[dict[str, object]] | None = None,
    ) -> list[PermissionGrant]:
        current_grants = grants if grants is not None else self._active_grants_for_user(user_id)
        derived = relationship_derived if relationship_derived is not None else self._relationship_derived_for_user(user_id)
        return sorted(
            {
                grant.to_permission_grant() for grant in current_grants
            }
            | {
                PermissionGrant(
                    app_id=str(item["app"]),
                    resource_type=item["resource_type"],
                    resource_id=item["resource_id"],
                    permission=str(item["permission"]),
                )
                for item in derived
            },
            key=self._permission_sort_key,
        )

    def _user_profile_changes(
        self,
        *,
        previous: UserRecord,
        updated: UserRecord,
    ) -> dict[str, dict[str, str | None]]:
        changes: dict[str, dict[str, str | None]] = {}
        for field_name in ("name", "email", "department", "manager", "role"):
            previous_value = getattr(previous, field_name)
            updated_value = getattr(updated, field_name)
            if previous_value == updated_value:
                continue
            changes[field_name] = {"previous": previous_value, "new": updated_value}
        return changes

    def _control_plane_precedence_rank(self, field_name: str) -> int:
        rule = self.iam_config.field_authority.get(field_name)
        if rule is None:
            return 0
        try:
            return rule.precedence.index(CONTROL_PLANE_SOURCE)
        except ValueError:
            return len(rule.precedence)

    def _matches_group_filters(self, *, group: dict[str, object], filters: dict[str, str | None]) -> bool:
        if not self._matches_filter_value(group.get("group_id"), filters["group_id"]):
            return False
        if not self._matches_filter_value(group.get("name"), filters["name"]):
            return False
        if not self._matches_filter_value(group.get("provider"), filters["provider"]):
            return False
        if not self._matches_filter_value(group.get("source"), filters["source"]):
            return False
        if not (
            self._matches_filter_value(group.get("org_unit_id"), filters["org_unit"])
            or self._matches_filter_value(group.get("org_unit_name"), filters["org_unit"])
        ):
            return False
        return True

    @staticmethod
    def _group_is_editable(group: GroupRecord) -> bool:
        return group.provider_id is None

    @staticmethod
    def _org_unit_is_editable(org_unit: OrgUnitRecord) -> bool:
        return org_unit.provider_id is None

    def _group_changes(
        self,
        *,
        previous: GroupRecord,
        updated: GroupRecord,
    ) -> dict[str, dict[str, str | None]]:
        changes: dict[str, dict[str, str | None]] = {}
        for field_name in ("name", "description", "source", "org_unit_id"):
            previous_value = getattr(previous, field_name)
            updated_value = getattr(updated, field_name)
            if previous_value == updated_value:
                continue
            changes[field_name] = {"previous": previous_value, "new": updated_value}
        return changes

    def _org_unit_changes(
        self,
        *,
        previous: OrgUnitRecord,
        updated: OrgUnitRecord,
    ) -> dict[str, dict[str, str | None]]:
        changes: dict[str, dict[str, str | None]] = {}
        for field_name in ("name", "parent_org_unit_id", "source"):
            previous_value = getattr(previous, field_name)
            updated_value = getattr(updated, field_name)
            if previous_value == updated_value:
                continue
            changes[field_name] = {"previous": previous_value, "new": updated_value}
        return changes

    def _resource_changes(
        self,
        *,
        previous: ResourceRecord,
        updated: ResourceRecord,
    ) -> dict[str, dict[str, object]]:
        changes: dict[str, dict[str, object]] = {}
        for field_name in ("display_name", "external_resource_id", "org_unit_id", "attributes"):
            previous_value = getattr(previous, field_name)
            updated_value = getattr(updated, field_name)
            if previous_value == updated_value:
                continue
            changes[field_name] = {"previous": previous_value, "new": updated_value}
        return changes

    def _paginate_items(
        self,
        items: list[_Item],
        *,
        page: int | None,
        per_page: int | None,
    ) -> tuple[list[_Item], dict[str, int | bool | None]]:
        total_items = len(items)
        if page is None and per_page is None:
            return items, {
                "page": 1,
                "per_page": total_items,
                "total_items": total_items,
                "total_pages": 1,
                "has_previous": False,
                "has_next": False,
                "previous_page": None,
                "next_page": None,
                "start_index": 1 if total_items else 0,
                "end_index": total_items,
                "is_paginated": False,
            }

        resolved_per_page = self._resolve_per_page(per_page, default=25)
        total_pages = max(1, (total_items + resolved_per_page - 1) // resolved_per_page)
        resolved_page = self._resolve_page(page, total_pages=total_pages)
        start = (resolved_page - 1) * resolved_per_page
        end = start + resolved_per_page
        page_items = items[start:end]
        start_index = start + 1 if total_items else 0
        end_index = min(end, total_items)
        return page_items, {
            "page": resolved_page,
            "per_page": resolved_per_page,
            "total_items": total_items,
            "total_pages": total_pages,
            "has_previous": resolved_page > 1,
            "has_next": resolved_page < total_pages,
            "previous_page": resolved_page - 1 if resolved_page > 1 else None,
            "next_page": resolved_page + 1 if resolved_page < total_pages else None,
            "start_index": start_index,
            "end_index": end_index,
            "is_paginated": total_pages > 1,
        }

    @staticmethod
    def _resolve_page(value: int | None, *, total_pages: int) -> int:
        if value is None:
            return 1
        return max(1, min(value, total_pages))

    @staticmethod
    def _resolve_per_page(value: int | None, *, default: int) -> int:
        if value is None:
            return default
        return max(1, min(value, 100))

    def _org_unit_parent_creates_cycle(
        self,
        *,
        org_unit_id: str,
        parent_org_unit_id: str,
    ) -> bool:
        visited: set[str] = set()
        current = self.store.get_org_unit(parent_org_unit_id)
        while current is not None and current.org_unit_id not in visited:
            if current.org_unit_id == org_unit_id:
                return True
            visited.add(current.org_unit_id)
            current = self.store.get_org_unit(current.parent_org_unit_id) if current.parent_org_unit_id else None
        return False

    @staticmethod
    def _projection_rule_to_dict(rule: ProjectionRule) -> dict[str, object]:
        payload: dict[str, object] = {
            "rule_id": rule.rule_id,
            "provider": rule.provider_id.value,
            "source_type": rule.source_type.value,
            "target_type": rule.target_type.value,
            "target_id": rule.target_id,
            "role_id": rule.role_id,
            "canonical_group_id": rule.canonical_group_id,
        }
        if rule.permission_grant is not None:
            payload["permission_grant"] = rule.permission_grant.to_dict()
        return payload

    def _permission_records_for_user(self, *, user: UserRecord, view: str) -> list[dict[str, object]]:
        grants = self._active_grants_for_user(user.user_id)
        derived = self._relationship_derived_for_user(user.user_id)
        if view == "effective_access":
            source_map: dict[str, set[str]] = {}
            for grant in grants:
                identifier = self._permission_identifier(grant.to_dict())
                source_map.setdefault(identifier, set()).add(grant.source.value)
            for item in derived:
                identifier = self._permission_identifier(item)
                source_map.setdefault(identifier, set()).add(str(item["source"]))
            records = []
            for permission in self._effective_access_for_user(user.user_id, grants=grants, relationship_derived=derived):
                payload = permission.to_dict()
                identifier = self._permission_identifier(payload)
                records.append(
                    {
                        "principal": user.user_id,
                        "principal_name": user.name,
                        "principal_email": user.email,
                        "principal_status": user.status.value,
                        "app": payload["app"],
                        "resource_type": payload["resource_type"],
                        "resource_id": payload["resource_id"],
                        "permission": payload["permission"],
                        "source": ", ".join(sorted(source_map.get(identifier, {"effective"}))),
                        "granted_at": None,
                        "expires_at": None,
                        "granted_by": None,
                        "reason": None,
                        "is_manual": "manual" in source_map.get(identifier, set()),
                    }
                )
            return sorted(records, key=self._permission_record_sort_key)

        grant_records: list[dict[str, object]] = []
        if view == "direct_grants":
            scoped_grants = [grant for grant in grants if grant.source == AccessSource.MANUAL]
        elif view == "role_derived_access":
            scoped_grants = [grant for grant in grants if grant.source == AccessSource.ROLE]
        elif view == "break_glass_grants":
            scoped_grants = [grant for grant in grants if grant.source == AccessSource.BREAK_GLASS]
        elif view == "resource_scoped_permissions":
            scoped_grants = [grant for grant in grants if grant.resource_type is not None]
        else:
            scoped_grants = []
        for grant in scoped_grants:
            grant_records.append(
                self._permission_record_from_grant(user=user, grant=grant)
            )
        if view == "relationship_derived_access":
            grant_records.extend(
                self._permission_record_from_relationship(user=user, item=item)
                for item in derived
            )
        if view == "resource_scoped_permissions":
            grant_records.extend(
                self._permission_record_from_relationship(user=user, item=item)
                for item in derived
                if item["resource_type"] is not None
            )
        return sorted(grant_records, key=self._permission_record_sort_key)

    def _permission_record_from_grant(
        self,
        *,
        user: UserRecord,
        grant: ProvisionedAccess,
    ) -> dict[str, object]:
        return {
            "principal": user.user_id,
            "principal_name": user.name,
            "principal_email": user.email,
            "principal_status": user.status.value,
            "app": grant.app_id,
            "resource_type": grant.resource_type,
            "resource_id": grant.resource_id,
            "permission": grant.permission,
            "source": grant.source.value,
            "granted_at": grant.granted_at.isoformat(),
            "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
            "granted_by": grant.granted_by,
            "reason": grant.reason,
            "is_manual": grant.source == AccessSource.MANUAL,
        }

    def _permission_record_from_relationship(
        self,
        *,
        user: UserRecord,
        item: dict[str, object],
    ) -> dict[str, object]:
        relationship = item.get("relationship", {})
        return {
            "principal": user.user_id,
            "principal_name": user.name,
            "principal_email": user.email,
            "principal_status": user.status.value,
            "app": item["app"],
            "resource_type": item["resource_type"],
            "resource_id": item["resource_id"],
            "permission": item["permission"],
            "source": "relationship",
            "granted_at": None,
            "expires_at": None,
            "granted_by": None,
            "reason": relationship.get("relation"),
            "via_group_id": item.get("via_group_id"),
            "relationship": relationship,
            "is_manual": False,
        }

    def _matches_permission_filters(self, *, record: dict[str, object], filters: dict[str, str | None]) -> bool:
        if filters["principal"] and not (
            self._matches_filter_value(record.get("principal"), filters["principal"])
            or self._matches_filter_value(record.get("principal_name"), filters["principal"])
            or self._matches_filter_value(record.get("principal_email"), filters["principal"])
        ):
            return False
        if not self._matches_filter_value(record.get("app"), filters["app"]):
            return False
        if not self._matches_filter_value(record.get("resource_type"), filters["resource_type"]):
            return False
        if not self._matches_filter_value(record.get("resource_id"), filters["resource_id"]):
            return False
        if not self._matches_filter_value(record.get("permission"), filters["permission"]):
            return False
        if not self._matches_filter_value(record.get("source"), filters["source"]):
            return False
        return True

    @staticmethod
    def _permission_record_sort_key(record: dict[str, object]) -> tuple[str, str, str, str, str]:
        return (
            str(record.get("principal", "")),
            str(record.get("app", "")),
            str(record.get("resource_type") or ""),
            str(record.get("resource_id") or ""),
            str(record.get("permission", "")),
        )

    @staticmethod
    def _compare_mappings(left: dict[str, object], right: dict[str, object]) -> dict[str, list[dict[str, object]]]:
        shared: list[dict[str, object]] = []
        mismatched: list[dict[str, object]] = []
        only_left: list[dict[str, object]] = []
        only_right: list[dict[str, object]] = []
        for key in sorted(set(left) | set(right)):
            if key not in right:
                only_left.append({"field": key, "value": left[key]})
            elif key not in left:
                only_right.append({"field": key, "value": right[key]})
            elif left[key] == right[key]:
                shared.append({"field": key, "value": left[key]})
            else:
                mismatched.append({"field": key, "left": left[key], "right": right[key]})
        return {
            "shared": shared,
            "mismatched": mismatched,
            "only_left": only_left,
            "only_right": only_right,
        }

    def _compare_permission_lists(
        self,
        left: list[dict[str, object]],
        right: list[dict[str, object]],
    ) -> dict[str, list[dict[str, object]]]:
        return self._compare_identifier_lists(
            [
                {
                    **permission,
                    "id": self._permission_identifier(permission),
                    "label": self._permission_identifier(permission),
                }
                for permission in left
            ],
            [
                {
                    **permission,
                    "id": self._permission_identifier(permission),
                    "label": self._permission_identifier(permission),
                }
                for permission in right
            ],
        )

    @staticmethod
    def _compare_identifier_lists(
        left: list[dict[str, object]],
        right: list[dict[str, object]],
    ) -> dict[str, list[dict[str, object]]]:
        left_map = {str(item["id"]): item for item in left}
        right_map = {str(item["id"]): item for item in right}
        return {
            "shared": [left_map[key] for key in sorted(set(left_map) & set(right_map))],
            "only_left": [left_map[key] for key in sorted(set(left_map) - set(right_map))],
            "only_right": [right_map[key] for key in sorted(set(right_map) - set(left_map))],
            "mismatched": [],
        }

    @staticmethod
    def _empty_diff() -> dict[str, list[dict[str, object]]]:
        return {"shared": [], "only_left": [], "only_right": [], "mismatched": []}

    @staticmethod
    def _permission_identifier(permission: dict[str, object]) -> str:
        resource_type = permission.get("resource_type")
        resource_id = permission.get("resource_id")
        if resource_type and resource_id:
            return f"{permission['app']}:{resource_type}:{resource_id}:{permission['permission']}"
        return f"{permission['app']}:{permission['permission']}"

    @staticmethod
    def _relationship_identifier(relationship: dict[str, object]) -> str:
        return (
            f"{relationship['subject_type']}:{relationship['subject_id']}:"
            f"{relationship['relation']}:{relationship['object_type']}:{relationship['object_id']}"
        )

    @staticmethod
    def _drift_identifier(drift: dict[str, object]) -> str:
        return f"{drift['provider']}:{drift['entity_id']}:{drift['drift_kind']}:{drift['status']}"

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

    def _normalize_string_mapping(
        self,
        field_name: str,
        value: dict[str, str] | None | object,
    ) -> tuple[tuple[str, str], ...]:
        if value is None:
            return ()
        if not isinstance(value, dict):
            raise DomainValidationError(f"Field '{field_name}' must be an object.")
        normalized: list[tuple[str, str]] = []
        for key, item in value.items():
            if not isinstance(key, str) or not key.strip():
                raise DomainValidationError(f"Field '{field_name}' contains an invalid key.")
            if not isinstance(item, str) or not item.strip():
                raise DomainValidationError(
                    f"Field '{field_name}' contains an invalid value for key '{key}'."
                )
            normalized.append((key.strip(), item.strip()))
        return tuple(sorted(normalized))

    def _resolve_group_member_type(self, value: str) -> GroupMemberType:
        normalized = self._normalize_required("member_type", value)
        try:
            return GroupMemberType(normalized)
        except ValueError as exc:
            raise DomainValidationError(
                "member_type must be 'user' or 'group'."
            ) from exc

    def _require_user(self, user_id: str) -> UserRecord:
        user = self.store.get_user(self._normalize_required("user_id", user_id))
        if user is None:
            raise NotFoundError(f"User '{user_id}' was not found.")
        return user

    def _membership_is_editable(self, group: GroupRecord) -> bool:
        # Once enrolled, all manual changes must use the manager-checked portal.
        return self._group_is_editable(group) and not self.directory.one(
            "SELECT 1 FROM enrollment WHERE group_id=?", group.group_id
        )

    def _require_manual_group(self, group_id: str) -> GroupRecord:
        group = self._require_group(group_id)
        if not self._group_is_editable(group):
            raise DomainValidationError("Provider-managed groups are read-only in the operator UI.")
        if not self._membership_is_editable(group):
            raise DomainValidationError("Use the directory workflow for enrolled groups.")
        return group

    def _require_group(self, group_id: str) -> GroupRecord:
        group = self.store.get_group(self._normalize_required("group_id", group_id))
        if group is None:
            raise NotFoundError(f"Group '{group_id}' was not found.")
        return group

    def _require_resource(self, resource_id: str) -> ResourceRecord:
        resource = self.store.get_resource(self._normalize_required("resource_id", resource_id))
        if resource is None:
            raise NotFoundError(f"Resource '{resource_id}' was not found.")
        return resource

    def _require_org_unit(self, org_unit_id: str) -> OrgUnitRecord:
        org_unit = self.store.get_org_unit(self._normalize_required("org_unit_id", org_unit_id))
        if org_unit is None:
            raise NotFoundError(f"Org unit '{org_unit_id}' was not found.")
        return org_unit

    def _require_active_user(self, user_id: str) -> UserRecord:
        user = self._require_user(user_id)
        if user.status != UserStatus.ACTIVE:
            raise DomainValidationError(f"User '{user.user_id}' is not active.")
        return user

    def _require_provider_action_record(self, action_id: int) -> ProviderActionRecord:
        if action_id <= 0:
            raise DomainValidationError("Field 'action_id' must be a positive integer.")
        action = self.store.get_provider_action_by_id(action_id)
        if action is None:
            raise NotFoundError(f"Provider action '{action_id}' was not found.")
        return action

    def _require_drift_record(self, drift_id: str) -> DriftRecord:
        normalized_drift_id = self._normalize_required("drift_id", drift_id)
        record = self.store.get_drift_record(normalized_drift_id)
        if record is None:
            raise NotFoundError(f"Drift record '{normalized_drift_id}' was not found.")
        return record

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

    def _snapshot_metadata(self, snapshot: ExternalUserSnapshot) -> tuple[tuple[str, str], ...]:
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
        metadata.extend((k, v) for k, v in snapshot.attributes if k in PROFILE_FIELDS)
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
    def _worker_run_id(worker_id: str, occurred_at: datetime) -> str:
        return f"{worker_id}:{occurred_at.isoformat()}"

    @staticmethod
    def _scheduler_run_id(scheduler_id: str, occurred_at: datetime) -> str:
        return f"{scheduler_id}:{occurred_at.isoformat()}"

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
    def _remediation_correlation_id(
        *,
        remediation_type: str,
        identifier: str,
        occurred_at: datetime,
    ) -> str:
        return f"{remediation_type}:{identifier}:{occurred_at.isoformat()}"

    @staticmethod
    def _utcnow() -> datetime:
        return datetime.now(timezone.utc).replace(microsecond=0)
