"""Internal provider action runner abstractions."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable, Protocol

from descartes.domain.iam import (
    ProviderActionRecord,
    ProviderActionStatus,
    ProviderActionType,
    ProviderId,
    ProviderOperationResult,
)


class ProviderActionStore(Protocol):
    """Persistence operations needed by provider action runners."""

    def list_provider_actions(
        self,
        *,
        provider_id: ProviderId | None = None,
        subject_id: str | None = None,
        statuses: tuple[ProviderActionStatus, ...] | None = None,
    ) -> list[ProviderActionRecord]:
        """Return provider actions filtered for execution."""

    def update_provider_action(self, action: ProviderActionRecord) -> None:
        """Persist an updated provider action record."""

    def append_audit_event(
        self,
        *,
        event_type: str,
        actor: str,
        subject_id: str,
        payload: dict[str, object],
        occurred_at: datetime,
    ) -> None:
        """Append an audit event."""


class ProviderActionRunner(Protocol):
    """Execute durable outbound provider actions."""

    def run_pending_actions(
        self,
        *,
        provider_id: ProviderId,
        actor: str,
        occurred_at: datetime,
        run_id: str,
        action_types: tuple[ProviderActionType, ...],
        force_retry: bool,
    ) -> "ProviderActionRunSummary":
        """Run pending provider actions that are eligible for execution."""


@dataclass(frozen=True)
class ProviderActionRunSummary:
    """Execution summary returned by a provider action runner."""

    processed: int = 0
    succeeded: int = 0
    retried: int = 0
    failed: int = 0

    def to_dict(self) -> dict[str, int]:
        """Return the summary in the legacy dict format used by sync responses."""
        return {
            "processed": self.processed,
            "succeeded": self.succeeded,
            "retried": self.retried,
            "failed": self.failed,
        }


ProviderActionExecutor = Callable[..., ProviderOperationResult]
RetryDelaySecondsCalculator = Callable[[int], int]


class InlineProviderActionRunner:
    """Run provider actions inline using the existing in-process path."""

    def __init__(
        self,
        *,
        store: ProviderActionStore,
        execute_action: ProviderActionExecutor,
        retry_delay_seconds: RetryDelaySecondsCalculator,
        max_attempts: int,
    ) -> None:
        self.store = store
        self.execute_action = execute_action
        self.retry_delay_seconds = retry_delay_seconds
        self.max_attempts = max_attempts

    def run_pending_actions(
        self,
        *,
        provider_id: ProviderId,
        actor: str,
        occurred_at: datetime,
        run_id: str,
        action_types: tuple[ProviderActionType, ...],
        force_retry: bool,
    ) -> ProviderActionRunSummary:
        """Run currently pending actions in the existing inline execution mode."""
        summary = ProviderActionRunSummary()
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

            summary = ProviderActionRunSummary(
                processed=summary.processed + 1,
                succeeded=summary.succeeded,
                retried=summary.retried,
                failed=summary.failed,
            )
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
            result = self.execute_action(
                action=processing,
                actor=actor,
                occurred_at=occurred_at,
                correlation_id=run_id,
            )
            attempts = action.attempt_count + 1
            if result.success:
                summary = ProviderActionRunSummary(
                    processed=summary.processed,
                    succeeded=summary.succeeded + 1,
                    retried=summary.retried,
                    failed=summary.failed,
                )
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
                    if attempts >= self.max_attempts
                    else ProviderActionStatus.RETRY_SCHEDULED
                )
                if retry_status == ProviderActionStatus.RETRY_SCHEDULED:
                    summary = ProviderActionRunSummary(
                        processed=summary.processed,
                        succeeded=summary.succeeded,
                        retried=summary.retried + 1,
                        failed=summary.failed,
                    )
                else:
                    summary = ProviderActionRunSummary(
                        processed=summary.processed,
                        succeeded=summary.succeeded,
                        retried=summary.retried,
                        failed=summary.failed + 1,
                    )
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
                            occurred_at + timedelta(seconds=self.retry_delay_seconds(attempts))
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
        return summary
