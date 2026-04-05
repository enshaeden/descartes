"""Internal provider action runner abstractions."""

from __future__ import annotations

from dataclasses import dataclass, replace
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

    def claim_provider_actions(
        self,
        *,
        provider_id: ProviderId,
        action_types: tuple[ProviderActionType, ...],
        occurred_at: datetime,
        run_id: str,
        limit: int,
        force_retry: bool,
        stale_processing_after: datetime,
    ) -> list[ProviderActionRecord]:
        """Claim provider actions for worker execution."""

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
    processed_subject_ids: tuple[str, ...] = ()
    claimed_action_count: int = 0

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
    """Run provider actions through the SQLite-backed worker claim path."""

    def __init__(
        self,
        *,
        store: ProviderActionStore,
        execute_action: ProviderActionExecutor,
        retry_delay_seconds: RetryDelaySecondsCalculator,
        max_attempts: int,
        claim_timeout_seconds: int = 300,
        max_claims_per_run: int = 100,
    ) -> None:
        self.store = store
        self.execute_action = execute_action
        self.retry_delay_seconds = retry_delay_seconds
        self.max_attempts = max_attempts
        self.claim_timeout_seconds = claim_timeout_seconds
        self.max_claims_per_run = max_claims_per_run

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
        """Run currently claimable actions in the worker execution mode."""
        summary = ProviderActionRunSummary()
        queued_actions = self.store.claim_provider_actions(
            provider_id=provider_id,
            action_types=action_types,
            occurred_at=occurred_at,
            run_id=run_id,
            limit=self.max_claims_per_run,
            force_retry=force_retry,
            stale_processing_after=occurred_at - timedelta(seconds=self.claim_timeout_seconds),
        )
        for action in queued_actions:
            summary = replace(
                summary,
                processed=summary.processed + 1,
                processed_subject_ids=summary.processed_subject_ids + (action.subject_id,),
                claimed_action_count=len(queued_actions),
            )
            result = self.execute_action(
                action=action,
                actor=actor,
                occurred_at=occurred_at,
                correlation_id=run_id,
            )
            attempts = action.attempt_count + 1
            if result.success:
                summary = replace(summary, succeeded=summary.succeeded + 1)
                self.store.update_provider_action(
                    ProviderActionRecord(
                        action_id=action.action_id,
                        provider_id=action.provider_id,
                        action_type=action.action_type,
                        idempotency_key=action.idempotency_key,
                        subject_id=action.subject_id,
                        correlation_id=run_id,
                        status=ProviderActionStatus.SUCCEEDED,
                        attempt_count=attempts,
                        payload=action.payload,
                        external_id=result.external_id or action.external_id,
                        next_attempt_at=None,
                        last_attempted_at=occurred_at,
                        last_error=None,
                        created_at=action.created_at,
                        updated_at=occurred_at,
                    )
                )
            else:
                retry_status = (
                    ProviderActionStatus.FAILED
                    if (not result.retryable or attempts >= self.max_attempts)
                    else ProviderActionStatus.RETRY_SCHEDULED
                )
                if retry_status == ProviderActionStatus.RETRY_SCHEDULED:
                    summary = replace(summary, retried=summary.retried + 1)
                else:
                    summary = replace(summary, failed=summary.failed + 1)
                self.store.update_provider_action(
                    ProviderActionRecord(
                        action_id=action.action_id,
                        provider_id=action.provider_id,
                        action_type=action.action_type,
                        idempotency_key=action.idempotency_key,
                        subject_id=action.subject_id,
                        correlation_id=run_id,
                        status=retry_status,
                        attempt_count=attempts,
                        payload=action.payload,
                        external_id=action.external_id,
                        next_attempt_at=(
                            occurred_at + timedelta(seconds=self.retry_delay_seconds(attempts))
                            if retry_status == ProviderActionStatus.RETRY_SCHEDULED
                            else None
                        ),
                        last_attempted_at=occurred_at,
                        last_error=result.error or "provider action failed",
                        created_at=action.created_at,
                        updated_at=occurred_at,
                    )
                )
            self.store.append_audit_event(
                event_type="PROVIDER_ACTION_RESULT",
                actor=actor,
                subject_id=action.subject_id,
                payload={
                    "provider": provider_id.value,
                    "action_id": action.action_id,
                    "requested_action": action.action_type.value,
                    "attempt_count": attempts,
                    "result": result.to_dict(),
                },
                occurred_at=occurred_at,
            )
        return summary
