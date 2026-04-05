"""Runtime-role scaffolding for the service-shaped roadmap."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class RuntimeRole(StrEnum):
    """Supported Descartes runtime roles."""

    APP = "app"
    WORKER = "worker"
    SCHEDULER = "scheduler"


@dataclass(frozen=True)
class ScheduledOperationSeam:
    """Existing service method that can later be driven by a scheduler."""

    operation_id: str
    service_method: str
    description: str

    def to_dict(self) -> dict[str, str]:
        """Return a JSON-friendly representation of the scheduled operation seam."""
        return {
            "operation_id": self.operation_id,
            "service_method": self.service_method,
            "description": self.description,
        }


class WorkerRunStatus(StrEnum):
    """Worker runtime status."""

    IDLE = "idle"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"


@dataclass(frozen=True)
class WorkerStateRecord:
    """Persisted worker runtime state for operator visibility."""

    worker_id: str
    status: WorkerRunStatus
    last_started_at: datetime | None
    last_completed_at: datetime | None
    last_success_at: datetime | None
    last_heartbeat_at: datetime | None
    claimed_action_count: int
    last_error: str | None
    run_id: str | None
    details: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "worker_id": self.worker_id,
            "status": self.status.value,
            "last_started_at": self.last_started_at.isoformat() if self.last_started_at else None,
            "last_completed_at": self.last_completed_at.isoformat() if self.last_completed_at else None,
            "last_success_at": self.last_success_at.isoformat() if self.last_success_at else None,
            "last_heartbeat_at": self.last_heartbeat_at.isoformat() if self.last_heartbeat_at else None,
            "claimed_action_count": self.claimed_action_count,
            "last_error": self.last_error,
            "run_id": self.run_id,
        }
        if self.details:
            payload["details"] = {key: value for key, value in self.details}
        return payload


SCHEDULED_OPERATION_SEAMS = (
    ScheduledOperationSeam(
        operation_id="expire_break_glass",
        service_method="expire_access",
        description="Revoke expired break-glass grants using the existing expiry path.",
    ),
    ScheduledOperationSeam(
        operation_id="reconcile_providers",
        service_method="sync_all_providers",
        description="Re-run provider reconciliation on a recurring cadence.",
    ),
)
