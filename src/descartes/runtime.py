"""Runtime-role scaffolding for the service-shaped roadmap."""

from __future__ import annotations

from dataclasses import dataclass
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
