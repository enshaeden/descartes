"""Scheduler runtime regression tests."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from descartes.scheduler import build_parser, main


def test_scheduler_cycle_expires_break_glass_and_audits_result(service) -> None:
    start = datetime(2026, 4, 4, 12, 0, tzinfo=timezone.utc)
    service.create_user(
        user_id="u9101",
        name="Scheduled Expiry User",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
        occurred_at=start,
    )
    service.grant_break_glass(
        user_id="u9101",
        app_id="github",
        resource_type="repository",
        resource_id="acme/platform-api",
        permission="manage",
        duration_hours=1,
        requested_by="incident.commander",
        reason="P1 outage",
        actor="test.setup",
        occurred_at=start,
    )

    result = service.run_scheduler_cycle(
        actor="scheduler.test",
        scheduler_id="scheduler-test",
        occurred_at=datetime(2026, 4, 4, 13, 1, tzinfo=timezone.utc),
        run_provider_sync=False,
    )
    state = service.get_user_state("u9101")
    events = service.show_audit(limit=20)

    assert result["status"] == "success"
    assert result["jobs"] == [
        {
            "operation_id": "expire_break_glass",
            "service_method": "expire_access",
            "status": "success",
            "result": {"expired_count": 1},
        }
    ]
    assert ("github", "repository", "acme/platform-api", "manage") not in {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in state["effective_access"]
    }
    assert {event["event_type"] for event in events} >= {
        "SCHEDULER_RUN_STARTED",
        "SCHEDULER_JOB_COMPLETED",
        "SCHEDULER_RUN_COMPLETED",
        "BREAK_GLASS_EXPIRED",
    }


def test_scheduler_cycle_runs_recurring_sync_and_updates_sync_state(service) -> None:
    service.create_user(
        user_id="u9102",
        name="Scheduled Sync User",
        email="scheduled.sync.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )

    result = service.run_scheduler_cycle(
        actor="scheduler.test",
        scheduler_id="scheduler-test",
        run_expire_access=False,
    )
    sync_status = service.list_sync_status()

    assert result["status"] == "success"
    assert any(job["operation_id"] == "reconcile_providers" for job in result["jobs"])
    assert any(
        state["provider"] == "okta" and state["direction"] == "outbound" and state["status"] == "success"
        for state in sync_status["sync_states"]
    )


def test_scheduler_cycle_records_failures_without_silencing_them(service, monkeypatch) -> None:
    def fail_sync_all_providers(*, actor: str = "system", occurred_at=None):
        raise RuntimeError("scheduled sync failed")

    monkeypatch.setattr(service, "sync_all_providers", fail_sync_all_providers)

    result = service.run_scheduler_cycle(
        actor="scheduler.test",
        scheduler_id="scheduler-test",
        run_expire_access=False,
    )
    events = service.show_audit(limit=20)

    assert result["status"] == "failed"
    assert result["failure_count"] == 1
    assert result["jobs"][0]["status"] == "failed"
    assert result["jobs"][0]["error"] == "scheduled sync failed"
    assert {event["event_type"] for event in events} >= {
        "SCHEDULER_RUN_STARTED",
        "SCHEDULER_JOB_FAILED",
        "SCHEDULER_RUN_FAILED",
    }


def test_scheduler_once_runtime_prints_summary(
    service,
    config_dir: Path,
    capsys,
) -> None:
    service.create_user(
        user_id="u9103",
        name="Scheduler Runtime User",
        email="scheduler.runtime.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )

    exit_code = main(
        [
            "--once",
            "--db-path",
            str(service.store.database_path),
            "--config-dir",
            str(config_dir),
            "--scheduler-id",
            "scheduler-runtime-test",
            "--actor",
            "scheduler.runtime.test",
        ]
    )

    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert payload["status"] == "success"
    assert payload["scheduler_id"] == "scheduler-runtime-test"
    assert {job["operation_id"] for job in payload["jobs"]} == {
        "expire_break_glass",
        "reconcile_providers",
    }


def test_scheduler_help_describes_runtime_flags() -> None:
    help_text = build_parser().format_help()

    assert "--once" in help_text
    assert "--expire-interval-seconds" in help_text
    assert "--sync-interval-seconds" in help_text
    assert "Scheduled maintenance runner for Descartes control-plane jobs." in help_text
