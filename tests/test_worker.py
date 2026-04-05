"""Worker runtime regression tests."""

from __future__ import annotations

import json
from pathlib import Path

from descartes.application.service import IdentityLifecycleService
from descartes.worker import build_parser, main


def test_worker_once_processes_staged_actions(
    config_dir: Path,
    service: IdentityLifecycleService,
    capsys,
) -> None:
    service.create_user(
        user_id="u9001",
        name="Worker Runtime User",
        email="worker.runtime.user@example.com",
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
            "--provider",
            "okta",
            "--worker-id",
            "worker-runtime-test",
            "--actor",
            "worker.runtime.test",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    state = service.get_user_state("u9001")

    assert exit_code == 0
    assert payload["status"] == "success"
    assert payload["worker_id"] == "worker-runtime-test"
    assert payload["providers"][0]["provider"] == "okta"
    assert any(link["provider"] == "okta" for link in state["linked_identities"])


def test_worker_help_describes_runtime_flags() -> None:
    help_text = build_parser().format_help()

    assert "--once" in help_text
    assert "--poll-interval-seconds" in help_text
    assert "Background worker for queued Descartes provider actions." in help_text
