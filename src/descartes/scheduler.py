"""Scheduled maintenance runtime for time-based control-plane work."""

from __future__ import annotations

import argparse
import json
import logging
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from descartes.bootstrap import build_service
from descartes.domain.exceptions import IdentityLifecycleError
from descartes.cli import CONFIG_DIR_HELP, DB_PATH_HELP, DEFAULT_DB_PATH
from descartes.logging_utils import configure_logging, log_structured
from descartes.runtime import RuntimeRole


def main(argv: list[str] | None = None) -> int:
    """Run the scheduler process."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.poll_interval_seconds <= 0:
        parser.error("--poll-interval-seconds must be greater than zero.")
    if args.expire_interval_seconds <= 0:
        parser.error("--expire-interval-seconds must be greater than zero.")
    if args.sync_interval_seconds <= 0:
        parser.error("--sync-interval-seconds must be greater than zero.")

    configure_logging()
    logger = logging.getLogger("descartes.scheduler")

    project_root = Path(__file__).resolve().parents[2]
    config_dir = args.config_dir or project_root / "config"
    database_path = args.db_path or DEFAULT_DB_PATH
    try:
        service = build_service(
            config_dir=config_dir,
            database_path=database_path,
            runtime_role=RuntimeRole.SCHEDULER,
            schema_mode="require_current",
        )
        if args.once:
            payload = service.run_scheduler_cycle(
                actor=args.actor,
                scheduler_id=args.scheduler_id,
            )
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 0 if payload["status"] == "success" else 1

        next_expire_at: datetime | None = None
        next_sync_at: datetime | None = None
        while True:
            now = datetime.now(timezone.utc).replace(microsecond=0)
            run_expire_access = next_expire_at is None or now >= next_expire_at
            run_provider_sync = next_sync_at is None or now >= next_sync_at
            if run_expire_access or run_provider_sync:
                payload = service.run_scheduler_cycle(
                    actor=args.actor,
                    scheduler_id=args.scheduler_id,
                    occurred_at=now,
                    run_expire_access=run_expire_access,
                    run_provider_sync=run_provider_sync,
                )
                if run_expire_access:
                    next_expire_at = now + timedelta(seconds=args.expire_interval_seconds)
                if run_provider_sync:
                    next_sync_at = now + timedelta(seconds=args.sync_interval_seconds)
                log_structured(
                    logger,
                    "scheduler_cycle_completed",
                    scheduler_id=args.scheduler_id,
                    run_id=payload["run_id"],
                    status=payload["status"],
                    job_count=len(payload["jobs"]),
                    failure_count=payload["failure_count"],
                )
            time.sleep(args.poll_interval_seconds)
    except KeyboardInterrupt:
        logger.info("scheduler interrupted")
        return 0
    except IdentityLifecycleError as exc:
        logger.error(str(exc))
        return 1


def build_parser() -> argparse.ArgumentParser:
    """Build the scheduler entry-point parser."""
    parser = argparse.ArgumentParser(
        description="Scheduled maintenance runner for Descartes control-plane jobs."
    )
    parser.add_argument("--db-path", type=Path, default=DEFAULT_DB_PATH, help=DB_PATH_HELP)
    parser.add_argument("--config-dir", type=Path, default=None, help=CONFIG_DIR_HELP)
    parser.add_argument(
        "--scheduler-id",
        default="descartes-scheduler",
        help="Stable identifier recorded in scheduler audit events.",
    )
    parser.add_argument("--actor", default="scheduler.runtime", help="Audit actor recorded for scheduler runs.")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one scheduler cycle and print the resulting summary as JSON.",
    )
    parser.add_argument(
        "--poll-interval-seconds",
        type=int,
        default=30,
        help="Sleep interval between scheduler polls when running continuously.",
    )
    parser.add_argument(
        "--expire-interval-seconds",
        type=int,
        default=60,
        help="Interval between automated break-glass expiry checks.",
    )
    parser.add_argument(
        "--sync-interval-seconds",
        type=int,
        default=300,
        help="Interval between recurring provider reconciliation runs.",
    )
    return parser


if __name__ == "__main__":
    raise SystemExit(main())
