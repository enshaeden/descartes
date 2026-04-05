"""Dedicated worker runtime for queued provider action execution."""

from __future__ import annotations

import argparse
import json
import logging
import time
from pathlib import Path

from descartes.bootstrap import build_service
from descartes.cli import CONFIG_DIR_HELP, DB_PATH_HELP, DEFAULT_DB_PATH
from descartes.domain.exceptions import IdentityLifecycleError
from descartes.logging_utils import configure_logging, log_structured
from descartes.runtime import RuntimeRole


def main(argv: list[str] | None = None) -> int:
    """Run the worker process."""
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging()
    logger = logging.getLogger("descartes.worker")

    project_root = Path(__file__).resolve().parents[2]
    config_dir = args.config_dir or project_root / "config"
    database_path = args.db_path or DEFAULT_DB_PATH
    try:
        service = build_service(
            config_dir=config_dir,
            database_path=database_path,
            runtime_role=RuntimeRole.WORKER,
            schema_mode="require_current",
        )
        if args.once:
            payload = service.run_worker_cycle(
                provider_id=args.provider,
                actor=args.actor,
                worker_id=args.worker_id,
            )
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 0

        while True:
            payload = service.run_worker_cycle(
                provider_id=args.provider,
                actor=args.actor,
                worker_id=args.worker_id,
            )
            processed_actions = sum(
                int(result["processed_user_actions"]) + int(result["processed_group_actions"])
                for result in payload["providers"]
            )
            log_structured(
                logger,
                "worker_cycle_completed",
                worker_id=args.worker_id,
                provider=args.provider,
                processed_actions=processed_actions,
                run_id=payload["run_id"],
            )
            time.sleep(args.poll_interval_seconds)
    except KeyboardInterrupt:
        logger.info("worker interrupted")
        return 0
    except IdentityLifecycleError as exc:
        logger.error(str(exc))
        return 1


def build_parser() -> argparse.ArgumentParser:
    """Build the worker entry-point parser."""
    parser = argparse.ArgumentParser(
        description="Background worker for queued Descartes provider actions."
    )
    parser.add_argument("--db-path", type=Path, default=DEFAULT_DB_PATH, help=DB_PATH_HELP)
    parser.add_argument("--config-dir", type=Path, default=None, help=CONFIG_DIR_HELP)
    parser.add_argument("--provider", choices=["okta", "entra"], default=None, help="Optional provider filter.")
    parser.add_argument("--worker-id", default="descartes-worker", help="Stable identifier for worker state.")
    parser.add_argument("--actor", default="worker.runtime", help="Audit actor recorded for worker runs.")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single worker cycle and print the resulting summary as JSON.",
    )
    parser.add_argument(
        "--poll-interval-seconds",
        type=int,
        default=5,
        help="Sleep interval between worker cycles when running continuously.",
    )
    return parser


if __name__ == "__main__":
    raise SystemExit(main())
