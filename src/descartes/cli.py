"""Command-line interface for Descartes."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from descartes.bootstrap import build_service, migrate_database
from descartes.domain.exceptions import IdentityLifecycleError
from descartes.logging_utils import configure_logging
from descartes.runtime import RuntimeRole


DEFAULT_DB_PATH = Path("state/descartes.db")
DB_PATH_HELP = "Path to the SQLite database."
CONFIG_DIR_HELP = (
    "Directory containing apps.yaml, roles.yaml, policies.yaml, and optional iam.yaml and operator_auth.yaml."
)


def main(argv: list[str] | None = None) -> int:
    """Run the CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging()
    logger = logging.getLogger("descartes.cli")

    project_root = Path(__file__).resolve().parents[2]
    config_dir = args.config_dir or project_root / "config"
    database_path = args.db_path or DEFAULT_DB_PATH

    try:
        if args.command == "init-db":
            payload = migrate_database(database_path=database_path).to_dict() | {"db_path": str(database_path)}
        else:
            service = build_service(
                config_dir=config_dir,
                database_path=database_path,
                runtime_role=RuntimeRole.APP,
                schema_mode="require_current",
            )
            if args.command == "create-user":
                payload = service.create_user(
                    user_id=args.user_id,
                    name=args.name,
                    email=args.email,
                    department=args.department,
                    role=args.role,
                    manager=args.manager,
                    actor=args.actor,
                )
            elif args.command == "import-users":
                payload = _import_users(service=service, file_path=args.file, actor=args.actor)
            elif args.command == "change-role":
                payload = service.change_role(
                    user_id=args.user_id,
                    new_role=args.new_role,
                    actor=args.actor,
                )
            elif args.command == "terminate-user":
                payload = service.terminate_user(
                    user_id=args.user_id,
                    actor=args.actor,
                    reason=args.reason,
                )
            elif args.command == "reactivate-user":
                payload = service.reactivate_user(
                    user_id=args.user_id,
                    actor=args.actor,
                    reason=args.reason,
                )
            elif args.command == "grant-break-glass":
                payload = service.grant_break_glass(
                    user_id=args.user_id,
                    app_id=args.app,
                    duration_hours=args.hours,
                    requested_by=args.requested_by,
                    reason=args.reason,
                    permission=args.permission,
                    resource_type=args.resource_type,
                    resource_id=args.resource_id,
                    entitlement=args.entitlement,
                    actor=args.actor,
                )
            elif args.command == "expire-access":
                payload = service.expire_access(actor=args.actor)
            elif args.command == "show-user":
                payload = service.get_user_state(args.user_id)
            elif args.command == "list-users":
                payload = {"users": service.list_users()}
            elif args.command == "sync-provider":
                payload = service.sync_provider(
                    provider_id=args.provider,
                    direction=args.direction,
                    actor=args.actor,
                )
            elif args.command == "sync-all-providers":
                payload = service.sync_all_providers(actor=args.actor)
            elif args.command == "show-sync-status":
                payload = service.list_sync_status()
            elif args.command == "show-audit":
                payload = {"events": service.show_audit(limit=args.limit)}
            elif args.command == "verify-audit":
                payload = service.verify_audit()
            else:
                raise IdentityLifecycleError(f"Unsupported command '{args.command}'.")
    except IdentityLifecycleError as exc:
        logger.error(str(exc))
        return 1

    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser."""
    parser = argparse.ArgumentParser(
        description="Descartes identity lifecycle and reconciliation control plane."
    )
    _add_runtime_args(parser)
    common = argparse.ArgumentParser(add_help=False)
    _add_runtime_args(common)

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "init-db",
        parents=[common],
        help="Apply pending SQLite schema migrations.",
    )

    create_user = subparsers.add_parser(
        "create-user",
        parents=[common],
        help="Create a user and apply baseline access.",
    )
    create_user.add_argument("--user-id", required=True)
    create_user.add_argument("--name", required=True)
    create_user.add_argument("--email", default=None)
    create_user.add_argument("--department", required=True)
    create_user.add_argument("--role", required=True)
    create_user.add_argument("--manager", required=True)
    create_user.add_argument("--actor", default="system")

    import_users = subparsers.add_parser(
        "import-users",
        parents=[common],
        help="Import users from a JSON file.",
    )
    import_users.add_argument("--file", type=Path, required=True)
    import_users.add_argument("--actor", default="system")

    change_role = subparsers.add_parser(
        "change-role",
        parents=[common],
        help="Change a user's role and reconcile access.",
    )
    change_role.add_argument("--user-id", required=True)
    change_role.add_argument("--new-role", required=True)
    change_role.add_argument("--actor", default="system")

    terminate_user = subparsers.add_parser(
        "terminate-user",
        parents=[common],
        help="Terminate a user and revoke all access.",
    )
    terminate_user.add_argument("--user-id", required=True)
    terminate_user.add_argument("--reason", required=True)
    terminate_user.add_argument("--actor", default="system")

    reactivate_user = subparsers.add_parser(
        "reactivate-user",
        parents=[common],
        help="Reactivate a terminated user and reconcile baseline access.",
    )
    reactivate_user.add_argument("--user-id", required=True)
    reactivate_user.add_argument("--reason", required=True)
    reactivate_user.add_argument("--actor", default="system")

    break_glass = subparsers.add_parser(
        "grant-break-glass",
        parents=[common],
        help="Grant time-bound emergency access.",
    )
    break_glass.add_argument("--user-id", required=True)
    break_glass.add_argument("--app", required=True)
    break_glass.add_argument("--permission", default=None)
    break_glass.add_argument("--resource-type", default=None)
    break_glass.add_argument("--resource-id", default=None)
    break_glass.add_argument(
        "--entitlement",
        default=None,
        help="Legacy alias for --permission when requesting unscoped access.",
    )
    break_glass.add_argument("--hours", type=int, required=True)
    break_glass.add_argument("--requested-by", required=True)
    break_glass.add_argument("--reason", required=True)
    break_glass.add_argument("--actor", default="system")

    expire = subparsers.add_parser(
        "expire-access",
        parents=[common],
        help="Revoke expired break-glass access.",
    )
    expire.add_argument("--actor", default="system")

    show_user = subparsers.add_parser(
        "show-user",
        parents=[common],
        help="Show current user state and access.",
    )
    show_user.add_argument("--user-id", required=True)

    subparsers.add_parser("list-users", parents=[common], help="List all users.")

    sync_provider = subparsers.add_parser(
        "sync-provider",
        parents=[common],
        help="Run inbound and/or outbound sync for a provider.",
    )
    sync_provider.add_argument("--provider", required=True, choices=["okta", "entra"])
    sync_provider.add_argument("--direction", default="both", choices=["inbound", "outbound", "both"])
    sync_provider.add_argument("--actor", default="system")

    sync_all = subparsers.add_parser(
        "sync-all-providers",
        parents=[common],
        help="Run sync for every enabled provider.",
    )
    sync_all.add_argument("--actor", default="system")

    subparsers.add_parser(
        "show-sync-status",
        parents=[common],
        help="Show connector health, sync state, and drift summary.",
    )

    show_audit = subparsers.add_parser(
        "show-audit",
        parents=[common],
        help="Show recent audit records.",
    )
    show_audit.add_argument("--limit", type=int, default=20)

    subparsers.add_parser("verify-audit", parents=[common], help="Verify the audit hash chain.")
    return parser


def _add_runtime_args(parser: argparse.ArgumentParser) -> None:
    """Add the shared database and config flags used by CLI entry points."""
    parser.add_argument("--db-path", type=Path, default=DEFAULT_DB_PATH, help=DB_PATH_HELP)
    parser.add_argument("--config-dir", type=Path, default=None, help=CONFIG_DIR_HELP)


def _import_users(*, service: object, file_path: Path, actor: str) -> dict[str, object]:
    """Import users from sample JSON data."""
    with file_path.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, list):
        raise IdentityLifecycleError("Import file must contain a JSON array of users.")

    imported: list[dict[str, object]] = []
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            raise IdentityLifecycleError(f"Import item at index {index} must be an object.")
        imported.append(
            service.create_user(
                user_id=str(item.get("user_id", "")),
                name=str(item.get("name", "")),
                email=str(item.get("email")) if item.get("email") is not None else None,
                department=str(item.get("department", "")),
                role=str(item.get("role", "")),
                manager=str(item.get("manager", "")),
                actor=actor,
            )
        )
    return {"imported_users": imported}
