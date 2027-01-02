"""Application bootstrapping."""

from __future__ import annotations

import json
import os
from pathlib import Path

from descartes.infrastructure.connectors.tickets import TicketWebhook
from typing import Literal

from descartes.application.provider_actions import InlineProviderActionRunner
from descartes.application.service import IdentityLifecycleService
from descartes.infrastructure.config_loader import load_catalog
from descartes.infrastructure.connectors import build_connectors
from descartes.infrastructure.iam_config_loader import load_iam_config
from descartes.infrastructure.schema import SchemaMigrationResult
from descartes.infrastructure.sqlite_store import MockSaasProvisioner, SqliteStateStore
from descartes.runtime import RuntimeRole


SchemaMode = Literal["require_current", "migrate"]


def migrate_database(*, database_path: Path) -> SchemaMigrationResult:
    """Apply pending migrations without loading the full application service."""
    store = SqliteStateStore(database_path)
    try:
        return store.migrate_schema()
    finally:
        store.close_current_connection()


def build_service(
    *,
    config_dir: Path,
    database_path: Path,
    runtime_role: RuntimeRole = RuntimeRole.APP,
    schema_mode: SchemaMode = "require_current",
) -> IdentityLifecycleService:
    """Wire the catalog, store, provisioner, and application service."""
    catalog = load_catalog(config_dir)
    iam_config = load_iam_config(config_dir)
    store = SqliteStateStore(database_path)
    if schema_mode == "migrate":
        store.migrate_schema()
    else:
        store.ensure_schema_compatible(runtime_role=runtime_role, auto_initialize_empty=True)
    provisioner = MockSaasProvisioner(store)
    connectors = build_connectors(iam_config)
    service = IdentityLifecycleService(
        catalog=catalog,
        store=store,
        provisioner=provisioner,
        iam_config=iam_config,
        connectors=connectors,
    )
    service._set_provider_action_runner(
        InlineProviderActionRunner(
            store=store,
            execute_action=service._execute_provider_action,
            retry_delay_seconds=service._provider_action_retry_delay_seconds,
            max_attempts=service.MAX_PROVIDER_ACTION_ATTEMPTS,
        )
    )
    for name, options in json.loads(os.environ.get("DESCARTES_TICKET_DESTINATIONS", "{}")).items():
        service.directory.webhooks[name] = TicketWebhook(**options)
    return service
