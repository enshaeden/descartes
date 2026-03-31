"""Application bootstrapping."""

from __future__ import annotations

from pathlib import Path

from identity_lifecycle_lab.application.service import IdentityLifecycleService
from identity_lifecycle_lab.infrastructure.config_loader import load_catalog
from identity_lifecycle_lab.infrastructure.connectors import build_connectors
from identity_lifecycle_lab.infrastructure.iam_config_loader import load_iam_config
from identity_lifecycle_lab.infrastructure.sqlite_store import MockSaasProvisioner, SqliteStateStore


def build_service(*, config_dir: Path, database_path: Path) -> IdentityLifecycleService:
    """Wire the catalog, store, provisioner, and application service."""
    catalog = load_catalog(config_dir)
    iam_config = load_iam_config(config_dir)
    store = SqliteStateStore(database_path)
    provisioner = MockSaasProvisioner(store)
    connectors = build_connectors(iam_config)
    service = IdentityLifecycleService(
        catalog=catalog,
        store=store,
        provisioner=provisioner,
        iam_config=iam_config,
        connectors=connectors,
    )
    service.initialize()
    return service
