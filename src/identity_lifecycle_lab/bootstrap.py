"""Application bootstrapping."""

from __future__ import annotations

from pathlib import Path

from identity_lifecycle_lab.application.service import IdentityLifecycleService
from identity_lifecycle_lab.infrastructure.config_loader import load_catalog
from identity_lifecycle_lab.infrastructure.sqlite_store import MockSaasProvisioner, SqliteStateStore


def build_service(*, config_dir: Path, database_path: Path) -> IdentityLifecycleService:
    """Wire the catalog, store, provisioner, and application service."""
    catalog = load_catalog(config_dir)
    store = SqliteStateStore(database_path)
    provisioner = MockSaasProvisioner(store)
    service = IdentityLifecycleService(catalog=catalog, store=store, provisioner=provisioner)
    service.initialize()
    return service

