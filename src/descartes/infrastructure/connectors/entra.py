"""Microsoft Entra ID connector adapter."""

from __future__ import annotations

from descartes.domain.iam import ProviderConfig
from descartes.infrastructure.connectors.base import BaseDirectoryConnector, FakeDirectoryClient


class EntraConnector(BaseDirectoryConnector):
    """Infrastructure adapter for Entra-style directory operations."""

    def __init__(self, config: ProviderConfig, client: FakeDirectoryClient | None = None) -> None:
        super().__init__(config=config, client=client or FakeDirectoryClient(config))
