"""Provider connector helpers."""

from __future__ import annotations

from identity_lifecycle_lab.domain.iam import IamConfig, ProviderId
from identity_lifecycle_lab.infrastructure.connectors.base import FakeDirectoryClient, IdentityProviderConnector
from identity_lifecycle_lab.infrastructure.connectors.entra import EntraConnector
from identity_lifecycle_lab.infrastructure.connectors.okta import OktaConnector


def build_connectors(
    iam_config: IamConfig,
    *,
    clients: dict[ProviderId, FakeDirectoryClient] | None = None,
) -> dict[ProviderId, IdentityProviderConnector]:
    """Build enabled provider connectors from IAM config."""
    clients = clients or {}
    connectors: dict[ProviderId, IdentityProviderConnector] = {}
    for provider_id, config in iam_config.providers.items():
        if not config.enabled:
            continue
        if provider_id == ProviderId.OKTA:
            connectors[provider_id] = OktaConnector(config=config, client=clients.get(provider_id))
        elif provider_id == ProviderId.ENTRA:
            connectors[provider_id] = EntraConnector(config=config, client=clients.get(provider_id))
    return connectors
