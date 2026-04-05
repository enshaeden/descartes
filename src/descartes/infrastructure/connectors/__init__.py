"""Provider connector helpers."""

from __future__ import annotations

from descartes.domain.iam import IamConfig, ProjectionTargetType, ProviderId
from descartes.infrastructure.connectors.base import FakeDirectoryClient, IdentityProviderConnector
from descartes.infrastructure.connectors.entra import EntraConnector
from descartes.infrastructure.connectors.okta import (
    OktaConnector,
    build_okta_group_membership_client_from_env,
)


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
            managed_group_ids = tuple(
                sorted(
                    rule.target_id
                    for rule in iam_config.projection_rules
                    if rule.provider_id == ProviderId.OKTA
                    and rule.target_type == ProjectionTargetType.GROUP
                )
            )
            connectors[provider_id] = OktaConnector(
                config=config,
                client=clients.get(provider_id),
                group_membership_client=build_okta_group_membership_client_from_env(),
                managed_group_ids=managed_group_ids,
            )
        elif provider_id == ProviderId.ENTRA:
            connectors[provider_id] = EntraConnector(config=config, client=clients.get(provider_id))
    return connectors
