"""Okta connector adapter with optional live group-membership projection mode."""

from __future__ import annotations

import json
import os
import re
import socket
from dataclasses import dataclass
from typing import Any
from urllib import error, parse, request

from descartes.domain.exceptions import ConfigurationError
from descartes.domain.iam import (
    ExternalGroupMembershipSnapshot,
    ProviderConfig,
    ProviderId,
    ProviderOperationResult,
)
from descartes.infrastructure.connectors.base import BaseDirectoryConnector, FakeDirectoryClient

_NEXT_LINK_PATTERN = re.compile(r'<(?P<url>[^>]+)>;\s*rel="next"')


@dataclass(frozen=True)
class OktaGroupMembershipIntegrationSettings:
    """Environment-driven runtime settings for the narrow live Okta integration."""

    base_url: str
    api_token: str
    timeout_seconds: float


class OktaGroupMembershipClient:
    """Minimal live Okta client for outbound group membership reconciliation."""

    def __init__(
        self,
        *,
        settings: OktaGroupMembershipIntegrationSettings,
        requester: Any | None = None,
    ) -> None:
        self.settings = settings
        self.requester = requester or request.urlopen

    def health_check(self) -> dict[str, object]:
        """Return connectivity and auth health for the narrow live surface."""
        try:
            self._request_json("GET", "/api/v1/groups?limit=1")
        except _OktaApiFailure as failure:
            return {
                "provider": ProviderId.OKTA.value,
                "status": "degraded",
                "mode": "real_group_membership_projection",
                "surface": "group_membership_projection",
                "error": failure.message,
                "retryable": failure.retryable,
                "error_code": failure.error_code,
            }
        return {
            "provider": ProviderId.OKTA.value,
            "status": "ok",
            "mode": "real_group_membership_projection",
            "surface": "group_membership_projection",
        }

    def list_group_members(self, group_external_id: str) -> set[str]:
        """Return the observed Okta user IDs for one group."""
        next_path = f"/api/v1/groups/{parse.quote(group_external_id, safe='')}/users?limit=200"
        members: set[str] = set()
        while next_path is not None:
            payload, headers = self._request_json("GET", next_path)
            if not isinstance(payload, list):
                raise _OktaApiFailure(
                    message="Okta group members response was not a JSON array.",
                    retryable=False,
                    error_code="invalid_response",
                )
            for item in payload:
                if isinstance(item, dict) and "id" in item:
                    members.add(str(item["id"]))
            next_path = self._next_link(headers.get("Link"))
        return members

    def reconcile_group_memberships(
        self,
        *,
        group_external_id: str,
        desired_member_external_ids: set[str],
        correlation_id: str,
    ) -> ProviderOperationResult:
        """Add and remove members until the target group matches the desired set."""
        try:
            current_members = self.list_group_members(group_external_id)
            members_to_add = desired_member_external_ids.difference(current_members)
            members_to_remove = current_members.difference(desired_member_external_ids)
            for member_external_id in sorted(members_to_add):
                self._request_no_content(
                    "PUT",
                    f"/api/v1/groups/{parse.quote(group_external_id, safe='')}/users/"
                    f"{parse.quote(member_external_id, safe='')}",
                )
            for member_external_id in sorted(members_to_remove):
                self._request_no_content(
                    "DELETE",
                    f"/api/v1/groups/{parse.quote(group_external_id, safe='')}/users/"
                    f"{parse.quote(member_external_id, safe='')}",
                )
        except _OktaApiFailure as failure:
            return ProviderOperationResult(
                provider_id=ProviderId.OKTA,
                action="group_membership_reconciled",
                success=False,
                external_id=group_external_id,
                correlation_id=correlation_id,
                error=failure.message,
                retryable=failure.retryable,
                error_code=failure.error_code,
                details=(
                    ("mode", "real_group_membership_projection"),
                    ("surface", "group_membership_projection"),
                ),
            )
        return ProviderOperationResult(
            provider_id=ProviderId.OKTA,
            action="group_membership_reconciled",
            success=True,
            external_id=group_external_id,
            correlation_id=correlation_id,
            details=(
                ("mode", "real_group_membership_projection"),
                ("surface", "group_membership_projection"),
                ("added_count", str(len(members_to_add))),
                ("removed_count", str(len(members_to_remove))),
                ("member_count", str(len(desired_member_external_ids))),
            ),
        )

    def _request_json(self, method: str, path_or_url: str) -> tuple[object, dict[str, str]]:
        response = self._perform_request(method, path_or_url)
        try:
            body = response.read()
            payload = json.loads(body.decode("utf-8")) if body else None
        finally:
            response.close()
        return payload, dict(response.headers.items())

    def _request_no_content(self, method: str, path_or_url: str) -> None:
        response = self._perform_request(method, path_or_url)
        response.close()

    def _perform_request(self, method: str, path_or_url: str):
        url = path_or_url if path_or_url.startswith("http") else f"{self.settings.base_url}{path_or_url}"
        http_request = request.Request(
            url,
            method=method,
            headers={
                "Accept": "application/json",
                "Authorization": f"SSWS {self.settings.api_token}",
                "Content-Type": "application/json",
            },
        )
        try:
            return self.requester(http_request, timeout=self.settings.timeout_seconds)
        except error.HTTPError as exc:
            message = self._http_error_message(exc)
            raise _OktaApiFailure(
                message=message,
                retryable=exc.code == 429 or exc.code >= 500,
                error_code=f"http_{exc.code}",
            ) from exc
        except (error.URLError, TimeoutError, socket.timeout) as exc:
            raise _OktaApiFailure(
                message=f"Okta request failed: {exc}",
                retryable=True,
                error_code="network_error",
            ) from exc

    @staticmethod
    def _next_link(link_header: str | None) -> str | None:
        if not link_header:
            return None
        match = _NEXT_LINK_PATTERN.search(link_header)
        if match is None:
            return None
        return match.group("url")

    @staticmethod
    def _http_error_message(exc: error.HTTPError) -> str:
        try:
            payload = json.loads(exc.read().decode("utf-8"))
        except Exception:
            payload = None
        if isinstance(payload, dict):
            summary = payload.get("errorSummary")
            error_code = payload.get("errorCode")
            if summary and error_code:
                return f"Okta API error {error_code}: {summary}"
            if summary:
                return f"Okta API error: {summary}"
        return f"Okta API request failed with HTTP {exc.code}."


@dataclass(frozen=True)
class _OktaApiFailure(Exception):
    """Structured failure used to classify Okta API errors."""

    message: str
    retryable: bool
    error_code: str


class OktaConnector(BaseDirectoryConnector):
    """Infrastructure adapter for Okta operations with optional live membership projection."""

    def __init__(
        self,
        config: ProviderConfig,
        client: FakeDirectoryClient | None = None,
        *,
        group_membership_client: OktaGroupMembershipClient | None = None,
        managed_group_ids: tuple[str, ...] = (),
    ) -> None:
        super().__init__(config=config, client=client or FakeDirectoryClient(config))
        self.group_membership_client = group_membership_client
        self.managed_group_ids = managed_group_ids

    def health_check(self) -> dict[str, object]:
        base_health = super().health_check()
        if self.group_membership_client is None:
            return base_health
        live_health = self.group_membership_client.health_check()
        merged = dict(base_health)
        merged.update(
            {
                "status": live_health["status"],
                "mode": live_health["mode"],
                "surface": live_health["surface"],
                "error": live_health.get("error"),
                "retryable": live_health.get("retryable"),
                "error_code": live_health.get("error_code"),
            }
        )
        return merged

    def fetch_group_memberships(self) -> tuple[ExternalGroupMembershipSnapshot, ...]:
        if self.group_membership_client is None or not self.managed_group_ids:
            return super().fetch_group_memberships()
        memberships: list[ExternalGroupMembershipSnapshot] = []
        for group_external_id in self.managed_group_ids:
            for member_external_id in sorted(self.group_membership_client.list_group_members(group_external_id)):
                memberships.append(
                    ExternalGroupMembershipSnapshot(
                        provider_id=self.provider_id,
                        group_external_id=group_external_id,
                        member_external_id=member_external_id,
                    )
                )
        return tuple(memberships)

    def reconcile_group_memberships(
        self,
        *,
        group_external_id: str,
        desired_member_external_ids: set[str],
        correlation_id: str,
    ) -> ProviderOperationResult:
        if self.group_membership_client is None:
            return super().reconcile_group_memberships(
                group_external_id=group_external_id,
                desired_member_external_ids=desired_member_external_ids,
                correlation_id=correlation_id,
            )
        return self.group_membership_client.reconcile_group_memberships(
            group_external_id=group_external_id,
            desired_member_external_ids=desired_member_external_ids,
            correlation_id=correlation_id,
        )

    def list_group_members(self, group_external_id: str) -> set[str]:
        if self.group_membership_client is None:
            return super().list_group_members(group_external_id)
        return self.group_membership_client.list_group_members(group_external_id)


def build_okta_group_membership_client_from_env() -> OktaGroupMembershipClient | None:
    """Build the narrow live Okta group-membership client when explicitly enabled."""
    mode = os.getenv("DESCARTES_OKTA_GROUP_MEMBERSHIP_MODE", "fake").strip().lower()
    if mode != "real":
        return None
    base_url = os.getenv("DESCARTES_OKTA_BASE_URL", "").strip().rstrip("/")
    api_token = os.getenv("DESCARTES_OKTA_API_TOKEN", "").strip()
    timeout_raw = os.getenv("DESCARTES_OKTA_TIMEOUT_SECONDS", "10").strip()
    if not base_url or not api_token:
        raise ConfigurationError(
            "DESCARTES_OKTA_GROUP_MEMBERSHIP_MODE=real requires DESCARTES_OKTA_BASE_URL "
            "and DESCARTES_OKTA_API_TOKEN."
        )
    try:
        timeout_seconds = float(timeout_raw)
    except ValueError as exc:
        raise ConfigurationError("DESCARTES_OKTA_TIMEOUT_SECONDS must be a numeric value.") from exc
    if timeout_seconds <= 0:
        raise ConfigurationError("DESCARTES_OKTA_TIMEOUT_SECONDS must be greater than zero.")
    return OktaGroupMembershipClient(
        settings=OktaGroupMembershipIntegrationSettings(
            base_url=base_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
        )
    )
