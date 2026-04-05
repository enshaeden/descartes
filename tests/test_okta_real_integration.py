"""Narrow live Okta integration tests for Phase 3."""

from __future__ import annotations

import io
import json
from urllib import error

from descartes.domain.iam import ProviderId
from descartes.infrastructure.connectors.okta import (
    OktaGroupMembershipClient,
    OktaGroupMembershipIntegrationSettings,
    build_okta_group_membership_client_from_env,
)


class _FakeHTTPResponse:
    def __init__(self, body: object, *, headers: dict[str, str] | None = None) -> None:
        self._body = json.dumps(body).encode("utf-8") if body is not None else b""
        self.headers = headers or {}

    def read(self) -> bytes:
        return self._body

    def close(self) -> None:
        return None


def _http_error(url: str, *, code: int, body: dict[str, object]) -> error.HTTPError:
    return error.HTTPError(
        url=url,
        code=code,
        msg="error",
        hdrs={},
        fp=io.BytesIO(json.dumps(body).encode("utf-8")),
    )


def test_okta_group_membership_client_reads_env_settings(monkeypatch) -> None:
    monkeypatch.setenv("DESCARTES_OKTA_GROUP_MEMBERSHIP_MODE", "real")
    monkeypatch.setenv("DESCARTES_OKTA_BASE_URL", "https://example.okta.com")
    monkeypatch.setenv("DESCARTES_OKTA_API_TOKEN", "secret-token")
    monkeypatch.setenv("DESCARTES_OKTA_TIMEOUT_SECONDS", "12")

    client = build_okta_group_membership_client_from_env()

    assert client is not None
    assert client.settings.base_url == "https://example.okta.com"
    assert client.settings.api_token == "secret-token"
    assert client.settings.timeout_seconds == 12


def test_okta_group_membership_client_classifies_rate_limits_as_retryable() -> None:
    settings = OktaGroupMembershipIntegrationSettings(
        base_url="https://example.okta.com",
        api_token="secret-token",
        timeout_seconds=10,
    )

    def requester(http_request, timeout):
        raise _http_error(
            http_request.full_url,
            code=429,
            body={"errorCode": "E0000047", "errorSummary": "API call exceeded rate limit"},
        )

    client = OktaGroupMembershipClient(settings=settings, requester=requester)
    result = client.reconcile_group_memberships(
        group_external_id="okta-g-role-iam-analyst",
        desired_member_external_ids={"okta-user-0001"},
        correlation_id="corr-1",
    )

    assert result.success is False
    assert result.retryable is True
    assert result.error_code == "http_429"


def test_okta_group_membership_worker_flow_uses_live_membership_client(service) -> None:
    memberships: dict[str, set[str]] = {}

    def requester(http_request, timeout):
        url = http_request.full_url
        method = http_request.get_method()
        if url.endswith("/api/v1/groups?limit=1"):
            return _FakeHTTPResponse([])
        if "/api/v1/groups/" in url and url.endswith("/users?limit=200") and method == "GET":
            group_external_id = url.split("/api/v1/groups/", 1)[1].split("/users", 1)[0]
            return _FakeHTTPResponse([{"id": member_id} for member_id in sorted(memberships.get(group_external_id, set()))])
        if "/api/v1/groups/" in url and "/users/" in url and method == "PUT":
            path = url.split("/api/v1/groups/", 1)[1]
            group_external_id, member_external_id = path.split("/users/", 1)
            memberships.setdefault(group_external_id, set()).add(member_external_id)
            return _FakeHTTPResponse(None)
        if "/api/v1/groups/" in url and "/users/" in url and method == "DELETE":
            path = url.split("/api/v1/groups/", 1)[1]
            group_external_id, member_external_id = path.split("/users/", 1)
            memberships.setdefault(group_external_id, set()).discard(member_external_id)
            return _FakeHTTPResponse(None)
        raise AssertionError(f"Unexpected request: {method} {url}")

    okta_connector = service.connectors[ProviderId.OKTA]
    okta_connector.group_membership_client = OktaGroupMembershipClient(
        settings=OktaGroupMembershipIntegrationSettings(
            base_url="https://example.okta.com",
            api_token="secret-token",
            timeout_seconds=10,
        ),
        requester=requester,
    )

    service.create_user(
        user_id="u9201",
        name="Real Okta Projection User",
        email="real.okta.projection.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")

    state = service.get_user_state("u9201")
    link = next(link for link in state["linked_identities"] if link["provider"] == "okta")
    actions = service.store.list_provider_actions(provider_id=ProviderId.OKTA, subject_id="okta-g-role-iam-analyst")
    audit_events = service.show_audit(limit=40)

    assert link["external_id"] in memberships["okta-g-role-iam-analyst"]
    assert any(action.status.value == "succeeded" for action in actions)
    assert {event["event_type"] for event in audit_events} >= {
        "PROVIDER_GROUP_RECONCILED",
        "PROVIDER_ACTION_RESULT",
    }


def test_terminal_okta_membership_errors_fail_without_retry(service) -> None:
    def requester(http_request, timeout):
        if http_request.get_method() == "GET":
            return _FakeHTTPResponse([])
        raise _http_error(
            http_request.full_url,
            code=404,
            body={"errorCode": "E0000007", "errorSummary": "Not found: Resource not found"},
        )

    okta_connector = service.connectors[ProviderId.OKTA]
    okta_connector.group_membership_client = OktaGroupMembershipClient(
        settings=OktaGroupMembershipIntegrationSettings(
            base_url="https://example.okta.com",
            api_token="secret-token",
            timeout_seconds=10,
        ),
        requester=requester,
    )

    service.create_user(
        user_id="u9202",
        name="Terminal Error User",
        email="terminal.error.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")

    group_actions = service.store.list_provider_actions(
        provider_id=ProviderId.OKTA,
        subject_id="okta-g-role-iam-analyst",
    )
    latest_action = max(group_actions, key=lambda action: action.action_id or 0)

    assert latest_action.status.value == "failed"
    assert latest_action.attempt_count == 1
    assert "Not found" in (latest_action.last_error or "")
