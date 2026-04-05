"""JSON API tests for the versioned REST surface."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from descartes.web import create_app


@pytest.fixture
def api_app(config_dir: Path, database_path: Path):
    app = create_app(config_dir=config_dir, database_path=database_path, secret_key="api-test-secret")
    app.config["TESTING"] = True
    return app


@pytest.fixture
def api_client(api_app):
    client = api_app.test_client()
    client.environ_base["HTTP_AUTHORIZATION"] = _basic_auth_header("operator", "operator-demo-password")
    return client


@pytest.fixture
def anonymous_api_client(api_app):
    return api_app.test_client()


@pytest.fixture
def reader_api_client(api_app):
    client = api_app.test_client()
    client.environ_base["HTTP_AUTHORIZATION"] = _basic_auth_header("reviewer", "reader-demo-password")
    return client


def _basic_auth_header(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def test_api_healthz(api_client):
    response = api_client.get("/api/v1/healthz")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "version": "v1"}


def test_api_requires_authentication_for_reads(anonymous_api_client):
    response = anonymous_api_client.get("/api/v1/users")

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "unauthorized"
    assert response.headers["WWW-Authenticate"].startswith("Basic ")


def test_api_reader_cannot_mutate(reader_api_client):
    response = reader_api_client.post(
        "/api/v1/users",
        json={
            "user_id": "u9998",
            "name": "Denied User",
            "email": "denied.user@example.com",
            "department": "Identity",
            "role": "iam_analyst",
            "manager": "Taylor Morgan",
        },
    )

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "forbidden"


def test_api_users_list_create_get_and_patch(api_client):
    create_response = api_client.post(
        "/api/v1/users",
        json={
            "user_id": "u9001",
            "name": "Jordan Blake",
            "email": "jordan.blake@example.com",
            "department": "Identity",
            "role": "iam_analyst",
            "manager": "Taylor Morgan",
            "actor": "api.test",
        },
    )
    list_response = api_client.get("/api/v1/users?name=Jordan")
    get_response = api_client.get("/api/v1/users/u9001")
    patch_response = api_client.patch(
        "/api/v1/users/u9001",
        json={
            "department": "Platform Security",
            "email": None,
            "actor": "api.test",
        },
    )

    assert create_response.status_code == 201
    assert create_response.get_json()["user"]["user_id"] == "u9001"
    assert list_response.status_code == 200
    assert [item["user_id"] for item in list_response.get_json()["items"]] == ["u9001"]
    assert get_response.status_code == 200
    assert get_response.get_json()["user"]["name"] == "Jordan Blake"
    assert patch_response.status_code == 200
    assert patch_response.get_json()["user"]["department"] == "Platform Security"
    assert patch_response.get_json()["user"]["email"] is None


def test_api_uses_authenticated_principal_for_audit_attribution(api_client, api_app):
    response = api_client.post(
        "/api/v1/users",
        json={
            "user_id": "u9014",
            "name": "Auth Bound API User",
            "email": "auth.bound.api.user@example.com",
            "department": "Identity",
            "role": "iam_analyst",
            "manager": "Taylor Morgan",
            "actor": "spoofed.actor",
        },
    )
    audit_events = api_app.extensions["identity_lifecycle_service"].show_audit(
        limit=30,
        event_type="USER_CREATED",
        subject_id="u9014",
    )

    assert response.status_code == 201
    assert any(
        event["event_type"] == "USER_CREATED" and event["actor"] == "operator"
        for event in audit_events
    )


def test_api_role_change_and_lifecycle_actions(api_client, api_app):
    service = api_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u9002",
        name="Parker Singh",
        email="parker.singh@example.com",
        department="Platform",
        role="platform_engineer",
        manager="Taylor Morgan",
        actor="test.setup",
    )

    role_response = api_client.post(
        "/api/v1/users/u9002/role",
        json={"new_role": "security_engineer", "actor": "api.test"},
    )
    terminate_response = api_client.post(
        "/api/v1/users/u9002/terminate",
        json={"reason": "employment ended", "actor": "api.test"},
    )
    reactivate_response = api_client.post(
        "/api/v1/users/u9002/reactivate",
        json={"reason": "rehire approved", "actor": "api.test"},
    )

    assert role_response.status_code == 200
    assert role_response.get_json()["user"]["role"] == "security_engineer"
    assert terminate_response.status_code == 200
    assert terminate_response.get_json()["user"]["status"] == "terminated"
    assert reactivate_response.status_code == 200
    assert reactivate_response.get_json()["user"]["status"] == "active"


def test_api_groups_list_detail_create_patch_and_membership(api_client, api_app):
    service = api_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u9003",
        name="Morgan Lee",
        email="morgan.lee@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )

    create_response = api_client.post(
        "/api/v1/groups",
        json={
            "group_id": "identity_reviewers",
            "name": "Identity Reviewers",
            "description": "Access review operators.",
            "source": "manual",
            "actor": "api.test",
        },
    )
    list_response = api_client.get("/api/v1/groups?group_id=identity_reviewers")
    detail_response = api_client.get("/api/v1/groups/identity_reviewers")
    patch_response = api_client.patch(
        "/api/v1/groups/identity_reviewers",
        json={"description": "Updated description.", "actor": "api.test"},
    )
    add_member_response = api_client.post(
        "/api/v1/groups/identity_reviewers/members",
        json={"member_id": "u9003", "member_type": "user", "actor": "api.test"},
    )
    remove_member_response = api_client.delete(
        "/api/v1/groups/identity_reviewers/members",
        json={"member_id": "u9003", "member_type": "user", "actor": "api.test"},
    )

    assert create_response.status_code == 201
    assert create_response.get_json()["group"]["group_id"] == "identity_reviewers"
    assert list_response.status_code == 200
    assert [item["group_id"] for item in list_response.get_json()["items"]] == ["identity_reviewers"]
    assert detail_response.status_code == 200
    assert detail_response.get_json()["group"]["name"] == "Identity Reviewers"
    assert patch_response.status_code == 200
    assert patch_response.get_json()["group"]["description"] == "Updated description."
    assert add_member_response.status_code == 200
    assert add_member_response.get_json()["memberships"][0]["member_id"] == "u9003"
    assert remove_member_response.status_code == 200
    assert remove_member_response.get_json()["memberships"] == []


def test_api_permissions_resources_and_manual_grants(api_client, api_app):
    service = api_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u9004",
        name="Avery Chen",
        email="avery.chen@example.com",
        department="Platform",
        role="platform_engineer",
        manager="Taylor Morgan",
        actor="test.setup",
    )

    grant_response = api_client.post(
        "/api/v1/permissions/grants",
        json={
            "user_id": "u9004",
            "app_id": "github",
            "permission": "manage",
            "resource_type": "repository",
            "resource_id": "acme/platform-api",
            "reason": "Durable delegated admin access",
            "actor": "api.test",
        },
    )
    permissions_response = api_client.get(
        "/api/v1/permissions?view=direct_grants&principal=u9004&app=github&source=manual"
    )
    resources_response = api_client.get("/api/v1/resources?query=acme/platform-api")
    patch_resource_response = api_client.patch(
        "/api/v1/resources/github:repository:acme/platform-api",
        json={
            "display_name": "GitHub repository acme/platform-api",
            "attributes": {"owner": "platform"},
            "actor": "api.test",
        },
    )
    remove_response = api_client.delete(
        "/api/v1/permissions/grants",
        json={
            "user_id": "u9004",
            "app_id": "github",
            "permission": "manage",
            "resource_type": "repository",
            "resource_id": "acme/platform-api",
            "actor": "api.test",
        },
    )

    assert grant_response.status_code == 200
    assert ("github", "repository", "acme/platform-api", "manage", "manual") in {
        (
            item["app"],
            item["resource_type"],
            item["resource_id"],
            item["permission"],
            item["source"],
        )
        for item in grant_response.get_json()["active_grants"]
    }
    assert permissions_response.status_code == 200
    assert permissions_response.get_json()["items"][0]["is_manual"] is True
    assert resources_response.status_code == 200
    assert resources_response.get_json()["items"][0]["resource_id"] == "github:repository:acme/platform-api"
    assert patch_resource_response.status_code == 200
    assert patch_resource_response.get_json()["resource"]["attributes"] == {"owner": "platform"}
    assert remove_response.status_code == 200
    assert ("github", "repository", "acme/platform-api", "manage", "manual") not in {
        (
            item["app"],
            item["resource_type"],
            item["resource_id"],
            item["permission"],
            item["source"],
        )
        for item in remove_response.get_json()["active_grants"]
    }


def test_api_compare_sync_and_audit_endpoints(api_client, api_app):
    service = api_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u9005",
        name="Taylor Morgan",
        email="taylor.morgan@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Executive Sponsor",
        actor="test.setup",
    )
    service.create_user(
        user_id="u9006",
        name="Alex Mercer",
        email="alex.mercer@example.com",
        department="Platform",
        role="platform_engineer",
        manager="Taylor Morgan",
        actor="test.setup",
    )

    compare_response = api_client.post(
        "/api/v1/compare",
        json={
            "mode": "user_vs_user",
            "left": {"type": "user", "id": "u9005"},
            "right": {"type": "user", "id": "u9006"},
        },
    )
    sync_status_response = api_client.get("/api/v1/sync/status")
    sync_provider_response = api_client.post(
        "/api/v1/sync/providers/okta",
        json={"direction": "inbound", "actor": "api.test"},
    )
    sync_all_response = api_client.post("/api/v1/sync/all", json={"actor": "api.test"})
    audit_list_response = api_client.get("/api/v1/audit?subject_id=u9005&limit=10")
    audit_verify_response = api_client.get("/api/v1/audit/verify")

    assert compare_response.status_code == 200
    assert compare_response.get_json()["mode"] == "user_vs_user"
    assert compare_response.get_json()["permission_differences"]["only_left"]
    assert compare_response.get_json()["permission_differences"]["only_right"]
    assert sync_status_response.status_code == 200
    assert "connector_health" in sync_status_response.get_json()
    assert sync_provider_response.status_code == 200
    assert sync_provider_response.get_json()["provider"] == "okta"
    assert "inbound" in sync_provider_response.get_json()
    assert sync_all_response.status_code == 200
    assert len(sync_all_response.get_json()["providers"]) == 2
    assert audit_list_response.status_code == 200
    assert any(item["subject_id"] == "u9005" for item in audit_list_response.get_json()["items"])
    assert audit_verify_response.status_code == 200
    assert audit_verify_response.get_json()["audit_chain_valid"] is True


def test_api_operator_remediation_endpoints(api_client, api_app, monkeypatch):
    service = api_app.extensions["identity_lifecycle_service"]
    connector = service.connectors[service._resolve_provider_id("okta")]

    def terminal_failure(desired, *, correlation_id):
        from descartes.domain.iam import ProviderOperationResult, ProviderId

        return ProviderOperationResult(
            provider_id=ProviderId.OKTA,
            action="user_upsert",
            success=False,
            external_id=desired.external_id,
            correlation_id=correlation_id,
            error="terminal remediation test failure",
            retryable=False,
        )

    monkeypatch.setattr(connector, "upsert_user", terminal_failure)
    service.create_user(
        user_id="u9008",
        name="API Remediation User",
        email="api.remediation.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="test.setup",
    )
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    failed_action = next(
        action
        for action in service.store.list_provider_actions(provider_id=service._resolve_provider_id("okta"), subject_id="u9008")
        if action.action_type.value == "upsert_user"
    )

    quarantine_response = api_client.post(
        f"/api/v1/provider-actions/{failed_action.action_id}/quarantine",
        json={"reason": "Waiting for provider incident rollback.", "actor": "spoofed.actor"},
    )
    retry_response = api_client.post(
        f"/api/v1/provider-actions/{failed_action.action_id}/retry",
        json={"reason": "Incident cleared; retry now.", "actor": "spoofed.actor"},
    )

    monkeypatch.undo()
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    okta_connector = service.connectors[service._resolve_provider_id("okta")]
    okta_connector.reconcile_group_memberships(
        group_external_id="okta-g-role-iam-analyst",
        desired_member_external_ids=set(),
        correlation_id="tamper",
    )
    service.sync_provider(provider_id="okta", direction="inbound", actor="test.sync")
    drift_id = service.get_user_state("u9008")["drift_records"][0]["drift_id"]
    acknowledge_response = api_client.post(
        f"/api/v1/drift/{drift_id}/acknowledge",
        json={"reason": "Accepted during API review.", "actor": "spoofed.actor"},
    )
    audit_events = service.show_audit(limit=40)

    assert quarantine_response.status_code == 200
    assert quarantine_response.get_json()["remediation"] == "quarantined"
    assert "Waiting for provider incident rollback." in (
        quarantine_response.get_json()["provider_action"]["last_error"] or ""
    )
    assert retry_response.status_code == 200
    assert retry_response.get_json()["remediation"] == "retry_requested"
    assert acknowledge_response.status_code == 200
    assert acknowledge_response.get_json()["drift_record"]["status"] == "resolved"
    assert any(
        event["event_type"] == "PROVIDER_ACTION_QUARANTINED" and event["actor"] == "operator"
        for event in audit_events
    )
    assert any(
        event["event_type"] == "PROVIDER_ACTION_RETRY_REQUESTED" and event["actor"] == "operator"
        for event in audit_events
    )
    assert any(
        event["event_type"] == "DRIFT_RECORD_ACKNOWLEDGED" and event["actor"] == "operator"
        for event in audit_events
    )


def test_api_returns_structured_errors(api_client):
    not_found_response = api_client.get("/api/v1/users/does-not-exist")
    validation_response = api_client.post(
        "/api/v1/users",
        json={
            "user_id": "u9007",
            "name": "Broken Payload",
            "department": "Identity",
            "role": "iam_analyst",
        },
    )
    method_response = api_client.put("/api/v1/healthz")

    assert not_found_response.status_code == 404
    assert not_found_response.get_json()["error"]["code"] == "not_found"
    assert validation_response.status_code == 400
    assert validation_response.get_json()["error"]["code"] in {"bad_request", "validation_error"}
    assert "error" in validation_response.get_json()
    assert method_response.status_code == 405
    assert method_response.get_json()["error"]["code"] == "method_not_allowed"


def test_api_uses_authenticated_principal_when_actor_is_omitted(api_client, api_app):
    response = api_client.post(
        "/api/v1/users",
        json={
            "user_id": "u9010",
            "name": "Resolver User",
            "email": "resolver.user@example.com",
            "department": "Identity",
            "role": "iam_analyst",
            "manager": "Taylor Morgan",
        },
    )
    audit_events = api_app.extensions["identity_lifecycle_service"].show_audit(
        limit=30,
        event_type="USER_CREATED",
        subject_id="u9010",
    )

    assert response.status_code == 201
    assert any(
        event["event_type"] == "USER_CREATED" and event["actor"] == "operator"
        for event in audit_events
    )
