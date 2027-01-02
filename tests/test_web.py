"""Web UI tests for the operator console."""
from __future__ import annotations

import base64
from pathlib import Path

import pytest

from descartes.web import create_app


@pytest.fixture
def web_app(config_dir: Path, database_path: Path):
    app = create_app(config_dir=config_dir, database_path=database_path, secret_key="test-secret")
    app.config["TESTING"] = True
    return app


@pytest.fixture
def client(web_app):
    client = web_app.test_client()
    client.environ_base["HTTP_AUTHORIZATION"] = _basic_auth_header("operator", "operator-demo-password")
    return client


@pytest.fixture
def anonymous_client(web_app):
    return web_app.test_client()


@pytest.fixture
def reader_client(web_app):
    client = web_app.test_client()
    client.environ_base["HTTP_AUTHORIZATION"] = _basic_auth_header("reviewer", "reader-demo-password")
    return client


def _csrf(client) -> str:
    with client.session_transaction() as session:
        session["_csrf_token"] = "test-csrf-token"
    return "test-csrf-token"


def _basic_auth_header(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def test_overview_renders_admin_navigation(client):
    response = client.get("/dashboard")

    assert response.status_code == 200
    assert b"Identity Control Plane" in response.data
    assert b"Overview" in response.data
    assert b"Users" in response.data
    assert b"Groups" in response.data
    assert b"Permissions" in response.data
    assert b"Compare" in response.data
    assert b"Sync" in response.data
    assert b"Audit" in response.data
    assert b"Common workflows" in response.data
    assert b"Connector health" in response.data
    assert b"Recent audit summary" in response.data


def test_home_opens_directory(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"I think, therefore IAM" in response.data
    assert b"Search users and groups" in response.data


def test_web_requires_authentication_for_reads(anonymous_client):
    response = anonymous_client.get("/users")

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Basic ")


def test_web_reader_cannot_mutate(reader_client):
    response = reader_client.post(
        "/users",
        data={
            "_csrf_token": _csrf(reader_client),
            "user_id": "u5999",
            "name": "Denied User",
            "email": "denied.user@example.com",
            "department": "Identity",
            "role": "iam_analyst",
            "manager": "Taylor Morgan",
            "actor": "ignored.actor",
        },
        follow_redirects=False,
    )

    assert response.status_code == 403


def test_users_list_and_search(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5001",
        name="Skyler Brooks",
        email="skyler.brooks@example.com",
        department="IT",
        role="iam_analyst",
        manager="Taylor Morgan",
    )
    service.create_user(
        user_id="u5002",
        name="Alex Mercer",
        email="alex.mercer@example.com",
        department="Platform",
        role="platform_engineer",
        manager="Jordan Patel",
    )
    service.run_worker_cycle(actor="worker.test", worker_id="worker-test")

    response = client.get("/users?name=Skyler&linked_provider=linked")

    assert response.status_code == 200
    assert b"Skyler Brooks" in response.data
    assert b"Alex Mercer" not in response.data
    assert b"Find a user quickly, inspect their current state, and keep creation secondary" in response.data
    assert b'name="name" value="Skyler"' in response.data
    assert b'<option value="linked" selected>' in response.data


def test_users_page_paginates_results(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    for index in range(12):
        service.create_user(
            user_id=f"u61{index:02d}",
            name=f"Paged User {index:02d}",
            email=f"paged.user.{index:02d}@example.com",
            department="Identity",
            role="iam_analyst",
            manager="Taylor Morgan",
        )

    response = client.get("/users?per_page=5&page=2")

    assert response.status_code == 200
    assert b"Paged User 04" not in response.data
    assert b"Paged User 05" in response.data
    assert b"Paged User 09" in response.data
    assert b"Paged User 10" not in response.data
    assert b"Page 2 of 3" in response.data


def test_web_create_and_edit_user_flow(client, web_app):
    create_response = client.post(
        "/users",
        data={
            "_csrf_token": _csrf(client),
            "user_id": "u5003",
            "name": "Jordan Blake",
            "email": "jordan.blake@example.com",
            "department": "Identity",
            "role": "iam_analyst",
            "manager": "Taylor Morgan",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    edit_response = client.post(
        "/users/u5003/edit",
        data={
            "_csrf_token": _csrf(client),
            "name": "Jordan Blake-Smith",
            "email": "jordan.blake-smith@example.com",
            "department": "Platform Security",
            "manager": "Jordan Patel",
            "role": "security_engineer",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )

    service = web_app.extensions["identity_lifecycle_service"]
    state = service.get_user_state("u5003")
    audit_events = service.show_audit(limit=20)

    assert create_response.status_code == 200
    assert b"Created user u5003" in create_response.data
    assert edit_response.status_code == 200
    assert b"Updated profile for u5003" in edit_response.data
    assert b"Edit profile" in edit_response.data
    assert b"Change role" in edit_response.data
    assert b"Break-glass access" in edit_response.data
    assert b"Advanced" in edit_response.data
    assert state["user"]["name"] == "Jordan Blake-Smith"
    assert state["user"]["email"] == "jordan.blake-smith@example.com"
    assert state["user"]["department"] == "Platform Security"
    assert state["user"]["manager"] == "Jordan Patel"
    assert state["user"]["role"] == "security_engineer"
    assert any(event["event_type"] == "USER_PROFILE_UPDATED" for event in audit_events)


def test_web_uses_authenticated_principal_for_audit_attribution(client, web_app):
    response = client.post(
        "/users",
        data={
            "_csrf_token": _csrf(client),
            "user_id": "u5014",
            "name": "Resolver User",
            "email": "resolver.user@example.com",
            "department": "Identity",
            "role": "iam_analyst",
            "manager": "Taylor Morgan",
            "actor": "spoofed.actor",
        },
        follow_redirects=True,
    )
    audit_events = web_app.extensions["identity_lifecycle_service"].show_audit(
        limit=30,
        event_type="USER_CREATED",
        subject_id="u5014",
    )

    assert response.status_code == 200
    assert any(
        event["event_type"] == "USER_CREATED" and event["actor"] == "operator"
        for event in audit_events
    )


def test_user_detail_renders_primary_sections_and_staged_break_glass(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5013",
        name="Section Test",
        email="section.test@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
    )

    response = client.get("/users/u5013")

    assert response.status_code == 200
    assert b"Summary" in response.data
    assert b"Access" in response.data
    assert b"Groups" in response.data
    assert b"Relationships" in response.data
    assert b"Provider State" in response.data
    assert b"Advanced" in response.data
    assert b'name="app_id"' in response.data
    assert b'name="resource_type"' in response.data
    assert b'name="resource_id"' in response.data
    assert b'name="permission"' in response.data


def test_groups_list_detail_and_membership_editing(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5004",
        name="Morgan Lee",
        email="morgan.lee@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
    )

    create_response = client.post(
        "/groups",
        data={
            "_csrf_token": _csrf(client),
            "group_id": "identity_reviewers",
            "name": "Identity Reviewers",
            "description": "Access review operators.",
            "source": "manual",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    add_member_response = client.post(
        "/groups/identity_reviewers/members",
        data={
            "_csrf_token": _csrf(client),
            "member_id": "u5004",
            "member_type": "user",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    remove_member_response = client.post(
        "/groups/identity_reviewers/members/remove",
        data={
            "_csrf_token": _csrf(client),
            "member_id": "u5004",
            "member_type": "user",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    groups_response = client.get("/groups?group_id=identity_reviewers")

    state = service.get_group_state("identity_reviewers")

    assert create_response.status_code == 200
    assert b"Created group identity_reviewers" in create_response.data
    assert b"Direct user members" in create_response.data
    assert b"Nested groups" in create_response.data
    assert b"Add members" in create_response.data
    assert add_member_response.status_code == 200
    assert b"Added member to group identity_reviewers" in add_member_response.data
    assert groups_response.status_code == 200
    assert b"Identity Reviewers" in groups_response.data
    assert b"Group lookup" in groups_response.data
    assert b"Org unit registry" in groups_response.data
    assert remove_member_response.status_code == 200
    assert b"Removed manual member from group identity_reviewers" in remove_member_response.data
    assert state["group"]["group_id"] == "identity_reviewers"
    assert state["memberships"] == []


def test_groups_org_unit_create_edit_and_pagination(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    create_org_unit_response = client.post(
        "/org-units",
        data={
            "_csrf_token": _csrf(client),
            "name": "Engineering",
            "source": "manual",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    update_org_unit_response = client.post(
        "/org-units/engineering/edit",
        data={
            "_csrf_token": _csrf(client),
            "name": "Product Engineering",
            "parent_org_unit_id": "",
            "source": "manual",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    for index in range(12):
        service.create_group(
            group_id=f"paged_group_{index:02d}",
            name=f"Paged Group {index:02d}",
            description="Pagination test group",
            org_unit_id="engineering",
            source="manual",
        )

    groups_response = client.get("/groups?org_unit=engineering&per_page=5&page=2&edit_org_unit=engineering")
    org_unit_state = service.get_org_unit_state("engineering")

    assert create_org_unit_response.status_code == 200
    assert b"Created org unit engineering" in create_org_unit_response.data
    assert update_org_unit_response.status_code == 200
    assert b"Updated org unit engineering" in update_org_unit_response.data
    assert groups_response.status_code == 200
    assert b"Product Engineering" in groups_response.data
    assert b"Paged Group 04" not in groups_response.data
    assert b"Paged Group 05" in groups_response.data
    assert b"Paged Group 09" in groups_response.data
    assert b"Paged Group 10" not in groups_response.data
    assert b"Page 2 of 3" in groups_response.data
    assert org_unit_state["org_unit"]["name"] == "Product Engineering"
    assert len(org_unit_state["groups"]) == 12


def test_permissions_list_search_and_manual_grant_add_remove(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5005",
        name="Parker Singh",
        email="parker.singh@example.com",
        department="Platform",
        role="platform_engineer",
        manager="Taylor Morgan",
    )

    add_response = client.post(
        "/permissions/manual-grants",
        data={
            "_csrf_token": _csrf(client),
            "user_id": "u5005",
            "app_id": "github",
            "permission": "manage",
            "resource_type": "repository",
            "resource_id": "acme/platform-api",
            "reason": "Permanent delegated admin access",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    permissions_response = client.get(
        "/permissions?view=direct_grants&principal=u5005&app=github&source=manual"
    )
    remove_response = client.post(
        "/permissions/manual-grants/remove",
        data={
            "_csrf_token": _csrf(client),
            "user_id": "u5005",
            "app_id": "github",
            "permission": "manage",
            "resource_type": "repository",
            "resource_id": "acme/platform-api",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )

    state = service.get_user_state("u5005")

    assert add_response.status_code == 200
    assert b"Added manual permission grant." in add_response.data
    assert permissions_response.status_code == 200
    assert b"u5005" in permissions_response.data
    assert b"GitHub repository acme/platform-api (manage)" in permissions_response.data
    assert b"manual" in permissions_response.data
    assert b"Permission lookup" in permissions_response.data
    assert b"Durable manual grant" in permissions_response.data
    assert remove_response.status_code == 200
    assert b"Removed manual permission grant." in remove_response.data
    assert ("github", "repository", "acme/platform-api", "manage", "manual") not in {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"], item["source"])
        for item in state["active_grants"]
    }


def test_permissions_page_paginates_manual_grants(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5015",
        name="Pagination Target",
        email="pagination.target@example.com",
        department="Platform",
        role="platform_engineer",
        manager="Taylor Morgan",
    )
    for index in range(12):
        service.add_manual_permission_grant(
            user_id="u5015",
            app_id="github",
            permission="manage",
            resource_type="repository",
            resource_id=f"acme/paged-repo-{index:02d}",
            reason=f"Pagination coverage {index:02d}",
            actor="test",
        )

    response = client.get("/permissions?view=direct_grants&principal=u5015&per_page=5&page=2")

    assert response.status_code == 200
    assert b"Pagination coverage 04" not in response.data
    assert b"Pagination coverage 05" in response.data
    assert b"Pagination coverage 09" in response.data
    assert b"Pagination coverage 10" not in response.data
    assert b"Page 2 of 3" in response.data


def test_permissions_page_renders_staged_break_glass_fields(client):
    response = client.get("/permissions")

    assert response.status_code == 200
    assert b'name="app_id"' in response.data
    assert b'name="resource_type"' in response.data
    assert b'name="resource_id"' in response.data
    assert b'name="permission"' in response.data
    assert b"Temporary emergency access stays separate from durable grants" in response.data


def test_compare_page_renders_diff_results(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5006",
        name="Taylor Morgan",
        email="taylor.morgan@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Executive Sponsor",
    )
    service.create_user(
        user_id="u5007",
        name="Alex Mercer",
        email="alex.mercer@example.com",
        department="Platform",
        role="platform_engineer",
        manager="Taylor Morgan",
    )

    response = client.get("/compare?mode=user_vs_user&left_id=u5006&right_id=u5007")

    assert response.status_code == 200
    assert b"Comparison setup" in response.data
    assert b"Left side" in response.data
    assert b"Right side" in response.data
    assert b"Only on left" in response.data
    assert b"Only on right" in response.data
    assert b"Differences" in response.data
    assert b"github:repository:acme/identity-automation:read" in response.data
    assert b"pagerduty:responder" in response.data


def test_sync_page_renders_and_actions(client):
    page_response = client.get("/sync")
    sync_response = client.post(
        "/sync/provider",
        data={
            "_csrf_token": _csrf(client),
            "provider": "okta",
            "direction": "inbound",
            "actor": "web.ui",
            "return_to": "/sync",
        },
        follow_redirects=True,
    )

    assert page_response.status_code == 200
    assert b"Run provider sync" in page_response.data
    assert b"Connector health" in page_response.data
    assert b"Drift records" in page_response.data
    assert sync_response.status_code == 200
    assert b"Ran inbound sync for okta." in sync_response.data


def test_sync_page_exposes_and_executes_remediation_actions(client, web_app, monkeypatch):
    service = web_app.extensions["identity_lifecycle_service"]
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
        user_id="u5016",
        name="Web Remediation User",
        email="web.remediation.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
    )
    service.run_worker_cycle(provider_id="okta", actor="worker.test", worker_id="worker-test")
    failed_action = next(
        action
        for action in service.store.list_provider_actions(provider_id=service._resolve_provider_id("okta"), subject_id="u5016")
        if action.action_type.value == "upsert_user"
    )

    page_response = client.get("/sync")
    quarantine_response = client.post(
        "/provider-actions/quarantine",
        data={
            "_csrf_token": _csrf(client),
            "action_id": str(failed_action.action_id),
            "reason": "Waiting for provider-side cleanup.",
            "actor": "spoofed.actor",
            "return_to": "/sync",
        },
        follow_redirects=True,
    )
    retry_response = client.post(
        "/provider-actions/retry",
        data={
            "_csrf_token": _csrf(client),
            "action_id": str(failed_action.action_id),
            "reason": "Provider issue resolved; retry now.",
            "actor": "spoofed.actor",
            "return_to": "/sync",
        },
        follow_redirects=True,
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
    drift_id = service.get_user_state("u5016")["drift_records"][0]["drift_id"]
    acknowledge_response = client.post(
        "/drift/acknowledge",
        data={
            "_csrf_token": _csrf(client),
            "drift_id": drift_id,
            "reason": "Accepted during operator review.",
            "actor": "spoofed.actor",
            "return_to": "/sync",
        },
        follow_redirects=True,
    )

    user_state = service.get_user_state("u5016")
    audit_events = service.show_audit(limit=40)

    assert page_response.status_code == 200
    assert b"Retry failed action" in page_response.data
    assert b"Quarantine failed action" in page_response.data
    assert quarantine_response.status_code == 200
    assert b"Quarantined provider action" in quarantine_response.data
    assert retry_response.status_code == 200
    assert b"Queued provider action" in retry_response.data
    assert acknowledge_response.status_code == 200
    assert b"Acknowledged drift record" in acknowledge_response.data
    assert any(action["status"] == "succeeded" for action in user_state["provider_actions"])
    assert any(drift["status"] == "resolved" for drift in user_state["drift_records"])
    assert any(event["event_type"] == "PROVIDER_ACTION_QUARANTINED" for event in audit_events)
    assert any(event["event_type"] == "DRIFT_RECORD_ACKNOWLEDGED" for event in audit_events)


def test_audit_page_renders_and_filters(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5008",
        name="Audit User",
        email="audit.user@example.com",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="web.ui",
    )
    service.update_user_profile(
        user_id="u5008",
        name="Audit User Updated",
        email="audit.user@example.com",
        department="Identity Governance",
        manager="Taylor Morgan",
        role="iam_analyst",
        actor="web.ui",
    )

    response = client.get("/audit?event_type=USER_PROFILE_UPDATED&subject_id=u5008&limit=10")

    assert response.status_code == 200
    assert b"Audit chain valid" in response.data
    assert b"USER_PROFILE_UPDATED" in response.data
    assert b"u5008" in response.data
    assert b"<td>USER_CREATED</td>" not in response.data


def test_web_break_glass_flow_from_permissions_page(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5009",
        name="Jordan Ellis",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
    )

    response = client.post(
        "/break-glass",
        data={
            "_csrf_token": _csrf(client),
            "return_to": "/permissions",
            "user_id": "u5009",
            "app_id": "okta",
            "resource_type": "application",
            "resource_id": "privileged-access-console",
            "permission": "administer",
            "hours": "1",
            "requested_by": "incident.commander",
            "reason": "P1 authentication outage",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    state = service.get_user_state("u5009")

    assert response.status_code == 200
    assert b"Granted temporary emergency access to u5009" in response.data
    assert ("okta", "application", "privileged-access-console", "administer") in {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in state["effective_access"]
    }


def test_web_rejects_post_without_csrf(client):
    response = client.post(
        "/users",
        data={
            "user_id": "u5999",
            "name": "No Token",
            "department": "IT",
            "role": "iam_analyst",
            "manager": "Taylor Morgan",
        },
    )

    assert response.status_code == 400


def test_unknown_user_page_returns_404(client):
    response = client.get("/users/does-not-exist")

    assert response.status_code == 404
    assert b"Resource Not Found" in response.data
