"""Web UI tests."""

import json
from pathlib import Path

import pytest

from identity_lifecycle_lab.web import create_app


@pytest.fixture
def web_app(config_dir: Path, database_path: Path):
    app = create_app(config_dir=config_dir, database_path=database_path, secret_key="test-secret")
    app.config["TESTING"] = True
    return app


@pytest.fixture
def client(web_app):
    return web_app.test_client()


def _csrf(client) -> str:
    with client.session_transaction() as session:
        session["_csrf_token"] = "test-csrf-token"
    return "test-csrf-token"


def test_dashboard_renders(client):
    response = client.get("/")

    assert response.status_code == 200
    assert b"Identity Lifecycle Dashboard" in response.data
    assert b"Jira project PLATFORM (administer)" in response.data
    assert b"Okta application privileged-access-console (administer)" in response.data
    assert b"Connector Status" in response.data
    assert b"Run Provider Sync" in response.data


def test_web_create_user_flow(client, web_app):
    response = client.post(
        "/users",
        data={
            "_csrf_token": _csrf(client),
            "user_id": "u5001",
            "name": "Skyler Brooks",
            "department": "IT",
            "role": "iam_analyst",
            "manager": "Taylor Morgan",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )

    service = web_app.extensions["identity_lifecycle_service"]
    state = service.get_user_state("u5001")

    assert response.status_code == 200
    assert b"Created user u5001" in response.data
    assert state["user"]["role"] == "iam_analyst"


def test_web_change_role_and_terminate_flow(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5002",
        name="Alex Mercer",
        department="IT",
        role="service_desk_analyst",
        manager="Taylor Morgan",
    )

    role_response = client.post(
        "/users/u5002/role",
        data={"_csrf_token": _csrf(client), "new_role": "platform_engineer", "actor": "web.ui"},
        follow_redirects=True,
    )
    terminate_response = client.post(
        "/users/u5002/terminate",
        data={"_csrf_token": _csrf(client), "reason": "employment ended", "actor": "web.ui"},
        follow_redirects=True,
    )
    state = service.get_user_state("u5002")

    assert role_response.status_code == 200
    assert b"Updated u5002 to role platform_engineer" in role_response.data
    assert terminate_response.status_code == 200
    assert state["user"]["status"] == "terminated"
    assert state["active_grants"] == []


def test_web_break_glass_flow(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5003",
        name="Jordan Blake",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
    )

    response = client.post(
        "/break-glass",
        data={
            "_csrf_token": _csrf(client),
            "user_id": "u5003",
            "grant_selection": json.dumps(
                {
                    "app": "github",
                    "resource_type": "repository",
                    "resource_id": "acme/platform-api",
                    "permission": "manage",
                }
            ),
            "hours": "1",
            "requested_by": "incident.commander",
            "reason": "P1 outage",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    state = service.get_user_state("u5003")

    assert response.status_code == 200
    assert b"Granted temporary emergency access to u5003" in response.data
    assert ("github", "repository", "acme/platform-api", "manage") in {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in state["effective_access"]
    }


def test_web_jira_project_break_glass_flow(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5004",
        name="Taylor Brooks",
        department="Identity",
        role="service_desk_analyst",
        manager="Jordan Patel",
    )

    response = client.post(
        "/break-glass",
        data={
            "_csrf_token": _csrf(client),
            "user_id": "u5004",
            "grant_selection": json.dumps(
                {
                    "app": "jira",
                    "resource_type": "project",
                    "resource_id": "PLATFORM",
                    "permission": "administer",
                }
            ),
            "hours": "1",
            "requested_by": "incident.commander",
            "reason": "P1 change freeze override",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    state = service.get_user_state("u5004")

    assert response.status_code == 200
    assert b"Granted temporary emergency access to u5004" in response.data
    assert ("jira", "project", "PLATFORM", "administer") in {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in state["effective_access"]
    }


def test_web_okta_application_break_glass_flow(client, web_app):
    service = web_app.extensions["identity_lifecycle_service"]
    service.create_user(
        user_id="u5005",
        name="Jordan Ellis",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
    )

    response = client.post(
        "/break-glass",
        data={
            "_csrf_token": _csrf(client),
            "user_id": "u5005",
            "grant_selection": json.dumps(
                {
                    "app": "okta",
                    "resource_type": "application",
                    "resource_id": "privileged-access-console",
                    "permission": "administer",
                }
            ),
            "hours": "1",
            "requested_by": "incident.commander",
            "reason": "P1 authentication outage",
            "actor": "web.ui",
        },
        follow_redirects=True,
    )
    state = service.get_user_state("u5005")

    assert response.status_code == 200
    assert b"Granted temporary emergency access to u5005" in response.data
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
