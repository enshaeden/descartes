"""Lifecycle service tests."""

from datetime import datetime, timezone
from queue import Queue
from threading import Thread


def test_create_user_provisions_baseline_access_and_logs_audit(service):
    service.create_user(
        user_id="u2001",
        name="Morgan Lee",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        actor="hr.feed",
    )

    state = service.get_user_state("u2001")
    events = service.show_audit(limit=20)

    assert state["user"]["status"] == "active"
    assert len(state["active_grants"]) == 4
    assert {grant["source"] for grant in state["active_grants"]} == {"role"}
    assert len(events) >= 5
    assert {event["event_type"] for event in events} >= {
        "USER_CREATED",
        "ACCESS_GRANTED",
        "PROVIDER_ACTION_QUEUED",
    }


def test_change_role_reconciles_added_and_removed_access(service):
    service.create_user(
        user_id="u2002",
        name="Parker Singh",
        department="IT",
        role="service_desk_analyst",
        manager="Taylor Morgan",
    )

    service.change_role(user_id="u2002", new_role="platform_engineer", actor="manager.approval")
    state = service.get_user_state("u2002")

    effective = {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in state["effective_access"]
    }
    assert ("pagerduty", None, None, "responder") in effective
    assert ("github", "repository", "acme/platform-api", "write") in effective
    assert ("github", "repository", "acme/platform-api", "read") not in effective


def test_jira_project_scoped_role_access_is_exposed(service):
    service.create_user(
        user_id="u2006",
        name="Robin Chen",
        department="IT",
        role="platform_engineer",
        manager="Sam Rivera",
    )

    state = service.get_user_state("u2006")
    effective = {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in state["effective_access"]
    }

    assert ("jira", "project", "PLATFORM", "administer") in effective


def test_terminate_user_revokes_all_access(service):
    service.create_user(
        user_id="u2003",
        name="Quinn Diaz",
        department="Platform",
        role="platform_engineer",
        manager="Sam Rivera",
    )

    service.terminate_user(user_id="u2003", actor="hr.workflow", reason="employment ended")
    state = service.get_user_state("u2003")

    assert state["user"]["status"] == "terminated"
    assert state["active_grants"] == []


def test_break_glass_expiry_revokes_only_expired_access(service):
    start = datetime(2026, 3, 30, 12, 0, tzinfo=timezone.utc)
    service.create_user(
        user_id="u2004",
        name="Jamie Carter",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
        occurred_at=start,
    )

    service.grant_break_glass(
        user_id="u2004",
        app_id="github",
        resource_type="repository",
        resource_id="acme/platform-api",
        permission="manage",
        duration_hours=1,
        requested_by="incident.commander",
        reason="P1 outage",
        occurred_at=start,
    )

    service.expire_access(occurred_at=datetime(2026, 3, 30, 13, 1, tzinfo=timezone.utc))
    state = service.get_user_state("u2004")

    effective = {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in state["effective_access"]
    }
    assert ("github", "repository", "acme/platform-api", "manage") not in effective
    assert ("okta", "application", "workforce-identity", "manage") in effective


def test_break_glass_audit_payload_includes_resource_scope(service):
    service.create_user(
        user_id="u2007",
        name="Avery Kim",
        department="Identity",
        role="iam_analyst",
        manager="Taylor Morgan",
    )

    service.grant_break_glass(
        user_id="u2007",
        app_id="github",
        resource_type="repository",
        resource_id="acme/platform-api",
        permission="manage",
        duration_hours=1,
        requested_by="incident.commander",
        reason="P1 outage",
        actor="web.ui",
    )

    events = service.show_audit(limit=20)
    event = next(item for item in events if item["event_type"] == "BREAK_GLASS_GRANTED")

    assert event["payload"]["access"] == {
        "app": "github",
        "resource_type": "repository",
        "resource_id": "acme/platform-api",
        "permission": "manage",
    }


def test_jira_project_break_glass_is_allowed_by_policy(service):
    service.create_user(
        user_id="u2008",
        name="Morgan Patel",
        department="IT",
        role="service_desk_analyst",
        manager="Taylor Morgan",
    )

    service.grant_break_glass(
        user_id="u2008",
        app_id="jira",
        resource_type="project",
        resource_id="PLATFORM",
        permission="administer",
        duration_hours=1,
        requested_by="incident.commander",
        reason="P1 change freeze override",
    )

    state = service.get_user_state("u2008")
    effective = {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in state["effective_access"]
    }

    assert ("jira", "project", "PLATFORM", "administer") in effective


def test_okta_application_break_glass_is_allowed_by_policy(service):
    service.create_user(
        user_id="u2009",
        name="Casey Morgan",
        department="IT",
        role="iam_analyst",
        manager="Taylor Morgan",
    )

    service.grant_break_glass(
        user_id="u2009",
        app_id="okta",
        resource_type="application",
        resource_id="privileged-access-console",
        permission="administer",
        duration_hours=1,
        requested_by="incident.commander",
        reason="P1 authentication outage",
    )

    state = service.get_user_state("u2009")
    effective = {
        (item["app"], item["resource_type"], item["resource_id"], item["permission"])
        for item in state["effective_access"]
    }

    assert ("okta", "application", "privileged-access-console", "administer") in effective


def test_store_supports_cross_thread_reads(service):
    service.create_user(
        user_id="u2005",
        name="Robin Shaw",
        department="IT",
        role="service_desk_analyst",
        manager="Taylor Morgan",
    )

    queue: Queue[object] = Queue()

    def load_users() -> None:
        try:
            queue.put(service.list_users())
        except Exception as exc:  # pragma: no cover - regression safety
            queue.put(exc)

    thread = Thread(target=load_users)
    thread.start()
    thread.join()

    result = queue.get_nowait()
    assert not isinstance(result, Exception)
    assert any(user["user_id"] == "u2005" for user in result)
