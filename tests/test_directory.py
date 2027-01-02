"""Directory workflows run on disposable databases with no live integrations."""

import pytest

from descartes.application.directory import Viewer
from descartes.domain.enrollment import evaluate_rule, parse_rule
from descartes.domain.exceptions import DomainValidationError
from descartes.interfaces.auth import OperatorPrincipal
from descartes.web import create_app

ADMIN = Viewer("operator", None, True)
JANE = Viewer("jane", "jane")
JILL = Viewer("jill", "jill")
GID = "app-github-acme-demo-write"
SPEC = dict(
    app="github",
    resource_type="repository",
    resource_id="acme/demo",
    permission="write",
    managers=["jill", "sun"],
    members=[],
    mode="manual",
)


@pytest.fixture
def directory(service):
    for uid in ("jane", "jill", "sun", "jac"):
        service.create_user(
            user_id=uid,
            name=uid.title(),
            email=uid + "@example.com",
            department="IT" if uid == "jane" else "Support",
            role="iam_analyst",
            manager="jill",
        )
    return service.directory


def approve_creation(d, request_id):
    review = d.command(ADMIN, "review", {"id": request_id})
    d.command(
        ADMIN,
        "decide",
        dict(id=request_id, decision="approved", version=review["version"]),
    )


def activate(d, **changes):
    req = d.command(JANE, "create", {**SPEC, **changes})
    d.command(ADMIN, "route", dict(app="github", route="simulated"))
    approve_creation(d, req["request_id"])


def test_blocked_then_activate_and_review(directory):
    d = directory
    decision = dict(
        id=d.command(JANE, "create", SPEC)["request_id"], decision="approved"
    )
    with pytest.raises(PermissionError):
        d.command(JILL, "decide", decision)
    with pytest.raises(DomainValidationError, match="blocked"):
        d.command(ADMIN, "decide", decision)
    assert not d.store.get_group(GID)
    d.command(ADMIN, "route", dict(app="github", route="simulated"))
    approve_creation(d, decision["id"])
    assert len(d.members(GID)) == 2
    req = d.command(JANE, "join", dict(group_id=GID))
    with pytest.raises(DomainValidationError):
        d.command(JANE, "join", dict(group_id=GID))
    assert len(d.members(GID)) == 2
    decision["id"] = req["request_id"]
    with pytest.raises(PermissionError):
        d.command(JANE, "decide", decision)
    d.command(JILL, "decide", decision)
    with pytest.raises(DomainValidationError):
        d.command(JILL, "decide", decision)
    assert len(d.members(GID)) == 3
    assert any(
        g["resource_id"] == "acme/demo"
        for g in d.service.get_user_state("jane")["effective_access"]
    )
    d.work()
    assert len(d.rows("SELECT * FROM simulated_access")) == 3
    d.command(
        JILL, "configure", dict(group_id=GID, managers=["jill", "jac"], keep=True)
    )
    d.work()
    assert len(d.rows("SELECT * FROM simulated_access")) == 4
    assert d.service.verify_audit()["audit_chain_valid"]


def test_rule_preview_changes_and_no_exceptions(directory):
    d = directory
    activate(d, mode="descartes", rule='department = "IT"')
    assert len(d.members(GID)) == 3
    data = dict(group_id=GID, rule='department = "Support"')
    preview = d.command(JILL, "preview", data)
    assert preview["removed"] == ["jane"]
    assert preview["added"] == ["jac"]
    d.command(JILL, "publish", dict(**data, version=preview["version"]))
    with pytest.raises(DomainValidationError):
        d.command(JILL, "publish", dict(**data, version=preview["version"]))
    with pytest.raises(DomainValidationError):
        d.service.add_group_member(group_id=GID, member_id="jane", member_type="user")
    with pytest.raises(DomainValidationError):
        d.command(
            JILL, "configure", dict(group_id=GID, managers=["jac", "sun"], keep=True)
        )
    assert d.manages("jill", GID)
    d.command(JANE, "correct", dict(group_id=GID, details="Team changed"))
    assert (
        d.one("SELECT status FROM deliveries WHERE kind='correction'")["status"]
        == "attention"
    )


def test_rule_parser():
    tree = parse_rule('department = "IT" AND (team = "B" OR title CONTAINS "Eng")')
    assert evaluate_rule(tree, dict(department="IT", title="Engineer"))
    assert not evaluate_rule(tree, dict(department="HR", team="B"))
    for invalid in ('eval("bad")', 'title = ""', 'unknown = "x"', 'team = "A" OR'):
        with pytest.raises(DomainValidationError):
            parse_rule(invalid)


class TestResolver:
    def resolve(self, *, request, **kwargs):
        name = request.headers.get("X-Test-Viewer", "jane")
        roles = ("reader", "operator") if name == "admin" else ("employee",)
        return OperatorPrincipal(name, name, "test", True, roles)


def test_directory_views(config_dir, database_path, directory):
    activate(directory)
    app = create_app(
        config_dir=config_dir,
        database_path=database_path,
        principal_resolver=TestResolver(),
    )
    app.config.update(
        TESTING=True, DIRECTORY_IDENTITIES={"jane": "jane", "jill": "jill"}
    )
    client = app.test_client()
    assert b"Jane" in client.get("/?q=jan").data
    assert b"GitHub" in client.get("/directory/new").data
    for path in (
        "/directory/users",
        "/directory/groups",
        "/directory/users/jane",
        "/directory/groups/" + GID,
        "/directory/requests",
        "/directory/users/jill?tab=owned",
    ):
        assert client.get(path).status_code == 200
    assert client.get("/admin").status_code == 403
    assert client.get("/dashboard").status_code == 403
    assert client.get("/admin", headers={"X-Test-Viewer": "admin"}).status_code == 200
    assert (
        client.post("/directory/actions/join", data=dict(group_id=GID)).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/directory/route", json=dict(app="github", route="okta")
        ).status_code
        == 403
    )
    result = client.post(
        "/api/v1/directory/join", json=dict(group_id=GID, actor="jill")
    )
    assert result.status_code == 200
    assert b"Pending" in client.get("/directory/users/jane").data
    manager = {"X-Test-Viewer": "jill"}
    assert b"Approve" in client.get("/directory/groups/" + GID, headers=manager).data
    assert (
        client.post(
            "/api/v1/directory/decide",
            headers=manager,
            json=dict(id=result.json["request_id"], decision="approved"),
        ).status_code
        == 200
    )
    assert b"Pending" not in client.get("/directory/users/jane").data


def test_external_enrollment_and_ticket_fallback(directory):
    d = directory
    d.service.sync_provider(provider_id="okta", direction="inbound")
    activate(d, mode="okta", rule="approval_managers")
    assert d.manages("jill", GID)
    assert all(m["user_id"] != "jill" and m["joined"] is None for m in d.members(GID))
    assert d.members(GID)
    report = dict(group_id=GID, details="Check my assignment")
    d.command(JANE, "correct", report)
    job = d.one("SELECT * FROM deliveries WHERE kind='correction'")
    assert job["status"] == "attention"
    calls = []

    def ticket(data, request_id):
        calls.append((data, request_id))
        return "https://help.example.com/DEMO-12"

    d.webhooks["IT"] = ticket
    d.command(
        JILL,
        "configure",
        dict(group_id=GID, managers=["jill", "sun"], destination="IT"),
    )
    d.command(ADMIN, "retry", dict(id=job["id"]))
    d.work()
    assert calls[0][0]["user"] == "jane"
    assert d.one("SELECT result FROM deliveries WHERE id=?", job["id"])[
        "result"
    ].endswith("DEMO-12")
    assert all(m["user_id"] != "jane" for m in d.members(GID))

    def unavailable(data, request_id):
        raise TimeoutError

    d.webhooks["IT"] = unavailable
    failed = d.command(JANE, "correct", report)
    d.work()
    assert (
        d.one("SELECT status FROM deliveries WHERE id=?", failed["delivery_id"])[
            "status"
        ]
        == "attention"
    )


def test_manager_replacement_and_revocation(directory):
    d = directory
    activate(d, members=["jane"])
    d.work()
    with pytest.raises(DomainValidationError):
        d.command(JILL, "configure", dict(group_id=GID, managers=["sun", "sun"]))
    d.command(JILL, "configure", dict(group_id=GID, managers=["sun", "jac"]))
    with pytest.raises(PermissionError):
        d.command(JILL, "remove", dict(group_id=GID, member_id="jane"))
    d.command(Viewer("sun", "sun"), "remove", dict(group_id=GID, member_id="jane"))
    d.work()
    assert {r["subject"] for r in d.rows("SELECT * FROM simulated_access")} == {
        "sun",
        "jac",
    }


def test_v3_migration_on_disposable_database(database_path):
    from descartes.infrastructure.sqlite_store import SqliteStateStore
    from descartes.infrastructure.schema import SqliteSchemaManager

    store = SqliteStateStore(database_path)
    try:
        manager = SqliteSchemaManager(store.connection)
        manager._migrations = manager._migrations[:3]
        assert manager.migrate().current_version == 3
        store.connection.execute("""INSERT INTO groups(group_id,name,source,created_at,updated_at)
                                 VALUES ('existing','Existing','manual','2025-01-01','2025-01-01')""")
        result = store.migrate_schema()
        assert result.applied_migrations == ("directory_workflows",)
        assert store.get_group("existing").name == "Existing"
        assert not store.migrate_schema().applied_migrations
        assert (
            store.connection.execute("SELECT count(*) FROM group_managers").fetchone()[
                0
            ]
            == 0
        )
    finally:
        store.close_current_connection()


def test_rule_limits_and_stale_reviews(directory):
    d = directory
    activate(d, mode="descartes", rule='department = "IT"')
    params = dict(group_id=GID, managers=["jill", "sun"])
    d.command(ADMIN, "configure", dict(**params, policy="review", minimum="review"))
    with pytest.raises(DomainValidationError):
        d.command(JILL, "configure", dict(**params, policy="direct"))
    draft = dict(group_id=GID, rule='department = "Support"')
    draft["version"] = d.command(JILL, "preview", draft)["version"]
    req = d.command(JILL, "publish", draft)
    assert d.settings(GID)["rule"] != draft["rule"]
    d.command(ADMIN, "decide", dict(id=req["request_id"], decision="approved"))
    assert d.settings(GID)["rule"] == draft["rule"]


def test_identity_route_removes_final_member(directory):
    d = directory
    d.service.run_worker_cycle()
    spec = dict(
        SPEC, resource_id="acme/platform-api", mode="okta", rule="approval_managers"
    )
    d.service.sync_provider(provider_id="okta", direction="inbound")
    d.command(ADMIN, "route", dict(app="github", route="okta"))
    req = d.command(JANE, "create", spec)
    approve_creation(d, req["request_id"])
    gid = "app-github-acme-platform-api-write"
    d.work()
    before = d.members(gid)
    assert before
    d.db.execute("DELETE FROM group_memberships WHERE group_id='approval_managers'")
    d.work()
    assert d.members(gid) == []
    from descartes.domain.iam import ProviderId

    action = d.store.get_provider_action(
        provider_id=ProviderId.OKTA,
        idempotency_key="group:okta-g-platform-api-write:membership",
    )
    assert dict(action.payload)["members"] == ""


@pytest.fixture
def portal_client(config_dir, database_path, directory):
    app = create_app(
        config_dir=config_dir,
        database_path=database_path,
        principal_resolver=TestResolver(),
    )
    app.config.update(
        TESTING=True, DIRECTORY_IDENTITIES={"jane": "jane", "jill": "jill"}
    )
    return app.test_client()


ADMIN_HEADERS = {"X-Test-Viewer": "admin"}


def test_operator_cannot_bypass_manager_decision(directory, portal_client):
    d = directory
    activate(d, members=["jac"])
    request = d.command(JANE, "join", {"group_id": GID})
    for method, member in [("POST", "jane"), ("DELETE", "jac")]:
        response = portal_client.open(
            f"/api/v1/groups/{GID}/members",
            method=method,
            headers=ADMIN_HEADERS,
            json={"member_type": "user", "member_id": member},
        )
        assert response.status_code == 400
        assert b"directory workflow" in response.data
    with pytest.raises(DomainValidationError, match="directory workflow"):
        d.service.add_group_member(
            group_id=GID, member_type="group", member_id="another"
        )
    d.work()
    assert d.source_members(GID, "manual") == {"jac"}
    assert (
        d.one("SELECT status FROM access_requests WHERE id=?", request["request_id"])[
            "status"
        ]
        == "pending"
    )


def activate_projection(d):
    d.service.run_worker_cycle()
    d.command(ADMIN, "route", dict(app="github", route="okta"))
    req = d.command(JANE, "create", dict(SPEC, resource_id="acme/platform-api"))
    approve_creation(d, req["request_id"])
    return "app-github-acme-platform-api-write", "okta-g-platform-api-write"


def test_old_provider_claim_cannot_undo_revocation(directory, monkeypatch):
    from descartes.domain.iam import ProviderId

    d = directory
    s = d.service
    gid, target = activate_projection(d)
    runner = s.provider_action_runner
    original = runner.execute_action

    def interleave(**kwargs):
        if kwargs["action"].subject_id != target:
            return original(**kwargs)
        req = d.command(JANE, "join", dict(group_id=gid))
        d.command(JILL, "decide", dict(id=req["request_id"], decision="approved"))
        result = original(**kwargs)
        d.command(JILL, "remove", dict(group_id=gid, member_id="jane"))
        return result

    with monkeypatch.context() as patch:
        patch.setattr(runner, "execute_action", interleave)
        s.run_worker_cycle()
    assert (
        d.one("SELECT status FROM provider_action_outbox WHERE subject_id=?", target)[
            "status"
        ]
        == "pending"
    )
    s.run_worker_cycle()
    expected = {
        d.store.get_external_identity_link(
            user_id=uid, provider_id=ProviderId.OKTA
        ).external_id
        for uid in ("jill", "sun")
    }
    assert s.connectors[ProviderId.OKTA].list_group_members(target) == expected
    assert d.provisioning_status(gid).endswith("succeeded")


def test_removed_mapping_fails_only_affected_action(directory):
    from dataclasses import replace

    d = directory
    _, target = activate_projection(d)
    s = d.service
    s.iam_config = replace(
        s.iam_config,
        projection_rules=tuple(
            rule for rule in s.iam_config.projection_rules if rule.target_id != target
        ),
    )
    s.create_user(
        user_id="new",
        name="New",
        role="iam_analyst",
        department="Support",
        manager="jac",
    )
    s.run_worker_cycle()
    row = d.one(
        "SELECT status,last_error FROM provider_action_outbox WHERE subject_id=?",
        target,
    )
    assert row["status"] == "failed" and "no longer configured" in row["last_error"]
    assert (
        d.one("SELECT status FROM provider_action_outbox WHERE subject_id='new'")[
            "status"
        ]
        == "succeeded"
    )


def test_attempted_correction_stays_at_original_destination(directory):
    d = directory
    calls = []

    def original(data, key):
        calls.append(("original", key))
        if len(calls) == 1:
            raise TimeoutError
        return "https://original.example/1"

    def replacement(data, key):
        pytest.fail("report was redirected")

    replacement.deduplicates = True
    d.webhooks.update(original=original, replacement=replacement)
    activate(d, mode="descartes", rule='department = "Support"', destination="original")
    job = d.command(JANE, "correct", dict(group_id=GID, details="Review my team"))
    d.work()
    d.command(
        JILL,
        "configure",
        dict(group_id=GID, managers=["jill", "sun"], destination="replacement"),
    )
    with pytest.raises(DomainValidationError, match="Verify"):
        d.command(ADMIN, "retry", dict(id=job["delivery_id"]))
    original.deduplicates = True
    d.command(ADMIN, "retry", dict(id=job["delivery_id"]))
    d.work()
    assert calls == [("original", str(job["delivery_id"]))] * 2


def test_creation_requires_current_route_and_population(directory, portal_client):
    d = directory
    d.command(ADMIN, "route", dict(app="github", route="simulated"))
    req = d.command(
        JANE,
        "create",
        dict(
            SPEC,
            resource_id="acme/platform-api",
            mode="descartes",
            rule='department = "IT"',
        ),
    )

    def post(action, **data):
        return portal_client.post(
            "/api/v1/directory/" + action,
            headers=ADMIN_HEADERS,
            json={"id": req["request_id"], **data},
        )

    assert post("decide", decision="approved").status_code == 400
    review = post("review").get_json()
    assert review["initial_members"] == ["jane", "jill", "sun"]
    assert (
        review["version"].encode()
        in portal_client.get("/admin", headers=ADMIN_HEADERS).data
    )
    d.command(ADMIN, "route", dict(app="github", route="okta"))
    assert (
        post("decide", decision="approved", version=review["version"]).status_code
        == 400
    )
    review = post("review").get_json()
    assert review["targets"] == ["okta-g-platform-api-write"]
    d.service.patch_user_profile(user_id="jac", department="IT")
    assert (
        post("decide", decision="approved", version=review["version"]).status_code
        == 400
    )
    assert not d.store.get_group("app-github-acme-platform-api-write")
    review = post("review").get_json()
    assert "jac" in review["initial_members"]
    assert (
        post("decide", decision="approved", version=review["version"]).status_code
        == 200
    )


def test_registered_connector_converges_and_repairs_drift(directory):
    from descartes.infrastructure.connectors.application import SimulatedConnector

    d = directory
    d.connectors["test"] = SimulatedConnector(d.service)
    d.command(ADMIN, "route", dict(app="github", route="test"))
    req = d.command(JANE, "create", SPEC)
    approve_creation(d, req["request_id"])
    for _ in range(3):
        d.work()
    assert len(d.rows("SELECT * FROM deliveries")) == 1
    d.db.execute("DELETE FROM simulated_access WHERE subject='jill'")
    d.work()
    assert len(d.rows("SELECT * FROM deliveries")) == 2
    assert len(d.rows("SELECT * FROM simulated_access")) == 2


def test_admin_attention_pagination(directory, portal_client):
    d = directory
    activate(d, mode="descartes", rule='department = "Support"')
    for i in range(101):
        d.command(JANE, "correct", dict(group_id=GID, details=f"issue {i}"))
    page = portal_client.get("/admin?status=attention", headers=ADMIN_HEADERS)
    assert b"Attention (101)" in page.data and b"Page 1 of 2" in page.data
    assert page.data.count(b"Review report") == 100
    second = portal_client.get("/admin?status=attention&page=2", headers=ADMIN_HEADERS)
    assert b"issue 0" in second.data and second.data.count(b"Review report") == 1
    assert (
        b"Review report"
        not in portal_client.get("/admin?status=queued", headers=ADMIN_HEADERS).data
    )


def test_profile_change_revokes_rule_access_before_worker(directory):
    d = directory
    activate(d, mode="descartes", rule='department = "IT"')
    d.work()
    assert d.source_members(GID, "rule") == {"jane"}
    state = d.service.patch_user_profile(user_id="jane", department="Support")
    assert not d.source_members(GID, "rule")
    assert all(row["resource_id"] != "acme/demo" for row in state["effective_access"])
    assert d.one("SELECT status FROM deliveries ORDER BY id DESC")["status"] == "queued"
    d.work()
    assert not d.one("SELECT * FROM simulated_access WHERE subject='jane'")


def test_operator_membership_sources_and_controls(directory, portal_client):
    activate(directory, mode="descartes", rule='department = "Support"')
    state = directory.service.get_group_state(GID)
    assert state["is_editable"] and not state["membership_editable"]
    assert len(state["direct_members"]) == 3
    jill = next(row for row in state["direct_members"] if row["member_id"] == "jill")
    assert set(jill["sources"]) == {"manager", "rule"}
    page = portal_client.get("/groups/" + GID, headers=ADMIN_HEADERS)
    assert page.status_code == 200
    assert b"Manage enrollment through the directory" in page.data
    assert b"Add user" not in page.data and b"Add nested group" not in page.data


def test_rule_length_boundary(portal_client):
    expression = 'title = "' + "x" * 990 + '"'
    assert len(expression) == 1000
    parse_rule(expression)
    with pytest.raises(DomainValidationError, match="1000"):
        parse_rule(expression + " ")
    assert b'maxlength="1000"' in portal_client.get("/directory/new").data


def test_ticket_retry_rejects_changed_endpoint_under_same_name(directory):
    d = directory
    calls = []

    def timeout(data, key):
        assert set(data) == {"group", "user", "details"}
        calls.append(key)
        raise TimeoutError

    timeout.deduplicates = True
    timeout.destination_id = "first"
    d.webhooks["team"] = timeout
    activate(d, mode="descartes", rule='department = "Support"', destination="team")
    req = d.command(JANE, "correct", dict(group_id=GID, details="check"))
    d.work()
    timeout.destination_id = "second"
    d.db.execute("UPDATE deliveries SET next_run=0 WHERE id=?", (req["delivery_id"],))
    d.work()
    assert len(calls) == 1
    with pytest.raises(DomainValidationError, match="Verify"):
        d.command(ADMIN, "retry", dict(id=req["delivery_id"]))


def test_directory_action_request_contracts(project_root, portal_client):
    import yaml

    spec = yaml.safe_load((project_root / "docs/openapi.yaml").read_text())
    expected = {
        "create": "app resource_type resource_id permission mode managers",
        "review": "id",
        "decide": "id decision",
        "join": "group_id",
        "remove": "group_id member_id",
        "configure": "group_id managers",
        "preview": "group_id rule",
        "publish": "group_id rule version",
        "matches": "rule",
        "parse": "rule",
        "correct": "group_id details",
        "route": "app route",
        "retry": "id",
    }
    for action, fields in expected.items():
        path = spec["paths"]["/api/v1/directory/" + action]["post"]
        schema = path["requestBody"]["content"]["application/json"]["schema"]
        command = spec["components"]["schemas"][schema["$ref"].split("/")[-1]]
        assert set(command["required"]) == set(fields.split())
        assert set(command["required"]) <= command["properties"].keys()
    assert (
        portal_client.post(
            "/api/v1/directory/publish", json={"group_id": GID}, headers=ADMIN_HEADERS
        ).status_code
        == 400
    )


def test_admin_form_includes_creation_version_and_csrf(directory, portal_client):
    import re

    d = directory
    d.command(ADMIN, "route", dict(app="github", route="simulated"))
    req = d.command(JANE, "create", SPEC)
    page = portal_client.get("/admin", headers=ADMIN_HEADERS)
    form = re.search(
        r'action="/directory/actions/decide">(.*?)</form>', page.text, re.S
    )
    assert form
    fields = dict(
        re.findall(r'name="([^"]+)" value="([^"]*)"', form[1].split("<button")[0])
    )
    assert (
        fields["version"]
        and fields["_csrf_token"]
        and int(fields["id"]) == req["request_id"]
    )
    response = portal_client.post(
        "/directory/actions/decide",
        headers=ADMIN_HEADERS,
        data={**fields, "decision": "approved"},
    )
    assert response.status_code == 302
    assert d.manages("jill", GID)


def test_revocation_supersedes_failed_grant(directory, monkeypatch):
    import json

    d = directory
    activate(d, members=["jane"])
    d.work()
    connector = d.connectors["simulated"]
    original = connector.set_access

    def fail_grant(uid, grant, enabled, key):
        if uid == "jac" and enabled:
            raise TimeoutError
        original(uid, grant, enabled, key)

    monkeypatch.setattr(connector, "set_access", fail_grant)
    req = d.command(Viewer("jac", "jac"), "join", dict(group_id=GID))
    d.command(JILL, "decide", dict(id=req["request_id"], decision="approved"))
    d.work()
    d.db.execute("UPDATE deliveries SET next_run=0")
    d.work()
    failed = d.one("SELECT id FROM deliveries WHERE status='attention'")
    assert failed
    d.command(JILL, "remove", dict(group_id=GID, member_id="jane"))
    d.work()
    assert not d.one("SELECT 1 FROM simulated_access WHERE subject='jane'")
    with pytest.raises(DomainValidationError):
        d.command(ADMIN, "retry", failed)
    monkeypatch.setattr(connector, "set_access", original)
    d.db.execute("UPDATE deliveries SET next_run=0")
    d.work()
    latest = d.one("SELECT * FROM deliveries ORDER BY id DESC LIMIT 1")
    assert latest["status"] == "delivered"
    assert json.loads(latest["data"])["subjects"] == ["jac", "jill", "sun"]


def test_projection_dispatch_requires_approved_configuration(directory, monkeypatch):
    from unittest.mock import Mock
    from descartes.domain.iam import ProviderId

    d = directory
    gid, target = activate_projection(d)
    connector = d.service.connectors[ProviderId.OKTA]
    client = Mock()
    client.list_group_members.return_value = set()
    monkeypatch.setattr(connector, "group_membership_client", client)
    with monkeypatch.context() as patch:
        reconcile = Mock(side_effect=AssertionError("Unapproved provider write"))
        patch.setattr(connector, "reconcile_group_memberships", reconcile)
        d.service.run_worker_cycle()
        reconcile.assert_not_called()
    assert "review" in d.provisioning_status(gid).lower()
    review = d.projection_review(gid)
    data = dict(group_id=gid, version=review["version"])
    with pytest.raises(PermissionError):
        d.command(JILL, "approve_projection", data)
    monkeypatch.setattr(connector, "group_membership_client", None)
    with pytest.raises(DomainValidationError):
        d.command(ADMIN, "approve_projection", data)
    monkeypatch.setattr(connector, "group_membership_client", Mock())
    d.command(ADMIN, "approve_projection", data)
    assert d.provisioning_status(gid).startswith("Live")
    assert (
        d.one("SELECT status FROM provider_action_outbox WHERE subject_id=?", target)[
            "status"
        ]
        == "pending"
    )


def test_inbound_group_collision_preserves_local_ownership(directory):
    d = directory
    gid = "approval_managers"
    d.service.create_group(
        group_id=gid, name="Local", description=None, org_unit_id=None
    )
    d.command(ADMIN, "configure", dict(group_id=gid, managers=["jill", "sun"]))
    with pytest.raises(DomainValidationError, match="ownership"):
        d.service.sync_provider(provider_id="okta", direction="inbound")
    assert d.store.get_group(gid).provider_id is None
    assert gid not in d.service._expanded_group_ids("jill")
    assert d.settings(gid)["mode"] == "manual"
    assert {m["user_id"] for m in d.members(gid)} == {"jill", "sun"}


@pytest.mark.parametrize(
    "rule",
    ['department = "IT" OR title = "' + "x" * 1100 + '"', "title ="],
    ids=["legacy", "malformed"],
)
def test_stored_rule_cannot_block_termination(directory, rule):
    d = directory
    activate(d, mode="descartes", rule='department = "IT"')
    d.db.execute("UPDATE enrollment SET rule=? WHERE group_id=?", (rule, GID))
    with pytest.raises(DomainValidationError):
        d.preview(GID, rule)
    d.service.run_worker_cycle()
    assert ("jane" in d.source_members(GID, "rule")) == (len(rule) > 1000)
    d.service.terminate_user(user_id="jane", reason="leaver")
    d.work()
    assert not d.active("jane")
    assert not d.one("SELECT 1 FROM simulated_access WHERE subject='jane'")


def test_terminated_profile_hides_active_membership_and_ownership(
    directory, portal_client
):
    d = directory
    activate(d, members=["jane"])
    for uid, tab in (("jane", "member"), ("sun", "owned")):
        url = f"/directory/users/{uid}?tab={tab}"
        assert GID in portal_client.get(url, headers=ADMIN_HEADERS).text
        d.service.terminate_user(user_id=uid, reason="leaver")
        response = portal_client.get(url, headers=ADMIN_HEADERS)
        assert response.status_code == 200
        assert GID not in response.text


def test_superseded_running_delivery_cannot_publish_old_result(directory, monkeypatch):
    d = directory
    activate(d, members=["jane"])
    connector = d.connectors["simulated"]
    read = connector.read_access

    def revoke_during_read(uid, grant):
        if uid == "jane":
            d.command(JILL, "remove", dict(group_id=GID, member_id=uid))
        return read(uid, grant)

    with monkeypatch.context() as patch:
        patch.setattr(connector, "read_access", revoke_during_read)
        d.work()
    assert not d.one("SELECT 1 FROM simulated_access WHERE subject='jane'")
    d.work()
    d.work()
    assert [
        row["status"] for row in d.rows("SELECT status FROM deliveries ORDER BY id")
    ] == ["superseded", "delivered"]


def test_changed_targets_and_missing_approval_block_projection(
    directory, portal_client
):
    import re
    from dataclasses import replace

    d = directory
    gid, target = activate_projection(d)
    config = d.service.iam_config
    rule = next(rule for rule in config.projection_rules if rule.target_id == target)
    d.service.iam_config = replace(
        config,
        projection_rules=(
            *config.projection_rules,
            replace(rule, target_id="additional"),
        ),
    )
    d.service.run_worker_cycle()
    for name in (target, "additional"):
        action = d.one(
            "SELECT status,last_error FROM provider_action_outbox WHERE subject_id=?",
            name,
        )
        assert action["status"] == "failed"
        assert "review required" in action["last_error"]
    d.service.iam_config = config
    d.db.execute("DELETE FROM portal_settings WHERE kind='projection'")
    assert not d.projection_allowed("okta", target)
    page = portal_client.get(f"/directory/groups/{gid}", headers=ADMIN_HEADERS)
    form = re.search(
        r'action="/directory/actions/approve_projection">(.*?)</form>', page.text, re.S
    )
    assert form and target in form[1]
    fields = dict(re.findall(r'name="([^"]+)" value="([^"]*)"', form[1]))
    response = portal_client.post(
        "/directory/actions/approve_projection", headers=ADMIN_HEADERS, data=fields
    )
    assert response.status_code == 302
    assert d.projection_allowed("okta", target)


def test_legacy_local_membership_cannot_override_provider(directory, portal_client):
    d = directory
    gid = "approval_managers"
    d.service.sync_provider(provider_id="okta", direction="inbound")
    d.db.execute(
        "INSERT INTO enrollment(group_id,mode,rule,destination) VALUES (?,'manual','','')",
        (gid,),
    )
    d.set_members(gid, "manual", {"jane"})
    with pytest.raises(DomainValidationError, match="correction"):
        d.command(JANE, "join", dict(group_id=gid))
    assert gid not in d.service._expanded_group_ids("jane")
    assert "jane" not in {m["user_id"] for m in d.members(gid)}
    assert (
        gid
        not in portal_client.get("/directory/users/jane", headers=ADMIN_HEADERS).text
    )


def test_legacy_pending_rule_only_blocks_its_own_approval(directory, portal_client):
    import re

    d = directory
    activate(d, mode="descartes", rule='department = "IT"')
    d.command(
        ADMIN,
        "configure",
        dict(group_id=GID, managers=["jill", "sun"], policy="review"),
    )
    # Simulate a proposal saved before the limit dropped from 2,048 to 1,000.
    legacy = d.submit(
        JILL, "rule", GID, dict(rule='title = "' + "x" * 1010 + '"', version="old")
    )
    sun = Viewer("sun", "sun")
    draft = dict(group_id=GID, rule='department = "Support"')
    preview = d.command(sun, "preview", draft)
    valid = d.command(sun, "publish", dict(**draft, version=preview["version"]))

    for path in ("/admin", "/directory/requests"):
        page = portal_client.get(path, headers=ADMIN_HEADERS)
        assert page.status_code == 200
        articles = re.findall(r"<article.*?</article>", page.text, re.S)
        blocked = next(x for x in articles if f"#{legacy['request_id']} ·" in x)
        assert "Limit rules to 1000 characters." in blocked
        assert 'value="approved" disabled' in blocked
        assert 'value="denied" class="secondary-button">Deny' in blocked
        other = next(x for x in articles if f"#{valid['request_id']} ·" in x)
        assert "Added · jac" in other and 'value="approved" disabled' not in other

    with pytest.raises(DomainValidationError, match="1000"):
        d.command(ADMIN, "decide", dict(id=legacy["request_id"], decision="approved"))
    d.command(ADMIN, "decide", dict(id=legacy["request_id"], decision="denied"))
    d.command(ADMIN, "decide", dict(id=valid["request_id"], decision="approved"))
    assert d.settings(GID)["rule"] == draft["rule"]


@pytest.mark.parametrize("value", ["false", "true", 0, 1, None, [], {}])
def test_ticket_deduplication_requires_boolean(value):
    from descartes.infrastructure.connectors.tickets import TicketWebhook

    with pytest.raises(ValueError, match="deduplicates"):
        TicketWebhook("https://tickets.example.invalid", deduplicates=value)


def test_ticket_deduplication_is_opt_in():
    from descartes.infrastructure.connectors.tickets import TicketWebhook

    url = "https://tickets.example.invalid"
    assert TicketWebhook(url).deduplicates is False
    for enabled in (False, True):
        assert TicketWebhook(url, deduplicates=enabled).deduplicates is enabled


def test_legacy_creation_rule_shows_validation_error_instead_of_route_error(
    directory, portal_client
):
    d = directory
    d.command(ADMIN, "route", dict(app="github", route="simulated"))
    spec = dict(SPEC, mode="descartes", rule='title = "' + "x" * 1010 + '"')
    d.submit(JANE, "create", GID, spec)
    for path in ("/admin", "/directory/requests"):
        page = portal_client.get(path, headers=ADMIN_HEADERS)
        assert page.status_code == 200
        assert "Limit rules to 1000 characters." in page.text
        assert "Configure a matching connector" not in page.text
        assert 'value="approved" disabled' in page.text


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"minimum": "review"}, "preview is out of date"),
        ({"managers": ["sun", "jac"]}, "Requester no longer manages this group"),
    ],
)
def test_stale_rule_review_disables_approval_and_allows_denial(
    directory, portal_client, changes, reason
):
    d = directory
    activate(d, mode="descartes", rule='department = "IT"')
    settings = dict(group_id=GID, managers=["jill", "sun"], policy="review")
    d.command(ADMIN, "configure", settings)
    draft = dict(group_id=GID, rule='department = "Support"')
    draft["version"] = d.command(JILL, "preview", draft)["version"]
    rid = d.command(JILL, "publish", draft)["request_id"]
    d.command(ADMIN, "configure", {**settings, **changes})
    page = portal_client.get("/admin", headers=ADMIN_HEADERS)
    assert 'value="approved" disabled' in page.text
    assert reason in page.text
    with pytest.raises(DomainValidationError, match=reason):
        d.command(ADMIN, "decide", dict(id=rid, decision="approved"))
    d.command(ADMIN, "decide", dict(id=rid, decision="denied"))


def test_custom_ticket_hook_requires_explicit_true_for_retries(directory):
    d = directory
    calls = []

    def hook(report, key):
        calls.append(key)
        raise TimeoutError

    hook.deduplicates = "false"
    d.webhooks["team"] = hook
    activate(d, mode="descartes", rule='department = "Support"', destination="team")
    job = d.command(JANE, "correct", dict(group_id=GID, details="Review"))[
        "delivery_id"
    ]
    d.work()
    assert (
        d.one("SELECT status FROM deliveries WHERE id=?", job)["status"] == "attention"
    )
    with pytest.raises(DomainValidationError):
        d.command(ADMIN, "retry", dict(id=job))
    hook.deduplicates = True
    d.command(ADMIN, "retry", dict(id=job))
    hook.deduplicates = "false"
    d.work()
    assert calls == [str(job)]
