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


def activate(d, **changes):
    req = d.command(JANE, "create", {**SPEC, **changes})
    d.command(ADMIN, "route", dict(app="github", route="simulated"))
    d.command(ADMIN, "decide", dict(id=req["request_id"], decision="approved"))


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
    d.command(ADMIN, "decide", decision)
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
    d.command(ADMIN, "decide", dict(id=req["request_id"], decision="approved"))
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
