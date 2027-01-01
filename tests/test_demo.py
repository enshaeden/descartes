"""Exercise the local launcher without opening network sockets."""

from runpy import run_path

from werkzeug.security import generate_password_hash

from descartes.application.directory import Viewer


def test_demo_roles_and_fresh_sample(project_root, monkeypatch):
    monkeypatch.setenv("DESCARTES_OKTA_GROUP_MEMBERSHIP_MODE", "fake")
    monkeypatch.setenv("DESCARTES_TICKET_DESTINATIONS", "{}")
    sample_apps = run_path(str(project_root / "scripts/demo.py"))["sample_apps"]
    password_hash = generate_password_hash("test")
    group = "app-slack-workspace-admin"

    def page(app, username, path):
        return app.test_client().get(
            path, base_url="http://127.0.0.1", auth=(username, "test")
        )

    with sample_apps(password_hash, 8101) as (employee, manager, admin):
        assert page(employee, "jane", "/admin").status_code == 403
        assert page(manager, "jill", "/admin").status_code == 403
        assert b"acme/tools" in page(admin, "admin", "/admin").data
        assert page(admin, "jane", "/admin").status_code == 401
        directory = employee.extensions["identity_lifecycle_service"].directory
        directory.command(Viewer("jane", "jane"), "join", {"group_id": group})
        requests = page(manager, "jill", "/directory/requests")
        assert requests.data.count(b">Approve<") == 2

    with sample_apps(password_hash, 8101) as (employee, manager, admin):
        assert (
            b"Request access"
            in page(employee, "jane", f"/directory/groups/{group}").data
        )
        requests = page(manager, "jill", "/directory/requests")
        assert requests.data.count(b">Approve<") == 1
