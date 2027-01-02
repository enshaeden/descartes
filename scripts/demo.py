"""Run a disposable three-role Descartes demo with uv run scripts/demo.py."""

import argparse
import os
import secrets
import sys
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread

from werkzeug.security import generate_password_hash
from werkzeug.serving import make_server

from descartes.application.directory import Viewer
from descartes.interfaces.auth import (
    LocalBasicPrincipalResolver,
    LocalOperatorAccount,
    LocalOperatorAuthConfig,
)
from descartes.web import create_app

ACCOUNTS = (
    ("Employee", "jane", "jane"),
    ("Group manager", "jill", "jill"),
    ("Administrator", "admin", "jac"),
)


def seed(service):
    people = {
        "jane": ("Jane Doe", "Analyst", "jac"),
        "jill": ("Jill Lian", "Director", "Board"),
        "sun": ("Sun Beam", "Lead", "jill"),
        "jac": ("Jac Son", "Manager", "jill"),
        "alex": ("Alex Bell", "Engineer", "sun"),
    }
    for uid, (name, _, manager) in people.items():
        service.create_user(
            user_id=uid,
            name=name,
            email=f"{uid}@example.com",
            department="Engineering" if uid == "alex" else "Security and IT",
            role="iam_analyst",
            manager=manager,
        )
    service.run_worker_cycle()
    directory = service.directory
    for link in service.store.list_external_identity_links():
        name, title, _ = people[link.user_id]
        metadata = dict(link.metadata)
        metadata.update(
            title=title,
            team="Engineering" if link.user_id == "alex" else "IT",
            subteam="Platform" if link.user_id == "alex" else "IT Service",
            start_date="2025-01-05",
            gitlab=name.lower().replace(" ", "."),
        )
        service.store.upsert_external_identity_link(
            replace(link, metadata=tuple(sorted(metadata.items())))
        )

    admin = Viewer("admin", "jac", True)
    jane = Viewer("jane", "jane")
    for app in ("slack", "github", "gitlab"):
        directory.command(admin, "route", dict(app=app, route="simulated"))

    def group(app, kind, resource, permission, *, rule=None, pending=False):
        request = directory.command(
            jane,
            "create",
            dict(
                app=app,
                resource_type=kind,
                resource_id=resource,
                permission=permission,
                managers=["jill", "sun"],
                members=["jane"] if pending else [],
                mode="descartes" if rule else "manual",
                rule=rule or "",
            ),
        )
        if not pending:
            review = directory.command(admin, "review", {"id": request["request_id"]})
            directory.command(
                admin,
                "decide",
                dict(id=review["id"], decision="approved", version=review["version"]),
            )

    group("slack", "workspace", "workspace", "admin")
    group("gitlab", "project", "platform/api", "developer")
    directory.command(jane, "join", dict(group_id="app-gitlab-platform-api-developer"))
    group(
        "gitlab",
        "project",
        "it/service",
        "reporter",
        rule='department = "Security and IT"',
    )
    group("github", "repository", "acme/tools", "write", pending=True)
    directory.work()


@contextmanager
def sample_apps(password_hash, port):
    with TemporaryDirectory(prefix="descartes-demo-") as folder, ExitStack() as cleanup:
        apps = []
        for index, (label, username, uid) in enumerate(ACCOUNTS):
            roles = ("reader", "operator") if username == "admin" else ("employee",)
            account = LocalOperatorAccount(username, password_hash, roles)
            auth = LocalOperatorAuthConfig(f"Descartes {label}", (account,))
            app = create_app(
                database_path=Path(folder) / "sample.db",
                principal_resolver=LocalBasicPrincipalResolver(auth),
                secret_key=secrets.token_hex(32),
            )
            app.config.update(
                SESSION_COOKIE_NAME=f"descartes_demo_{port + index}",
                DIRECTORY_IDENTITIES={username: uid},
                TRUSTED_HOSTS=["127.0.0.1"],
            )
            cleanup.callback(
                app.extensions[
                    "identity_lifecycle_service"
                ].store.close_current_connection
            )
            apps.append(app)
        seed(apps[0].extensions["identity_lifecycle_service"])
        yield apps


def read_commands(reset):
    for line in sys.stdin:
        if line.strip().lower() == "reset":
            reset.set()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--port",
        type=int,
        default=8101,
        help="First of three consecutive loopback ports",
    )
    port = parser.parse_args().port
    if not 1 <= port <= 65533:
        parser.error("Choose a starting port between 1 and 65533.")
    os.environ.update(
        DESCARTES_OKTA_GROUP_MEMBERSHIP_MODE="fake",
        DESCARTES_TICKET_DESTINATIONS="{}",
        DESCARTES_IDENTITIES="{}",
    )
    password = secrets.token_urlsafe(9)
    password_hash = generate_password_hash(password)
    reset = Event()
    lock = Lock()
    apps = []

    # Keep the listeners bound while replacing all three apps between requests.
    def dispatch(index):
        def handle(environ, start_response):
            with lock:
                return apps[index](environ, start_response)

        return handle

    with ExitStack() as sample, ExitStack() as stack:
        servers = [
            stack.enter_context(
                make_server("127.0.0.1", port + i, dispatch(i), threaded=True)
            )
            for i in range(len(ACCOUNTS))
        ]
        apps = sample.enter_context(sample_apps(password_hash, port))
        for i, server in enumerate(servers):
            Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
            label, username, _ = ACCOUNTS[i]
            print(f"{label:16} http://127.0.0.1:{port + i}/  {username}")
        print(f"Temporary password  {password}")
        print(
            "Sample data ready. Type reset and press Enter to restore it. Ctrl+C stops the demo.",
            flush=True,
        )
        Thread(target=read_commands, args=(reset,), daemon=True).start()
        while True:
            reset.wait(4)
            with lock:
                if reset.is_set():
                    reset.clear()
                    sample.close()
                    apps = sample.enter_context(sample_apps(password_hash, port))
                    print("Sample data restored. Refresh all tabs.", flush=True)
                else:
                    apps[0].extensions["identity_lifecycle_service"].directory.work()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Demo stopped.")
