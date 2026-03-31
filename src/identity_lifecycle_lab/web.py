"""Server-rendered web UI for the identity lifecycle lab."""

from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for

from identity_lifecycle_lab.bootstrap import build_service
from identity_lifecycle_lab.cli import DEFAULT_DB_PATH
from identity_lifecycle_lab.domain.exceptions import IdentityLifecycleError, NotFoundError
from identity_lifecycle_lab.logging_utils import configure_logging, log_structured


def create_app(
    *,
    config_dir: Path | None = None,
    database_path: Path | None = None,
    secret_key: str | None = None,
) -> Flask:
    """Create the Flask application."""
    configure_logging()
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["SECRET_KEY"] = (
        secret_key
        or os.environ.get("IDENTITY_LIFECYCLE_LAB_SECRET_KEY")
        or secrets.token_urlsafe(32)
    )
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    project_root = Path(__file__).resolve().parents[2]
    resolved_config_dir = config_dir or project_root / "config"
    resolved_database_path = database_path or DEFAULT_DB_PATH
    service = build_service(config_dir=resolved_config_dir, database_path=resolved_database_path)
    app.extensions["identity_lifecycle_service"] = service
    logger = logging.getLogger("identity_lifecycle_lab.web")

    @app.context_processor
    def inject_template_helpers() -> dict[str, object]:
        """Expose template helpers to server-rendered pages."""
        return {
            "csrf_token": _csrf_token,
            "access_label": _format_access_label,
            "encoded_access_value": _encode_access_selection,
        }

    @app.before_request
    def validate_csrf() -> None:
        """Validate CSRF tokens on state-changing requests."""
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            expected = session.get("_csrf_token")
            provided = request.form.get("_csrf_token")
            if not expected or not provided or not secrets.compare_digest(expected, provided):
                log_structured(logger, "csrf_validation_failed", path=request.path)
                abort(400, description="Invalid CSRF token.")

    @app.teardown_appcontext
    def close_store_connection(_exception: BaseException | None) -> None:
        """Release any request-scoped SQLite connection."""
        service.store.close_current_connection()

    @app.get("/")
    def dashboard():
        """Render the main dashboard."""
        users = service.list_users()
        audit_events = service.show_audit(limit=12)
        active_users = sum(1 for user in users if user["status"] == "active")
        terminated_users = len(users) - active_users
        return render_template(
            "dashboard.html",
            page_title="Identity Lifecycle Dashboard",
            users=users,
            role_definitions=service.list_roles(),
            sync_status=service.list_sync_status(),
            break_glass_options=service.list_break_glass_options(),
            break_glass_max_hours=service.catalog.break_glass_policy.max_duration_hours,
            audit_events=audit_events,
            metrics={
                "total_users": len(users),
                "active_users": active_users,
                "terminated_users": terminated_users,
            },
        )

    @app.get("/healthz")
    def healthz():
        """Return a minimal health response."""
        return {"status": "ok"}, 200

    @app.errorhandler(NotFoundError)
    def handle_not_found(exc: NotFoundError):
        """Render a friendly not-found page for missing resources."""
        return (
            render_template(
                "error.html",
                page_title="Not Found",
                error_title="Resource Not Found",
                error_message=str(exc),
            ),
            404,
        )

    @app.errorhandler(400)
    def handle_bad_request(exc):
        """Render invalid request errors without a raw traceback."""
        return (
            render_template(
                "error.html",
                page_title="Bad Request",
                error_title="Request Rejected",
                error_message=getattr(exc, "description", str(exc)),
            ),
            400,
        )

    @app.get("/users/<user_id>")
    def user_detail(user_id: str):
        """Render a detail page for a single user."""
        state = service.get_user_state(user_id)
        return render_template(
            "user_detail.html",
            page_title=f"User {user_id}",
            state=state,
            role_definitions=service.list_roles(),
            break_glass_options=service.list_break_glass_options(),
            break_glass_max_hours=service.catalog.break_glass_policy.max_duration_hours,
        )

    @app.get("/audit")
    def audit_log():
        """Render a page with recent audit events."""
        limit = max(1, min(request.args.get("limit", default=50, type=int), 200))
        return render_template(
            "audit.html",
            page_title="Audit Log",
            audit_events=service.show_audit(limit=limit),
            limit=limit,
            audit_status=service.verify_audit(),
        )

    @app.post("/users")
    def create_user_route():
        """Create a new user from form input."""
        try:
            state = service.create_user(
                user_id=request.form.get("user_id", ""),
                name=request.form.get("name", ""),
                email=request.form.get("email") or None,
                department=request.form.get("department", ""),
                role=request.form.get("role", ""),
                manager=request.form.get("manager", ""),
                actor=request.form.get("actor", "web.ui"),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="create_user_failed",
                message=str(exc),
                redirect_target=url_for("dashboard"),
            )

        flash(f"Created user {state['user']['user_id']} with baseline access.", "success")
        log_structured(logger, "web_user_created", user_id=state["user"]["user_id"])
        return redirect(url_for("user_detail", user_id=state["user"]["user_id"]))

    @app.post("/users/<user_id>/role")
    def change_role_route(user_id: str):
        """Change a user's role."""
        try:
            state = service.change_role(
                user_id=user_id,
                new_role=request.form.get("new_role", ""),
                actor=request.form.get("actor", "web.ui"),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="change_role_failed",
                message=str(exc),
                redirect_target=url_for("user_detail", user_id=user_id),
            )

        flash(f"Updated {user_id} to role {state['user']['role']}.", "success")
        log_structured(logger, "web_role_changed", user_id=user_id, role=state["user"]["role"])
        return redirect(url_for("user_detail", user_id=user_id))

    @app.post("/users/<user_id>/terminate")
    def terminate_user_route(user_id: str):
        """Terminate a user."""
        try:
            service.terminate_user(
                user_id=user_id,
                actor=request.form.get("actor", "web.ui"),
                reason=request.form.get("reason", ""),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="terminate_user_failed",
                message=str(exc),
                redirect_target=url_for("user_detail", user_id=user_id),
            )

        flash(f"Terminated {user_id} and revoked active access.", "success")
        log_structured(logger, "web_user_terminated", user_id=user_id)
        return redirect(url_for("user_detail", user_id=user_id))

    @app.post("/users/<user_id>/reactivate")
    def reactivate_user_route(user_id: str):
        """Reactivate a user."""
        try:
            service.reactivate_user(
                user_id=user_id,
                actor=request.form.get("actor", "web.ui"),
                reason=request.form.get("reason", ""),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="reactivate_user_failed",
                message=str(exc),
                redirect_target=url_for("user_detail", user_id=user_id),
            )

        flash(f"Reactivated {user_id} and reconciled baseline access.", "success")
        log_structured(logger, "web_user_reactivated", user_id=user_id)
        return redirect(url_for("user_detail", user_id=user_id))

    @app.post("/break-glass")
    def grant_break_glass_route():
        """Grant break-glass access."""
        user_id = request.form.get("user_id", "")
        try:
            selection = _parse_access_selection(request.form.get("grant_selection", ""))
            service.grant_break_glass(
                user_id=user_id,
                app_id=selection["app"],
                duration_hours=int(request.form.get("hours", "0")),
                requested_by=request.form.get("requested_by", ""),
                reason=request.form.get("reason", ""),
                permission=selection["permission"],
                resource_type=selection["resource_type"],
                resource_id=selection["resource_id"],
                actor=request.form.get("actor", "web.ui"),
            )
        except (IdentityLifecycleError, ValueError) as exc:
            return _handle_domain_error(
                logger=logger,
                action="break_glass_failed",
                message=str(exc),
                redirect_target=url_for("user_detail", user_id=user_id) if user_id else url_for("dashboard"),
            )

        flash(f"Granted temporary emergency access to {user_id}.", "success")
        log_structured(logger, "web_break_glass_granted", user_id=user_id)
        return redirect(url_for("user_detail", user_id=user_id))

    @app.post("/expire-access")
    def expire_access_route():
        """Process expired break-glass grants."""
        try:
            result = service.expire_access(actor=request.form.get("actor", "web.ui"))
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="expire_access_failed",
                message=str(exc),
                redirect_target=url_for("dashboard"),
            )

        flash(f"Expired {result['expired_count']} break-glass grants.", "success")
        log_structured(logger, "web_expire_access", expired_count=result["expired_count"])
        return redirect(url_for("dashboard"))

    @app.post("/sync/provider")
    def sync_provider_route():
        """Run provider sync from the dashboard."""
        provider = request.form.get("provider", "")
        direction = request.form.get("direction", "both")
        try:
            service.sync_provider(
                provider_id=provider,
                direction=direction,
                actor=request.form.get("actor", "web.ui"),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="sync_provider_failed",
                message=str(exc),
                redirect_target=url_for("dashboard"),
            )

        flash(f"Ran {direction} sync for {provider}.", "success")
        log_structured(logger, "web_sync_provider", provider=provider, direction=direction)
        return redirect(url_for("dashboard"))

    @app.post("/sync/all")
    def sync_all_route():
        """Run sync for all providers."""
        try:
            service.sync_all_providers(actor=request.form.get("actor", "web.ui"))
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="sync_all_failed",
                message=str(exc),
                redirect_target=url_for("dashboard"),
            )

        flash("Ran sync for all providers.", "success")
        log_structured(logger, "web_sync_all_providers")
        return redirect(url_for("dashboard"))

    return app


def main(argv: list[str] | None = None) -> int:
    """Run the local web server."""
    parser = argparse.ArgumentParser(description="Web UI for the identity lifecycle lab.")
    parser.add_argument("--db-path", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--config-dir", type=Path, default=None)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--secret-key", default=None)
    args = parser.parse_args(argv)

    app = create_app(
        config_dir=args.config_dir,
        database_path=args.db_path,
        secret_key=args.secret_key,
    )
    app.run(host=args.host, port=args.port, debug=args.debug)
    return 0


def _handle_domain_error(*, logger: logging.Logger, action: str, message: str, redirect_target: str):
    """Log and redirect after a recoverable form error."""
    flash(message, "error")
    log_structured(logger, action, error=message)
    return redirect(redirect_target)


def _csrf_token() -> str:
    """Return a stable per-session CSRF token."""
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _encode_access_selection(access: dict[str, object]) -> str:
    """Serialize a break-glass option for HTML form transport."""
    return json.dumps(
        {
            "app": access.get("app"),
            "resource_type": access.get("resource_type"),
            "resource_id": access.get("resource_id"),
            "permission": access.get("permission"),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _parse_access_selection(value: str) -> dict[str, str | None]:
    """Parse the combined break-glass selection payload."""
    try:
        payload = json.loads(value)
    except json.JSONDecodeError as exc:
        raise IdentityLifecycleError("Invalid break-glass permission selection.") from exc
    if not isinstance(payload, dict):
        raise IdentityLifecycleError("Invalid break-glass permission selection.")

    app_id = payload.get("app")
    permission = payload.get("permission")
    resource_type = payload.get("resource_type")
    resource_id = payload.get("resource_id")
    if not isinstance(app_id, str) or not app_id.strip():
        raise IdentityLifecycleError("Invalid break-glass application selection.")
    if not isinstance(permission, str) or not permission.strip():
        raise IdentityLifecycleError("Invalid break-glass permission selection.")
    if resource_type is not None and (not isinstance(resource_type, str) or not resource_type.strip()):
        raise IdentityLifecycleError("Invalid break-glass resource type selection.")
    if resource_id is not None and (not isinstance(resource_id, str) or not resource_id.strip()):
        raise IdentityLifecycleError("Invalid break-glass resource identifier selection.")
    if (resource_type is None) != (resource_id is None):
        raise IdentityLifecycleError("Break-glass scoped selections must include both resource type and resource identifier.")

    return {
        "app": app_id.strip(),
        "resource_type": resource_type.strip() if isinstance(resource_type, str) else None,
        "resource_id": resource_id.strip() if isinstance(resource_id, str) else None,
        "permission": permission.strip(),
    }


def _format_access_label(access: dict[str, object]) -> str:
    """Render a user-facing label for a permission grant."""
    app_id = str(access.get("app", ""))
    permission = str(access.get("permission", ""))
    resource_type = access.get("resource_type")
    resource_id = access.get("resource_id")
    if app_id == "github" and resource_type == "repository" and isinstance(resource_id, str):
        return f"GitHub repository {resource_id} ({permission})"
    if app_id == "jira" and resource_type == "project" and isinstance(resource_id, str):
        return f"Jira project {resource_id} ({permission})"
    if app_id == "okta" and resource_type == "application" and isinstance(resource_id, str):
        return f"Okta application {resource_id} ({permission})"
    if isinstance(resource_type, str) and isinstance(resource_id, str):
        return f"{app_id} {resource_type} {resource_id} ({permission})"
    return f"{app_id}:{permission}"


if __name__ == "__main__":
    raise SystemExit(main())
