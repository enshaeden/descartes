"""Server-rendered web UI for the identity lifecycle lab."""

from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for

from identity_lifecycle_lab.api import create_api_blueprint, json_error_response
from identity_lifecycle_lab.bootstrap import build_service
from identity_lifecycle_lab.cli import CONFIG_DIR_HELP, DB_PATH_HELP, DEFAULT_DB_PATH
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
    app.register_blueprint(create_api_blueprint())
    logger = logging.getLogger("identity_lifecycle_lab.web")
    navigation = [
        {"label": "Overview", "endpoint": "overview", "endpoints": ("overview",)},
        {"label": "Users", "endpoint": "users_page", "endpoints": ("users_page", "user_detail")},
        {"label": "Groups", "endpoint": "groups_page", "endpoints": ("groups_page", "group_detail")},
        {"label": "Permissions", "endpoint": "permissions_page", "endpoints": ("permissions_page",)},
        {"label": "Compare", "endpoint": "compare_page", "endpoints": ("compare_page",)},
        {"label": "Sync", "endpoint": "sync_page", "endpoints": ("sync_page",)},
        {"label": "Audit", "endpoint": "audit_log", "endpoints": ("audit_log",)},
    ]

    @app.context_processor
    def inject_template_helpers() -> dict[str, object]:
        """Expose template helpers to server-rendered pages."""
        return {
            "csrf_token": _csrf_token,
            "access_label": _format_access_label,
            "encoded_access_value": _encode_access_selection,
            "page_url": _current_page_url,
            "pagination_sizes": (10, 25, 50, 100),
            "sidebar_navigation": navigation,
        }

    @app.before_request
    def validate_csrf() -> None:
        """Validate CSRF tokens on state-changing requests."""
        if _is_api_request():
            return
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

    @app.get("/healthz")
    def healthz():
        """Return a minimal health response."""
        return {"status": "ok"}, 200

    @app.errorhandler(NotFoundError)
    def handle_not_found(exc: NotFoundError):
        """Render a friendly not-found page for missing resources."""
        if _is_api_request():
            return json_error_response(status=404, code="not_found", message=str(exc))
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
        if _is_api_request():
            return json_error_response(
                status=400,
                code="bad_request",
                message=getattr(exc, "description", str(exc)),
            )
        return (
            render_template(
                "error.html",
                page_title="Bad Request",
                error_title="Request Rejected",
                error_message=getattr(exc, "description", str(exc)),
            ),
            400,
        )

    @app.errorhandler(404)
    def handle_route_not_found(exc):
        """Render a friendly 404 page or JSON error for unknown routes."""
        if _is_api_request():
            return json_error_response(
                status=404,
                code="not_found",
                message=getattr(exc, "description", "The requested resource was not found."),
            )
        return (
            render_template(
                "error.html",
                page_title="Not Found",
                error_title="Resource Not Found",
                error_message=getattr(exc, "description", str(exc)),
            ),
            404,
        )

    @app.errorhandler(405)
    def handle_method_not_allowed(exc):
        """Return JSON for API method errors without affecting HTML flows."""
        if _is_api_request():
            return json_error_response(
                status=405,
                code="method_not_allowed",
                message=getattr(exc, "description", str(exc)),
            )
        return (
            render_template(
                "error.html",
                page_title="Method Not Allowed",
                error_title="Method Not Allowed",
                error_message=getattr(exc, "description", str(exc)),
            ),
            405,
        )

    @app.get("/")
    def overview():
        """Render the operator overview page."""
        users = service.list_users()
        sync_status = service.list_sync_status()
        active_users = sum(1 for user in users if user["status"] == "active")
        terminated_users = len(users) - active_users
        queued_actions = sum(
            int(item["action_count"])
            for item in sync_status["provider_action_backlog"]
            if item["status"] in {"pending", "processing", "retry_scheduled"}
        )
        return render_template(
            "overview.html",
            page_title="Overview",
            page_subtitle="High-signal status for operator workflows.",
            metrics={
                "total_users": len(users),
                "active_users": active_users,
                "terminated_users": terminated_users,
                "open_drift_count": sync_status["open_drift_count"],
                "queued_provider_actions": queued_actions,
            },
            sync_status=sync_status,
            audit_events=service.show_audit(limit=8),
        )

    @app.get("/dashboard")
    def dashboard_redirect():
        """Preserve the legacy dashboard URL."""
        return redirect(url_for("overview"))

    @app.get("/users")
    def users_page():
        """Render the user lookup and create page."""
        results = service.search_users(
            user_id=request.args.get("user_id"),
            name=request.args.get("name"),
            email=request.args.get("email"),
            role=request.args.get("role"),
            status=request.args.get("status"),
            department=request.args.get("department"),
            manager=request.args.get("manager"),
            linked_provider=request.args.get("linked_provider"),
            page=request.args.get("page", default=1, type=int),
            per_page=request.args.get("per_page", default=25, type=int),
        )
        return render_template(
            "users.html",
            page_title="Users",
            page_subtitle="Lookup, investigate, and create canonical user records.",
            results=results,
            role_definitions=service.list_roles(),
        )

    @app.get("/users/<user_id>")
    def user_detail(user_id: str):
        """Render a detail page for a single user."""
        state = service.get_user_state(user_id)
        return render_template(
            "user_detail.html",
            page_title=f"User {user_id}",
            page_subtitle="Profile, access, linked identities, provider state, and lifecycle controls.",
            state=state,
            role_definitions=service.list_roles(),
            break_glass_options=service.list_break_glass_options(),
            break_glass_max_hours=service.catalog.break_glass_policy.max_duration_hours,
        )

    @app.get("/groups")
    def groups_page():
        """Render the group lookup and create page."""
        edit_org_unit = request.args.get("edit_org_unit")
        org_unit_state = None
        if edit_org_unit:
            try:
                org_unit_state = service.get_org_unit_state(edit_org_unit)
            except IdentityLifecycleError as exc:
                flash(str(exc), "error")
        results = service.list_groups(
            group_id=request.args.get("group_id"),
            name=request.args.get("name"),
            provider=request.args.get("provider"),
            source=request.args.get("source"),
            org_unit=request.args.get("org_unit"),
            page=request.args.get("page", default=1, type=int),
            per_page=request.args.get("per_page", default=25, type=int),
        )
        return render_template(
            "groups.html",
            page_title="Groups",
            page_subtitle="Operate canonical groups and inspect provider-mapped groups.",
            results=results,
            org_units=service.list_org_units(),
            org_unit_state=org_unit_state,
        )

    @app.get("/groups/<group_id>")
    def group_detail(group_id: str):
        """Render a detail page for a canonical group."""
        state = service.get_group_state(group_id)
        return render_template(
            "group_detail.html",
            page_title=f"Group {group_id}",
            page_subtitle="Metadata, direct members, nested groups, mappings, projection, and drift.",
            state=state,
            org_units=service.list_org_units(),
            users=service.search_users()["users"],
            groups=[group for group in service.list_groups()["groups"] if group["group_id"] != group_id],
        )

    @app.get("/permissions")
    def permissions_page():
        """Render the permission search and edit page."""
        results = service.search_permissions(
            view=request.args.get("view", "effective_access"),
            principal=request.args.get("principal"),
            app=request.args.get("app"),
            resource_type=request.args.get("resource_type"),
            resource_id=request.args.get("resource_id"),
            permission=request.args.get("permission"),
            source=request.args.get("source"),
            page=request.args.get("page", default=1, type=int),
            per_page=request.args.get("per_page", default=25, type=int),
        )
        return render_template(
            "permissions.html",
            page_title="Permissions",
            page_subtitle="Search effective and source-specific access, manage durable manual grants, and keep break-glass separate.",
            results=results,
            users=service.list_users(),
            applications=service.list_applications(),
            break_glass_options=service.list_break_glass_options(),
            break_glass_max_hours=service.catalog.break_glass_policy.max_duration_hours,
        )

    @app.get("/compare")
    def compare_page():
        """Render entity and access comparisons."""
        mode = request.args.get("mode")
        comparison = None
        if mode:
            try:
                comparison = service.compare_entities(
                    mode=mode,
                    left_id=request.args.get("left_id"),
                    right_id=request.args.get("right_id"),
                    provider=request.args.get("provider"),
                )
            except IdentityLifecycleError as exc:
                flash(str(exc), "error")
        return render_template(
            "compare.html",
            page_title="Compare",
            page_subtitle="Diff users, role baselines, provider-linked state, groups, and projected access.",
            comparison=comparison,
            mode=mode or "",
            users=service.list_users(),
            groups=service.list_groups()["groups"],
            roles=service.list_roles(),
            providers=sorted(provider.value for provider in service.connectors),
        )

    @app.get("/sync")
    def sync_page():
        """Render provider health, sync state, backlog, and drift."""
        sync_status = service.list_sync_status()
        return render_template(
            "sync.html",
            page_title="Sync",
            page_subtitle="Run provider reconciliation and inspect connector health, drift, and queued actions.",
            sync_status=sync_status,
            providers=sorted(provider.value for provider in service.connectors),
        )

    @app.get("/audit")
    def audit_log():
        """Render a page with recent audit events."""
        limit = max(1, min(request.args.get("limit", default=50, type=int), 200))
        return render_template(
            "audit.html",
            page_title="Audit",
            page_subtitle="Search append-only evidence and verify hash-chain integrity.",
            audit_events=service.show_audit(
                limit=limit,
                event_type=request.args.get("event_type") or None,
                actor=request.args.get("actor") or None,
                subject_id=request.args.get("subject_id") or None,
            ),
            limit=limit,
            filters={
                "event_type": request.args.get("event_type", ""),
                "actor": request.args.get("actor", ""),
                "subject_id": request.args.get("subject_id", ""),
            },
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
                redirect_target=url_for("users_page"),
            )

        flash(f"Created user {state['user']['user_id']} with baseline access.", "success")
        log_structured(logger, "web_user_created", user_id=state["user"]["user_id"])
        return redirect(url_for("user_detail", user_id=state["user"]["user_id"]))

    @app.post("/users/<user_id>/edit")
    def update_user_route(user_id: str):
        """Update canonical user profile fields from the operator console."""
        try:
            service.update_user_profile(
                user_id=user_id,
                name=request.form.get("name", ""),
                email=request.form.get("email") or None,
                department=request.form.get("department", ""),
                manager=request.form.get("manager", ""),
                role=request.form.get("role", ""),
                actor=request.form.get("actor", "web.ui"),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="update_user_failed",
                message=str(exc),
                redirect_target=url_for("user_detail", user_id=user_id),
            )

        flash(f"Updated profile for {user_id}.", "success")
        log_structured(logger, "web_user_updated", user_id=user_id)
        return redirect(url_for("user_detail", user_id=user_id))

    @app.post("/users/<user_id>/role")
    def change_role_route(user_id: str):
        """Preserve the legacy dedicated role change flow."""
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
        redirect_target = _safe_redirect_target(
            request.form.get("return_to"),
            url_for("user_detail", user_id=user_id) if user_id else url_for("permissions_page"),
        )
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
                redirect_target=redirect_target,
            )

        flash(f"Granted temporary emergency access to {user_id}.", "success")
        log_structured(logger, "web_break_glass_granted", user_id=user_id)
        return redirect(redirect_target)

    @app.post("/expire-access")
    def expire_access_route():
        """Process expired break-glass grants."""
        redirect_target = _safe_redirect_target(request.form.get("return_to"), url_for("sync_page"))
        try:
            result = service.expire_access(actor=request.form.get("actor", "web.ui"))
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="expire_access_failed",
                message=str(exc),
                redirect_target=redirect_target,
            )

        flash(f"Expired {result['expired_count']} break-glass grants.", "success")
        log_structured(logger, "web_expire_access", expired_count=result["expired_count"])
        return redirect(redirect_target)

    @app.post("/groups")
    def create_group_route():
        """Create a canonical group."""
        try:
            state = service.create_group(
                group_id=request.form.get("group_id", ""),
                name=request.form.get("name", ""),
                description=request.form.get("description") or None,
                org_unit_id=request.form.get("org_unit_id") or None,
                source=request.form.get("source") or None,
                actor=request.form.get("actor", "web.ui"),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="create_group_failed",
                message=str(exc),
                redirect_target=url_for("groups_page"),
            )

        flash(f"Created group {state['group']['group_id']}.", "success")
        return redirect(url_for("group_detail", group_id=state["group"]["group_id"]))

    @app.post("/groups/<group_id>/edit")
    def update_group_route(group_id: str):
        """Update canonical group metadata."""
        try:
            service.update_group(
                group_id=group_id,
                name=request.form.get("name", ""),
                description=request.form.get("description") or None,
                org_unit_id=request.form.get("org_unit_id") or None,
                source=request.form.get("source") or None,
                actor=request.form.get("actor", "web.ui"),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="update_group_failed",
                message=str(exc),
                redirect_target=url_for("group_detail", group_id=group_id),
            )

        flash(f"Updated group {group_id}.", "success")
        return redirect(url_for("group_detail", group_id=group_id))

    @app.post("/groups/<group_id>/members")
    def add_group_member_route(group_id: str):
        """Add a direct member to a group."""
        try:
            service.add_group_member(
                group_id=group_id,
                member_id=request.form.get("member_id", ""),
                member_type=request.form.get("member_type", ""),
                actor=request.form.get("actor", "web.ui"),
            )
        except (IdentityLifecycleError, ValueError) as exc:
            return _handle_domain_error(
                logger=logger,
                action="add_group_member_failed",
                message=str(exc),
                redirect_target=url_for("group_detail", group_id=group_id),
            )

        flash(f"Added member to group {group_id}.", "success")
        return redirect(url_for("group_detail", group_id=group_id))

    @app.post("/groups/<group_id>/members/remove")
    def remove_group_member_route(group_id: str):
        """Remove a manual direct member from a group."""
        try:
            service.remove_group_member(
                group_id=group_id,
                member_id=request.form.get("member_id", ""),
                member_type=request.form.get("member_type", ""),
                actor=request.form.get("actor", "web.ui"),
            )
        except (IdentityLifecycleError, ValueError) as exc:
            return _handle_domain_error(
                logger=logger,
                action="remove_group_member_failed",
                message=str(exc),
                redirect_target=url_for("group_detail", group_id=group_id),
            )

        flash(f"Removed manual member from group {group_id}.", "success")
        return redirect(url_for("group_detail", group_id=group_id))

    @app.post("/org-units")
    def create_org_unit_route():
        """Create a canonical org unit."""
        try:
            state = service.create_org_unit(
                name=request.form.get("name", ""),
                parent_org_unit_id=request.form.get("parent_org_unit_id") or None,
                source=request.form.get("source") or None,
                actor=request.form.get("actor", "web.ui"),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="create_org_unit_failed",
                message=str(exc),
                redirect_target=url_for("groups_page"),
            )

        flash(f"Created org unit {state['org_unit']['org_unit_id']}.", "success")
        return redirect(url_for("groups_page", edit_org_unit=state["org_unit"]["org_unit_id"]))

    @app.post("/org-units/<org_unit_id>/edit")
    def update_org_unit_route(org_unit_id: str):
        """Update a canonical org unit."""
        try:
            service.update_org_unit(
                org_unit_id=org_unit_id,
                name=request.form.get("name", ""),
                parent_org_unit_id=request.form.get("parent_org_unit_id") or None,
                source=request.form.get("source") or None,
                actor=request.form.get("actor", "web.ui"),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="update_org_unit_failed",
                message=str(exc),
                redirect_target=url_for("groups_page", edit_org_unit=org_unit_id),
            )

        flash(f"Updated org unit {org_unit_id}.", "success")
        return redirect(url_for("groups_page", edit_org_unit=org_unit_id))

    @app.post("/permissions/manual-grants")
    def add_manual_permission_grant_route():
        """Add a durable manual permission grant."""
        redirect_target = _safe_redirect_target(request.form.get("return_to"), url_for("permissions_page"))
        try:
            service.add_manual_permission_grant(
                user_id=request.form.get("user_id", ""),
                app_id=request.form.get("app_id", ""),
                permission=request.form.get("permission") or None,
                resource_type=request.form.get("resource_type") or None,
                resource_id=request.form.get("resource_id") or None,
                reason=request.form.get("reason") or None,
                actor=request.form.get("actor", "web.ui"),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="add_manual_permission_grant_failed",
                message=str(exc),
                redirect_target=redirect_target,
            )

        flash("Added manual permission grant.", "success")
        return redirect(redirect_target)

    @app.post("/permissions/manual-grants/remove")
    def remove_manual_permission_grant_route():
        """Remove a durable manual permission grant."""
        redirect_target = _safe_redirect_target(request.form.get("return_to"), url_for("permissions_page"))
        try:
            service.remove_manual_permission_grant(
                user_id=request.form.get("user_id", ""),
                app_id=request.form.get("app_id", ""),
                permission=request.form.get("permission") or None,
                resource_type=request.form.get("resource_type") or None,
                resource_id=request.form.get("resource_id") or None,
                actor=request.form.get("actor", "web.ui"),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="remove_manual_permission_grant_failed",
                message=str(exc),
                redirect_target=redirect_target,
            )

        flash("Removed manual permission grant.", "success")
        return redirect(redirect_target)

    @app.post("/sync/provider")
    def sync_provider_route():
        """Run provider sync from the sync page."""
        redirect_target = _safe_redirect_target(request.form.get("return_to"), url_for("sync_page"))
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
                redirect_target=redirect_target,
            )

        flash(f"Ran {direction} sync for {provider}.", "success")
        log_structured(logger, "web_sync_provider", provider=provider, direction=direction)
        return redirect(redirect_target)

    @app.post("/sync/all")
    def sync_all_route():
        """Run sync for all providers."""
        redirect_target = _safe_redirect_target(request.form.get("return_to"), url_for("sync_page"))
        try:
            service.sync_all_providers(actor=request.form.get("actor", "web.ui"))
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="sync_all_failed",
                message=str(exc),
                redirect_target=redirect_target,
            )

        flash("Ran sync for all providers.", "success")
        log_structured(logger, "web_sync_all_providers")
        return redirect(redirect_target)

    return app


def main(argv: list[str] | None = None) -> int:
    """Run the local web server."""
    parser = build_parser()
    args = parser.parse_args(argv)

    app = create_app(
        config_dir=args.config_dir,
        database_path=args.db_path,
        secret_key=args.secret_key,
    )
    app.run(host=args.host, port=args.port, debug=args.debug)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the web entry-point parser."""
    parser = argparse.ArgumentParser(
        description="Server-rendered operator UI and JSON API for the identity lifecycle lab."
    )
    parser.add_argument("--db-path", type=Path, default=DEFAULT_DB_PATH, help=DB_PATH_HELP)
    parser.add_argument("--config-dir", type=Path, default=None, help=CONFIG_DIR_HELP)
    parser.add_argument("--host", default="127.0.0.1", help="Host interface to bind the Flask server.")
    parser.add_argument("--port", type=int, default=8000, help="TCP port for the Flask server.")
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable Flask debug mode for local development.",
    )
    parser.add_argument(
        "--secret-key",
        default=None,
        help="Explicit Flask secret key. Defaults to the environment variable or a generated key.",
    )
    return parser


def _handle_domain_error(*, logger: logging.Logger, action: str, message: str, redirect_target: str):
    """Log and redirect after a recoverable form error."""
    flash(message, "error")
    log_structured(logger, action, error=message)
    return redirect(redirect_target)


def _safe_redirect_target(value: str | None, default: str) -> str:
    """Allow only local in-app redirect targets supplied by forms."""
    if isinstance(value, str) and value.startswith("/") and not value.startswith("//"):
        return value
    return default


def _current_page_url(endpoint: str | None = None, **updates: object) -> str:
    """Return the current page URL with merged query-string updates."""
    target_endpoint = endpoint or request.endpoint
    query_args = request.args.to_dict(flat=True)
    for key, value in updates.items():
        if value in {None, ""}:
            query_args.pop(key, None)
        else:
            query_args[key] = value
    return url_for(target_endpoint, **(request.view_args or {}), **query_args)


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


def _is_api_request() -> bool:
    """Return True when the active request targets the JSON API."""
    return request.path.startswith("/api/")


if __name__ == "__main__":
    raise SystemExit(main())
