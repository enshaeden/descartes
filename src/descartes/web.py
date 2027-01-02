"""Server-rendered web UI for Descartes."""

from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
from pathlib import Path

from flask import Flask, abort, current_app, flash, g, redirect, render_template, request, session, url_for

from descartes.interfaces.portal import portal, resolve_viewer
from descartes.api import create_api_blueprint, json_error_response
from descartes.bootstrap import build_service
from descartes.cli import CONFIG_DIR_HELP, DB_PATH_HELP, DEFAULT_DB_PATH
from descartes.domain.exceptions import IdentityLifecycleError, NotFoundError
from descartes.infrastructure.operator_auth_loader import load_local_operator_auth_config
from descartes.interfaces.auth import (
    LocalBasicPrincipalResolver,
    PrincipalResolver,
)
from descartes.logging_utils import configure_logging, log_structured
from descartes.runtime import RuntimeRole


def create_app(
    *,
    config_dir: Path | None = None,
    database_path: Path | None = None,
    secret_key: str | None = None,
    principal_resolver: PrincipalResolver | None = None,
) -> Flask:
    """Create the Flask application."""
    configure_logging()
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["SECRET_KEY"] = (
        secret_key
        or os.environ.get("DESCARTES_SECRET_KEY")
        or secrets.token_urlsafe(32)
    )
    app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    project_root = Path(__file__).resolve().parents[2]
    resolved_config_dir = config_dir or project_root / "config"
    resolved_database_path = database_path or DEFAULT_DB_PATH
    service = build_service(
        config_dir=resolved_config_dir,
        database_path=resolved_database_path,
        runtime_role=RuntimeRole.APP,
        schema_mode="require_current",
    )
    app.extensions["identity_lifecycle_service"] = service
    app.extensions["operator_principal_resolver"] = principal_resolver or LocalBasicPrincipalResolver(
        load_local_operator_auth_config(resolved_config_dir)
    )
    app.config["DIRECTORY_IDENTITIES"] = json.loads(os.environ.get("DESCARTES_IDENTITIES", "{}"))
    app.register_blueprint(portal)
    app.register_blueprint(create_api_blueprint())
    logger = logging.getLogger("descartes.web")
    navigation = [
        {
            "label": "Overview",
            "description": "Status and quick paths",
            "endpoint": "overview",
            "endpoints": ("overview",),
        },
        {
            "label": "Users",
            "description": "Lookup and lifecycle work",
            "endpoint": "users_page",
            "endpoints": ("users_page", "user_detail"),
        },
        {
            "label": "Groups",
            "description": "Membership and org structure",
            "endpoint": "groups_page",
            "endpoints": ("groups_page", "group_detail"),
        },
        {
            "label": "Permissions",
            "description": "Access search and edits",
            "endpoint": "permissions_page",
            "endpoints": ("permissions_page",),
        },
        {
            "label": "Compare",
            "description": "Side-by-side investigation",
            "endpoint": "compare_page",
            "endpoints": ("compare_page",),
        },
        {
            "label": "Sync",
            "description": "Provider health and drift",
            "endpoint": "sync_page",
            "endpoints": ("sync_page",),
        },
        {
            "label": "Audit",
            "description": "Evidence and traceability",
            "endpoint": "audit_log",
            "endpoints": ("audit_log",),
        },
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
            "humanize_label": _humanize_identifier,
            "permission_view_label": _permission_view_label,
        }

    def resolve_request_principal(*, requested_actor: str | None, default_actor: str):
        cached = getattr(g, "operator_principal", None)
        if cached is not None:
            return cached
        resolver = app.extensions.get("operator_principal_resolver")
        if resolver is None:
            raise RuntimeError("operator_principal_resolver is not configured.")
        principal = resolver.resolve(
            request=request,
            surface="web.ui",
            requested_actor=requested_actor,
            default_actor=default_actor,
        )
        g.operator_principal = principal
        return principal

    def require_request_role(required_role: str):
        principal = resolve_request_principal(requested_actor=None, default_actor="web.ui")
        if not principal.is_authenticated:
            return _unauthorized_response(
                realm=_principal_realm(),
                is_api=_is_api_request(),
                message="Authentication is required.",
            )
        if required_role not in principal.roles:
            return _forbidden_response(
                is_api=_is_api_request(),
                message=f"Authenticated principal requires the '{required_role}' role.",
            )
        return None

    @app.before_request
    def enforce_operator_auth() -> object | None:
        """Resolve employee identity separately from the existing operator role checks."""
        if request.endpoint == "static" or request.path in {"/healthz", "/api/v1/healthz"}:
            return None
        principal = resolve_request_principal(requested_actor=None, default_actor="web.ui")
        if principal.is_authenticated:
            g.viewer = resolve_viewer(service.directory, principal)
            if g.viewer.user_id:
                g.display_name = service.directory.profile(g.viewer.user_id)["name"]
            if request.blueprint == "portal":
                if "reader" in principal.roles or g.viewer.admin or g.viewer.user_id:
                    return None
                return _forbidden_response(is_api=_is_api_request(), message="No active directory account.")
        required_role = "reader" if request.method in {"GET", "HEAD", "OPTIONS"} else "operator"
        return require_request_role(required_role)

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

    @app.get("/dashboard")
    def overview():
        """Render the operator overview page."""
        users = service.list_users()
        sync_status = service.list_sync_status()
        audit_events = service.show_audit(limit=8)
        active_users = sum(1 for user in users if user["status"] == "active")
        terminated_users = len(users) - active_users
        queued_actions = sum(
            int(item["action_count"])
            for item in sync_status["provider_action_backlog"]
            if item["status"] in {"pending", "processing", "retry_scheduled"}
        )
        connector_health = sync_status["connector_health"]
        return render_template(
            "overview.html",
            page_title="Overview",
            page_subtitle="Start with the highest-signal identity, access, sync, and audit status.",
            metrics={
                "total_users": len(users),
                "active_users": active_users,
                "terminated_users": terminated_users,
                "open_drift_count": sync_status["open_drift_count"],
                "queued_provider_actions": queued_actions,
                "connectors_ok": sum(
                    1 for connector in connector_health if connector["status"] in {"ok", "healthy"}
                ),
                "connectors_attention": sum(
                    1 for connector in connector_health if connector["status"] not in {"ok", "healthy"}
                ),
            },
            sync_status=sync_status,
            audit_events=audit_events,
            audit_summary=_summarize_audit_events(audit_events),
            workflow_links=_overview_workflow_links(sync_status=sync_status),
        )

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
            page_subtitle="Find a user quickly, inspect their current state, and keep creation secondary.",
            results=results,
            role_definitions=service.list_roles(),
            user_statuses=("active", "terminated"),
            provider_filters=sorted(provider.value for provider in service.connectors),
        )

    @app.get("/users/<user_id>")
    def user_detail(user_id: str):
        """Render a detail page for a single user."""
        state = service.get_user_state(user_id)
        applications = service.list_applications()
        break_glass_options = service.list_break_glass_options()
        return render_template(
            "user_detail.html",
            page_title=state["user"]["name"],
            page_subtitle=f"User {user_id} • profile, access, provider state, and advanced control-plane details.",
            state=state,
            role_definitions=service.list_roles(),
            applications=applications,
            break_glass_options=break_glass_options,
            break_glass_catalog=_build_break_glass_catalog(
                options=break_glass_options,
                applications=applications,
            ),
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
            page_subtitle="Search groups first, then manage memberships and org structure without losing context.",
            results=results,
            org_units=service.list_org_units(),
            org_unit_state=org_unit_state,
            provider_filters=sorted(provider.value for provider in service.connectors),
        )

    @app.get("/groups/<group_id>")
    def group_detail(group_id: str):
        """Render a detail page for a canonical group."""
        state = service.get_group_state(group_id)
        return render_template(
            "group_detail.html",
            page_title=state["group"]["name"],
            page_subtitle=f"Group {group_id} • membership operations, projection context, and advanced state.",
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
        applications = service.list_applications()
        break_glass_options = service.list_break_glass_options()
        return render_template(
            "permissions.html",
            page_title="Permissions",
            page_subtitle="Search access first, make durable edits carefully, and keep break-glass distinct and time-bound.",
            results=results,
            users=service.list_users(),
            applications=applications,
            permission_form_catalog=_build_permission_form_catalog(applications),
            break_glass_options=break_glass_options,
            break_glass_catalog=_build_break_glass_catalog(
                options=break_glass_options,
                applications=applications,
            ),
            permission_view_options=_permission_view_options(results["views"]),
            break_glass_max_hours=service.catalog.break_glass_policy.max_duration_hours,
        )

    @app.get("/compare")
    def compare_page():
        """Render entity and access comparisons."""
        mode = request.args.get("mode")
        comparison = None
        compare_modes = _compare_modes()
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
            page_subtitle="Use a structured side-by-side workflow to compare users, groups, roles, provider state, and projection.",
            comparison=comparison,
            mode=mode or "",
            users=service.list_users(),
            groups=service.list_groups()["groups"],
            roles=service.list_roles(),
            providers=sorted(provider.value for provider in service.connectors),
            compare_modes=compare_modes,
            active_compare_mode=next(
                (option for option in compare_modes if option["value"] == (mode or "")),
                None,
            ),
        )

    @app.get("/sync")
    def sync_page():
        """Render provider health, sync state, backlog, and drift."""
        sync_status = service.list_sync_status()
        remediation_actions = [
            action
            for action in sync_status["provider_actions"]
            if action["status"] in {"failed", "retry_scheduled"}
        ]
        open_drift_records = [
            drift
            for drift in sync_status["drift_records"]
            if drift["status"] == "open"
        ]
        return render_template(
            "sync.html",
            page_title="Sync",
            page_subtitle="Run targeted reconciliation, watch connector health, and review backlog and drift without leaving context.",
            sync_status=sync_status,
            providers=sorted(provider.value for provider in service.connectors),
            remediation_actions=remediation_actions,
            open_drift_records=open_drift_records,
        )

    @app.get("/audit")
    def audit_log():
        """Render a page with recent audit events."""
        limit = max(1, min(request.args.get("limit", default=50, type=int), 200))
        audit_events = service.show_audit(
            limit=limit,
            event_type=request.args.get("event_type") or None,
            actor=request.args.get("actor") or None,
            subject_id=request.args.get("subject_id") or None,
        )
        return render_template(
            "audit.html",
            page_title="Audit",
            page_subtitle="Filter append-only evidence, confirm integrity, and pivot back into operator workflows.",
            audit_events=audit_events,
            limit=limit,
            filters={
                "event_type": request.args.get("event_type", ""),
                "actor": request.args.get("actor", ""),
                "subject_id": request.args.get("subject_id", ""),
            },
            audit_status=service.verify_audit(),
            audit_summary=_summarize_audit_events(audit_events),
        )

    @app.post("/users")
    def create_user_route():
        """Create a new user from form input."""
        try:
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            state = service.create_user(
                user_id=request.form.get("user_id", ""),
                name=request.form.get("name", ""),
                email=request.form.get("email") or None,
                department=request.form.get("department", ""),
                role=request.form.get("role", ""),
                manager=request.form.get("manager", ""),
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.update_user_profile(
                user_id=user_id,
                name=request.form.get("name", ""),
                email=request.form.get("email") or None,
                department=request.form.get("department", ""),
                manager=request.form.get("manager", ""),
                role=request.form.get("role", ""),
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            state = service.change_role(
                user_id=user_id,
                new_role=request.form.get("new_role", ""),
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.terminate_user(
                user_id=user_id,
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.reactivate_user(
                user_id=user_id,
                actor=principal.actor,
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
        grant_selection = request.form.get("grant_selection")
        app_id = request.form.get("app_id")
        resource_type = request.form.get("resource_type")
        resource_id = request.form.get("resource_id")
        permission = request.form.get("permission")
        redirect_target = _safe_redirect_target(
            request.form.get("return_to"),
            url_for("user_detail", user_id=user_id) if user_id else url_for("permissions_page"),
        )
        try:
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            selection = _resolve_break_glass_selection(
                grant_selection=grant_selection,
                app_id=app_id,
                resource_type=resource_type,
                resource_id=resource_id,
                permission=permission,
            )
            service.grant_break_glass(
                user_id=user_id,
                app_id=selection["app"],
                duration_hours=int(request.form.get("hours", "0")),
                requested_by=request.form.get("requested_by", ""),
                reason=request.form.get("reason", ""),
                permission=selection["permission"],
                resource_type=selection["resource_type"],
                resource_id=selection["resource_id"],
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            result = service.expire_access(actor=principal.actor)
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            state = service.create_group(
                group_id=request.form.get("group_id", ""),
                name=request.form.get("name", ""),
                description=request.form.get("description") or None,
                org_unit_id=request.form.get("org_unit_id") or None,
                source=request.form.get("source") or None,
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.update_group(
                group_id=group_id,
                name=request.form.get("name", ""),
                description=request.form.get("description") or None,
                org_unit_id=request.form.get("org_unit_id") or None,
                source=request.form.get("source") or None,
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.add_group_member(
                group_id=group_id,
                member_id=request.form.get("member_id", ""),
                member_type=request.form.get("member_type", ""),
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.remove_group_member(
                group_id=group_id,
                member_id=request.form.get("member_id", ""),
                member_type=request.form.get("member_type", ""),
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            state = service.create_org_unit(
                name=request.form.get("name", ""),
                parent_org_unit_id=request.form.get("parent_org_unit_id") or None,
                source=request.form.get("source") or None,
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.update_org_unit(
                org_unit_id=org_unit_id,
                name=request.form.get("name", ""),
                parent_org_unit_id=request.form.get("parent_org_unit_id") or None,
                source=request.form.get("source") or None,
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.add_manual_permission_grant(
                user_id=request.form.get("user_id", ""),
                app_id=request.form.get("app_id", ""),
                permission=request.form.get("permission") or None,
                resource_type=request.form.get("resource_type") or None,
                resource_id=request.form.get("resource_id") or None,
                reason=request.form.get("reason") or None,
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.remove_manual_permission_grant(
                user_id=request.form.get("user_id", ""),
                app_id=request.form.get("app_id", ""),
                permission=request.form.get("permission") or None,
                resource_type=request.form.get("resource_type") or None,
                resource_id=request.form.get("resource_id") or None,
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.sync_provider(
                provider_id=provider,
                direction=direction,
                actor=principal.actor,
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
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.sync_all_providers(actor=principal.actor)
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

    @app.post("/provider-actions/retry")
    def retry_provider_action_route():
        """Queue a failed provider action for another worker attempt."""
        redirect_target = _safe_redirect_target(request.form.get("return_to"), url_for("sync_page"))
        try:
            action_id = int(request.form.get("action_id", "0"))
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.retry_provider_action(
                action_id=action_id,
                actor=principal.actor,
                reason=request.form.get("reason", ""),
            )
        except (IdentityLifecycleError, ValueError) as exc:
            return _handle_domain_error(
                logger=logger,
                action="retry_provider_action_failed",
                message=str(exc),
                redirect_target=redirect_target,
            )

        flash(f"Queued provider action {action_id} for retry.", "success")
        log_structured(logger, "web_provider_action_retry_requested", action_id=action_id)
        return redirect(redirect_target)

    @app.post("/provider-actions/quarantine")
    def quarantine_provider_action_route():
        """Stop retrying a failed provider action until further operator action."""
        redirect_target = _safe_redirect_target(request.form.get("return_to"), url_for("sync_page"))
        try:
            action_id = int(request.form.get("action_id", "0"))
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.quarantine_provider_action(
                action_id=action_id,
                actor=principal.actor,
                reason=request.form.get("reason", ""),
            )
        except (IdentityLifecycleError, ValueError) as exc:
            return _handle_domain_error(
                logger=logger,
                action="quarantine_provider_action_failed",
                message=str(exc),
                redirect_target=redirect_target,
            )

        flash(f"Quarantined provider action {action_id}.", "success")
        log_structured(logger, "web_provider_action_quarantined", action_id=action_id)
        return redirect(redirect_target)

    @app.post("/drift/acknowledge")
    def acknowledge_drift_route():
        """Acknowledge an open drift record with explicit operator intent."""
        redirect_target = _safe_redirect_target(request.form.get("return_to"), url_for("sync_page"))
        try:
            drift_id = request.form.get("drift_id", "")
            principal = resolve_request_principal(
                requested_actor=request.form.get("actor"),
                default_actor="web.ui",
            )
            service.acknowledge_drift(
                drift_id=drift_id,
                actor=principal.actor,
                reason=request.form.get("reason", ""),
            )
        except IdentityLifecycleError as exc:
            return _handle_domain_error(
                logger=logger,
                action="acknowledge_drift_failed",
                message=str(exc),
                redirect_target=redirect_target,
            )

        flash(f"Acknowledged drift record {drift_id}.", "success")
        log_structured(logger, "web_drift_acknowledged", drift_id=drift_id)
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
        description="Server-rendered operator UI and JSON API for Descartes."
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


def _principal_realm() -> str:
    resolver = current_app.extensions.get("operator_principal_resolver")
    config = getattr(resolver, "config", None)
    return getattr(config, "realm", "Descartes")


def _unauthorized_response(*, realm: str, is_api: bool, message: str):
    principal = getattr(g, "operator_principal", None)
    log_structured(
        logging.getLogger("descartes.web"),
        "operator_auth_unauthorized",
        method=request.method,
        path=request.path,
        is_api=is_api,
        auth_source=getattr(principal, "auth_source", "unknown"),
        principal_id=getattr(principal, "principal_id", "anonymous"),
        required_role="reader" if request.method in {"GET", "HEAD", "OPTIONS"} else "operator",
    )
    headers = {"WWW-Authenticate": f'Basic realm="{realm}"'}
    if is_api:
        response, status = json_error_response(status=401, code="unauthorized", message=message)
        response.headers.update(headers)
        return response, status
    response = render_template(
        "error.html",
        page_title="Authentication Required",
        error_title="Authentication Required",
        error_message=message,
    )
    return response, 401, headers


def _forbidden_response(*, is_api: bool, message: str):
    principal = getattr(g, "operator_principal", None)
    log_structured(
        logging.getLogger("descartes.web"),
        "operator_auth_forbidden",
        method=request.method,
        path=request.path,
        is_api=is_api,
        auth_source=getattr(principal, "auth_source", "unknown"),
        principal_id=getattr(principal, "principal_id", "anonymous"),
        principal_roles=list(getattr(principal, "roles", ())),
        required_role="reader" if request.method in {"GET", "HEAD", "OPTIONS"} else "operator",
    )
    if is_api:
        return json_error_response(status=403, code="forbidden", message=message)
    return (
        render_template(
            "error.html",
            page_title="Forbidden",
            error_title="Forbidden",
            error_message=message,
        ),
        403,
    )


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


def _resolve_break_glass_selection(
    *,
    grant_selection: object,
    app_id: object,
    resource_type: object,
    resource_id: object,
    permission: object,
) -> dict[str, str | None]:
    """Support both the legacy encoded selection and staged form fields."""
    if isinstance(grant_selection, str) and grant_selection.strip():
        return _parse_access_selection(grant_selection)
    return _parse_break_glass_fields(
        app_id=app_id,
        resource_type=resource_type,
        resource_id=resource_id,
        permission=permission,
    )


def _parse_break_glass_fields(
    *,
    app_id: object,
    resource_type: object,
    resource_id: object,
    permission: object,
) -> dict[str, str | None]:
    """Parse staged break-glass fields from HTML forms."""
    if not isinstance(app_id, str) or not app_id.strip():
        raise IdentityLifecycleError("Invalid break-glass application selection.")
    if not isinstance(permission, str) or not permission.strip():
        raise IdentityLifecycleError("Invalid break-glass permission selection.")

    normalized_resource_type = resource_type.strip() if isinstance(resource_type, str) else ""
    normalized_resource_id = resource_id.strip() if isinstance(resource_id, str) else ""
    if bool(normalized_resource_type) != bool(normalized_resource_id):
        raise IdentityLifecycleError(
            "Break-glass scoped selections must include both resource type and resource identifier."
        )
    return {
        "app": app_id.strip(),
        "resource_type": normalized_resource_type or None,
        "resource_id": normalized_resource_id or None,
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


def _humanize_identifier(value: object) -> str:
    """Turn snake_case or underscored identifiers into short labels."""
    if not isinstance(value, str) or not value:
        return ""
    return value.replace("_", " ").strip().title()


def _permission_view_label(view: object) -> str:
    """Render a user-facing label for permission search views."""
    labels = {
        "effective_access": "Effective access",
        "direct_grants": "Manual grants",
        "role_derived_access": "Role-derived access",
        "relationship_derived_access": "Relationship-derived access",
        "break_glass_grants": "Break-glass grants",
        "resource_scoped_permissions": "Resource-scoped permissions",
    }
    if isinstance(view, str):
        return labels.get(view, _humanize_identifier(view))
    return ""


def _permission_view_options(views: list[str]) -> list[dict[str, str]]:
    """Return labeled permission-view options for form controls."""
    descriptions = {
        "effective_access": "Deduplicated access after all sources are combined.",
        "direct_grants": "Durable operator-managed grants only.",
        "role_derived_access": "Access granted by the current role baseline.",
        "relationship_derived_access": "Access derived from relationship policy.",
        "break_glass_grants": "Temporary emergency elevation only.",
        "resource_scoped_permissions": "Filter to scoped permissions across users.",
    }
    return [
        {
            "value": view,
            "label": _permission_view_label(view),
            "description": descriptions.get(view, ""),
        }
        for view in views
    ]


def _build_break_glass_catalog(
    *,
    options: list[dict[str, object]],
    applications: list[dict[str, object]],
) -> dict[str, object]:
    """Group allowed break-glass options into an app-first selection model."""
    app_lookup = {app["app_id"]: str(app["display_name"]) for app in applications}
    grouped: dict[str, dict[str, object]] = {}
    for option in options:
        app_id = str(option.get("app", "")).strip()
        permission = str(option.get("permission", "")).strip()
        resource_type = option.get("resource_type")
        resource_id = option.get("resource_id")
        if not app_id or not permission:
            continue
        app_entry = grouped.setdefault(
            app_id,
            {
                "app_id": app_id,
                "display_name": app_lookup.get(app_id, app_id),
                "flat_permissions": [],
                "resource_types": {},
            },
        )
        if isinstance(resource_type, str) and isinstance(resource_id, str):
            resource_type_entry = app_entry["resource_types"].setdefault(
                resource_type,
                {
                    "resource_type": resource_type,
                    "label": _humanize_identifier(resource_type),
                    "resources": {},
                },
            )
            resource_entry = resource_type_entry["resources"].setdefault(
                resource_id,
                {
                    "resource_id": resource_id,
                    "label": resource_id,
                    "permissions": [],
                },
            )
            resource_entry["permissions"].append(permission)
            resource_entry["permissions"] = sorted(set(resource_entry["permissions"]))
            continue
        flat_permissions = list(app_entry["flat_permissions"])
        flat_permissions.append(permission)
        app_entry["flat_permissions"] = sorted(set(flat_permissions))

    applications_payload = []
    for app_id in sorted(grouped):
        app_entry = grouped[app_id]
        resource_type_payload = []
        resource_types = app_entry["resource_types"]
        for resource_type in sorted(resource_types):
            resource_entry = resource_types[resource_type]
            resources_payload = []
            for resource_id in sorted(resource_entry["resources"]):
                resources_payload.append(resource_entry["resources"][resource_id])
            resource_type_payload.append(
                {
                    "resource_type": resource_entry["resource_type"],
                    "label": resource_entry["label"],
                    "resources": resources_payload,
                }
            )
        applications_payload.append(
            {
                "app_id": app_id,
                "display_name": app_entry["display_name"],
                "flat_permissions": app_entry["flat_permissions"],
                "resource_types": resource_type_payload,
            }
        )
    return {
        "applications": applications_payload,
        "default_app": applications_payload[0]["app_id"] if applications_payload else "",
    }


def _build_permission_form_catalog(applications: list[dict[str, object]]) -> dict[str, object]:
    """Group application permissions for the manual-grant form."""
    payload = []
    for app in applications:
        app_id = str(app["app_id"])
        payload.append(
            {
                "app_id": app_id,
                "display_name": str(app["display_name"]),
                "legacy_permissions": list(app["legacy_permissions"]),
                "resource_types": [
                    {
                        "resource_type": resource["resource_type"],
                        "label": _humanize_identifier(resource["resource_type"]),
                        "permissions": list(resource["permissions"]),
                        "resource_id_description": resource["resource_id_description"],
                    }
                    for resource in app["scoped_resources"]
                ],
            }
        )
    return {
        "applications": payload,
        "default_app": payload[0]["app_id"] if payload else "",
    }


def _compare_modes() -> list[dict[str, object]]:
    """Return compare-mode metadata for the UI."""
    return [
        {
            "value": "user_vs_user",
            "label": "User vs user",
            "description": "Compare two canonical users across profile, access, groups, relationships, and drift.",
            "left_label": "Left user",
            "right_label": "Right user",
            "provider_required": False,
        },
        {
            "value": "user_vs_role_baseline",
            "label": "User vs role baseline",
            "description": "Compare one user to the access they should have from a selected role baseline.",
            "left_label": "User",
            "right_label": "Role",
            "provider_required": False,
        },
        {
            "value": "user_vs_provider_linked_state",
            "label": "User vs provider-linked state",
            "description": "Compare canonical user state against the last observed provider-linked snapshot.",
            "left_label": "User",
            "right_label": "Provider snapshot",
            "provider_required": True,
        },
        {
            "value": "group_vs_group",
            "label": "Group vs group",
            "description": "Compare group metadata, memberships, projection relevance, relationships, and drift.",
            "left_label": "Left group",
            "right_label": "Right group",
            "provider_required": False,
        },
        {
            "value": "effective_access_vs_projection",
            "label": "Effective access vs projection",
            "description": "Compare a user’s current effective access to provider projection targets.",
            "left_label": "User",
            "right_label": "Projection target set",
            "provider_required": True,
        },
    ]


def _summarize_audit_events(audit_events: list[dict[str, object]]) -> list[dict[str, object]]:
    """Return a compact recent-audit summary for overview and audit pages."""
    counts: dict[str, int] = {}
    for event in audit_events:
        event_type = str(event.get("event_type", "unknown"))
        counts[event_type] = counts.get(event_type, 0) + 1
    return [
        {"event_type": event_type, "count": counts[event_type]}
        for event_type in sorted(counts, key=lambda item: (-counts[item], item))
    ]


def _overview_workflow_links(*, sync_status: dict[str, object]) -> list[dict[str, str]]:
    """Return quick links for the overview page."""
    drift_count = int(sync_status.get("open_drift_count", 0))
    return [
        {
            "label": "Users",
            "href": url_for("users_page"),
            "description": "Lookup or create canonical users and open the detail console.",
        },
        {
            "label": "Groups",
            "href": url_for("groups_page"),
            "description": "Find groups, edit memberships, and inspect org-unit context.",
        },
        {
            "label": "Permissions",
            "href": url_for("permissions_page"),
            "description": "Search access, manage durable grants, and stage break-glass access.",
        },
        {
            "label": "Compare",
            "href": url_for("compare_page"),
            "description": "Run side-by-side investigations for users, groups, roles, and providers.",
        },
        {
            "label": "Sync",
            "href": url_for("sync_page"),
            "description": f"Review connector health, backlog, and {drift_count} open drift records.",
        },
        {
            "label": "Audit",
            "href": url_for("audit_log"),
            "description": "Trace recent operator actions and verify the audit chain.",
        },
    ]


def _is_api_request() -> bool:
    """Return True when the active request targets the JSON API."""
    return request.path.startswith("/api/")


if __name__ == "__main__":
    raise SystemExit(main())
