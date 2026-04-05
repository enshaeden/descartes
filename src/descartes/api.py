"""Versioned JSON REST API layered on top of the application service."""

from __future__ import annotations

import logging
from http import HTTPStatus

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import BadRequest, HTTPException

from descartes.domain.exceptions import (
    DomainValidationError,
    IdentityLifecycleError,
    NotFoundError,
)


def create_api_blueprint() -> Blueprint:
    """Create the versioned JSON API blueprint."""
    api = Blueprint("api_v1", __name__, url_prefix="/api/v1")
    logger = logging.getLogger("descartes.api")

    @api.errorhandler(NotFoundError)
    def handle_not_found(exc: NotFoundError):
        return json_error_response(
            status=404,
            code="not_found",
            message=str(exc),
        )

    @api.errorhandler(DomainValidationError)
    def handle_domain_validation(exc: DomainValidationError):
        return json_error_response(
            status=400,
            code="validation_error",
            message=str(exc),
        )

    @api.errorhandler(IdentityLifecycleError)
    def handle_identity_error(exc: IdentityLifecycleError):
        return json_error_response(
            status=409,
            code="identity_lifecycle_error",
            message=str(exc),
        )

    @api.errorhandler(HTTPException)
    def handle_http_exception(exc: HTTPException):
        message = exc.description if isinstance(exc.description, str) else HTTPStatus(exc.code or 500).phrase
        return json_error_response(
            status=exc.code or 500,
            code=_http_error_code(exc),
            message=message,
        )

    @api.errorhandler(Exception)
    def handle_unexpected_error(exc: Exception):
        logger.exception("unexpected_api_error", exc_info=exc)
        return json_error_response(
            status=500,
            code="internal_error",
            message="Unexpected server error.",
        )

    @api.get("/healthz")
    def healthz():
        return {"status": "ok", "version": "v1"}, 200

    @api.get("/users")
    def list_users():
        results = _service().search_users(
            user_id=_query_string("user_id"),
            name=_query_string("name"),
            email=_query_string("email"),
            role=_query_string("role"),
            status=_query_string("status"),
            department=_query_string("department"),
            manager=_query_string("manager"),
            linked_provider=_query_string("linked_provider"),
            page=_query_int("page"),
            per_page=_query_int("per_page"),
        )
        return _collection_response(results, "users"), 200

    @api.post("/users")
    def create_user():
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        state = _service().create_user(
            user_id=_required_string(payload, "user_id"),
            name=_required_string(payload, "name"),
            email=_string_field(payload, "email", allow_null=True, default=None),
            department=_required_string(payload, "department"),
            role=_required_string(payload, "role"),
            manager=_required_string(payload, "manager"),
            actor=principal.actor,
        )
        return state, 201

    @api.get("/users/<user_id>")
    def get_user(user_id: str):
        return _service().get_user_state(user_id), 200

    @api.patch("/users/<user_id>")
    def patch_user(user_id: str):
        payload = _json_object()
        if not any(field in payload for field in ("name", "email", "department", "manager", "role")):
            raise BadRequest("At least one mutable user field is required.")
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        kwargs: dict[str, object] = {
            "user_id": user_id,
            "actor": principal.actor,
        }
        for field_name, allow_null in (
            ("name", False),
            ("email", True),
            ("department", False),
            ("manager", False),
            ("role", False),
        ):
            if field_name in payload:
                kwargs[field_name] = _string_field(payload, field_name, allow_null=allow_null, default=None)
        state = _service().patch_user_profile(**kwargs)
        return state, 200

    @api.post("/users/<user_id>/role")
    def change_role(user_id: str):
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        state = _service().change_role(
            user_id=user_id,
            new_role=_required_string(payload, "new_role"),
            actor=principal.actor,
        )
        return state, 200

    @api.post("/users/<user_id>/terminate")
    def terminate_user(user_id: str):
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        state = _service().terminate_user(
            user_id=user_id,
            reason=_required_string(payload, "reason"),
            actor=principal.actor,
        )
        return state, 200

    @api.post("/users/<user_id>/reactivate")
    def reactivate_user(user_id: str):
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        state = _service().reactivate_user(
            user_id=user_id,
            reason=_required_string(payload, "reason"),
            actor=principal.actor,
        )
        return state, 200

    @api.get("/groups")
    def list_groups():
        results = _service().list_groups(
            group_id=_query_string("group_id"),
            name=_query_string("name"),
            provider=_query_string("provider"),
            source=_query_string("source"),
            org_unit=_query_string("org_unit"),
            page=_query_int("page"),
            per_page=_query_int("per_page"),
        )
        return _collection_response(results, "groups"), 200

    @api.post("/groups")
    def create_group():
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        state = _service().create_group(
            group_id=_required_string(payload, "group_id"),
            name=_required_string(payload, "name"),
            description=_string_field(payload, "description", allow_null=True, default=None),
            org_unit_id=_string_field(payload, "org_unit_id", allow_null=True, default=None),
            source=_string_field(payload, "source", default=None),
            actor=principal.actor,
        )
        return state, 201

    @api.get("/groups/<group_id>")
    def get_group(group_id: str):
        return _service().get_group_state(group_id), 200

    @api.patch("/groups/<group_id>")
    def patch_group(group_id: str):
        payload = _json_object()
        if not any(field in payload for field in ("name", "description", "org_unit_id", "source")):
            raise BadRequest("At least one mutable group field is required.")
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        kwargs: dict[str, object] = {
            "group_id": group_id,
            "actor": principal.actor,
        }
        for field_name, allow_null in (
            ("name", False),
            ("description", True),
            ("org_unit_id", True),
            ("source", False),
        ):
            if field_name in payload:
                kwargs[field_name] = _string_field(payload, field_name, allow_null=allow_null, default=None)
        state = _service().patch_group(**kwargs)
        return state, 200

    @api.post("/groups/<group_id>/members")
    def add_group_member(group_id: str):
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        state = _service().add_group_member(
            group_id=group_id,
            member_id=_required_string(payload, "member_id"),
            member_type=_required_string(payload, "member_type"),
            actor=principal.actor,
        )
        return state, 200

    @api.delete("/groups/<group_id>/members")
    def remove_group_member(group_id: str):
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        state = _service().remove_group_member(
            group_id=group_id,
            member_id=_required_string(payload, "member_id"),
            member_type=_required_string(payload, "member_type"),
            actor=principal.actor,
        )
        return state, 200

    @api.get("/permissions")
    def list_permissions():
        results = _service().search_permissions(
            view=_query_string("view") or "effective_access",
            principal=_query_string("principal"),
            app=_query_string("app"),
            resource_type=_query_string("resource_type"),
            resource_id=_query_string("resource_id"),
            permission=_query_string("permission"),
            source=_query_string("source"),
            page=_query_int("page"),
            per_page=_query_int("per_page"),
        )
        return _collection_response(results, "permissions"), 200

    @api.post("/permissions/grants")
    def add_manual_permission_grant():
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        state = _service().add_manual_permission_grant(
            user_id=_required_string(payload, "user_id"),
            app_id=_required_string(payload, "app_id"),
            permission=_required_string(payload, "permission"),
            resource_type=_string_field(payload, "resource_type", allow_null=True, default=None),
            resource_id=_string_field(payload, "resource_id", allow_null=True, default=None),
            reason=_string_field(payload, "reason", allow_null=True, default=None),
            actor=principal.actor,
        )
        return state, 200

    @api.delete("/permissions/grants")
    def remove_manual_permission_grant():
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        state = _service().remove_manual_permission_grant(
            user_id=_required_string(payload, "user_id"),
            app_id=_required_string(payload, "app_id"),
            permission=_required_string(payload, "permission"),
            resource_type=_string_field(payload, "resource_type", allow_null=True, default=None),
            resource_id=_string_field(payload, "resource_id", allow_null=True, default=None),
            actor=principal.actor,
        )
        return state, 200

    @api.get("/resources")
    def list_resources():
        results = _service().search_resources(
            app=_query_string("app"),
            resource_type=_query_string("resource_type"),
            resource_id=_query_string("resource_id"),
            query=_query_string("query"),
        )
        return _collection_response(results, "resources"), 200

    @api.patch("/resources/<path:resource_id>")
    def patch_resource(resource_id: str):
        payload = _json_object()
        if not any(field in payload for field in ("display_name", "external_resource_id", "org_unit_id", "attributes")):
            raise BadRequest("At least one mutable resource field is required.")
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        kwargs: dict[str, object] = {
            "resource_id": resource_id,
            "actor": principal.actor,
        }
        if "display_name" in payload:
            kwargs["display_name"] = _string_field(payload, "display_name", default=None)
        if "external_resource_id" in payload:
            kwargs["external_resource_id"] = _string_field(
                payload,
                "external_resource_id",
                allow_null=True,
                default=None,
            )
        if "org_unit_id" in payload:
            kwargs["org_unit_id"] = _string_field(payload, "org_unit_id", allow_null=True, default=None)
        if "attributes" in payload:
            kwargs["attributes"] = _mapping_field(payload, "attributes", default=None)
        state = _service().update_resource_metadata(**kwargs)
        return state, 200

    @api.post("/compare")
    def compare_entities():
        payload = _json_object()
        left = _object_field(payload, "left", default=None)
        right = _object_field(payload, "right", default=None)
        provider = _string_field(payload, "provider", default=None)
        if provider is None and isinstance(right, dict) and right.get("type") == "provider":
            provider = _descriptor_id(right, field_name="right")
        result = _service().compare_entities(
            mode=_required_string(payload, "mode"),
            left_id=_descriptor_id(left, field_name="left") if isinstance(left, dict) else None,
            right_id=(
                _descriptor_id(right, field_name="right")
                if isinstance(right, dict) and right.get("type") != "provider"
                else None
            ),
            provider=provider,
        )
        return _comparison_response(result), 200

    @api.get("/sync/status")
    def sync_status():
        return _service().list_sync_status(), 200

    @api.post("/sync/providers/<provider_id>")
    def sync_provider(provider_id: str):
        payload = _json_object(required=False)
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        result = _service().sync_provider(
            provider_id=provider_id,
            direction=_string_field(payload, "direction", default="both"),
            actor=principal.actor,
        )
        return result, 200

    @api.post("/sync/all")
    def sync_all():
        payload = _json_object(required=False)
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        result = _service().sync_all_providers(
            actor=principal.actor,
        )
        return result, 200

    @api.post("/provider-actions/<int:action_id>/retry")
    def retry_provider_action(action_id: int):
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        result = _service().retry_provider_action(
            action_id=action_id,
            actor=principal.actor,
            reason=_required_string(payload, "reason"),
        )
        return {"remediation": "retry_requested", "provider_action": result}, 200

    @api.post("/provider-actions/<int:action_id>/quarantine")
    def quarantine_provider_action(action_id: int):
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        result = _service().quarantine_provider_action(
            action_id=action_id,
            actor=principal.actor,
            reason=_required_string(payload, "reason"),
        )
        return {"remediation": "quarantined", "provider_action": result}, 200

    @api.post("/drift/<path:drift_id>/acknowledge")
    def acknowledge_drift(drift_id: str):
        payload = _json_object()
        principal = _request_principal(
            surface="api.v1",
            requested_actor=_string_field(payload, "actor", default=None),
            default_actor="api.v1",
        )
        result = _service().acknowledge_drift(
            drift_id=drift_id,
            actor=principal.actor,
            reason=_required_string(payload, "reason"),
        )
        return {"remediation": "acknowledged", "drift_record": result}, 200

    @api.get("/audit")
    def list_audit_events():
        limit = _query_int("limit", default=50, minimum=1, maximum=200)
        items = _service().show_audit(
            limit=limit,
            event_type=_query_string("event_type"),
            actor=_query_string("actor"),
            subject_id=_query_string("subject_id"),
        )
        return {
            "items": items,
            "filters": {
                "event_type": _query_string("event_type"),
                "actor": _query_string("actor"),
                "subject_id": _query_string("subject_id"),
            },
            "limit": limit,
        }, 200

    @api.get("/audit/verify")
    def verify_audit():
        return _service().verify_audit(), 200

    return api


def json_error_response(
    *,
    status: int,
    code: str,
    message: str,
    details: dict[str, object] | None = None,
):
    """Return a structured JSON error response."""
    return jsonify(
        {
            "error": {
                "code": code,
                "message": message,
                "details": details or {},
            }
        }
    ), status


def _service():
    service = current_app.extensions.get("identity_lifecycle_service")
    if service is None:
        raise RuntimeError("identity_lifecycle_service is not configured.")
    return service


def _request_principal(*, surface: str, requested_actor: str | None, default_actor: str):
    resolver = current_app.extensions.get("operator_principal_resolver")
    if resolver is None:
        raise RuntimeError("operator_principal_resolver is not configured.")
    return resolver.resolve(
        request=request,
        surface=surface,
        requested_actor=requested_actor,
        default_actor=default_actor,
    )


def _json_object(*, required: bool = True) -> dict[str, object]:
    if request.content_length in {None, 0} and not required:
        return {}
    if not request.is_json:
        raise BadRequest("Request body must be a JSON object.")
    payload = request.get_json(silent=False)
    if not isinstance(payload, dict):
        raise BadRequest("Request body must be a JSON object.")
    return payload


def _required_string(payload: dict[str, object], field_name: str) -> str:
    if field_name not in payload:
        raise BadRequest(f"Field '{field_name}' is required.")
    value = payload[field_name]
    if not isinstance(value, str):
        raise BadRequest(f"Field '{field_name}' must be a string.")
    return value


def _string_field(
    payload: dict[str, object],
    field_name: str,
    *,
    allow_null: bool = False,
    default: str | None | object = None,
):
    if field_name not in payload:
        return default
    value = payload[field_name]
    if value is None:
        if allow_null:
            return None
        raise BadRequest(f"Field '{field_name}' must be a string.")
    if not isinstance(value, str):
        raise BadRequest(f"Field '{field_name}' must be a string.")
    return value


def _mapping_field(payload: dict[str, object], field_name: str, *, default: object = None):
    if field_name not in payload:
        return default
    value = payload[field_name]
    if value is None:
        return None
    if not isinstance(value, dict):
        raise BadRequest(f"Field '{field_name}' must be an object.")
    if not all(isinstance(key, str) for key in value):
        raise BadRequest(f"Field '{field_name}' must use string keys.")
    if not all(isinstance(item, str) for item in value.values()):
        raise BadRequest(f"Field '{field_name}' must use string values.")
    return value


def _object_field(payload: dict[str, object], field_name: str, *, default: object = None):
    if field_name not in payload:
        return default
    value = payload[field_name]
    if not isinstance(value, dict):
        raise BadRequest(f"Field '{field_name}' must be an object.")
    return value


def _descriptor_id(descriptor: dict[str, object], *, field_name: str) -> str:
    value = descriptor.get("id")
    if not isinstance(value, str):
        raise BadRequest(f"Field '{field_name}.id' must be a string.")
    return value


def _query_string(name: str) -> str | None:
    value = request.args.get(name)
    return value or None


def _query_int(
    name: str,
    *,
    default: int | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    raw = request.args.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise BadRequest(f"Query parameter '{name}' must be an integer.") from exc
    if minimum is not None and value < minimum:
        raise BadRequest(f"Query parameter '{name}' must be at least {minimum}.")
    if maximum is not None and value > maximum:
        raise BadRequest(f"Query parameter '{name}' must be at most {maximum}.")
    return value


def _collection_response(payload: dict[str, object], items_key: str) -> dict[str, object]:
    response = {key: value for key, value in payload.items() if key != items_key}
    response["items"] = payload.get(items_key, [])
    return response


def _comparison_response(result: dict[str, object]) -> dict[str, object]:
    return {
        "mode": result["mode"],
        "left": result["left"],
        "right": result["right"],
        "field_differences": result["attributes"],
        "permission_differences": result["permissions"],
        "group_differences": result["groups"],
        "relationship_differences": result["relationships"],
        "drift_differences": result["drift"],
    }


def _http_error_code(exc: HTTPException) -> str:
    if exc.code == 400:
        return "bad_request"
    if exc.code == 404:
        return "not_found"
    if exc.code == 405:
        return "method_not_allowed"
    return "http_error"
