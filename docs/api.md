# Interface and Route Documentation

## Purpose and scope

This repository currently exposes three interface categories:

- CLI commands in `src/identity_lifecycle_lab/cli.py`
- Flask routes in `src/identity_lifecycle_lab/web.py`
- internal service methods in `src/identity_lifecycle_lab/application/service.py`

This document covers the current CLI command surface and the current HTTP route surface.

Important scope notes:

- Most Flask routes are server-rendered UI endpoints for browser use.
- Most Flask routes should be treated as internal or unstable UI routes, not as a versioned public REST API.
- `GET /healthz` is the only implemented JSON endpoint in `web.py`.
- No JSON request-body API is implemented for user, group, permission, sync, or audit operations.
- A formal external REST API remains future work; see the `Future improvements` section in the README.

The internal application-service surface is documented separately in [service-api.md](./service-api.md).

## Interface categories

### CLI commands

The CLI is the current primary scriptable interface. It is bootstrapped through `build_service(...)`, which initializes the SQLite schema before handling the command. Commands print JSON to stdout and exit non-zero on `IdentityLifecycleError`.

Global flags available on the root parser and subcommands:

- `--db-path`: SQLite database path
- `--config-dir`: configuration directory

### HTTP routes

The Flask app is a local operator console. Current route behavior is:

- `GET` routes usually render HTML templates.
- `POST` routes expect HTML form fields, not JSON request bodies.
- State-changing routes use POST-redirect-GET behavior.
- State-changing routes require a form field named `_csrf_token`.
- The current route handlers do not implement a separate request authentication or authorization layer.
- Missing or invalid CSRF tokens return an HTML `400` error page.
- `NotFoundError` is rendered as an HTML `404` error page.
- Some POST handlers accept `return_to`, but only local in-app paths are accepted.

### Internal service API

The in-process control-plane API is `IdentityLifecycleService`. The CLI and Flask routes call into that layer rather than implementing business logic directly. See [service-api.md](./service-api.md).

## CLI command surface

The current command inventory in `cli.py` is:

| Command | Purpose | Key inputs | Output shape | Related service methods |
| --- | --- | --- | --- | --- |
| `init-db` | Initialize or migrate the SQLite schema during service bootstrap. | `--db-path`, `--config-dir` | `{"status": "initialized", "db_path": "..."}` | `build_service(...)`, `IdentityLifecycleService.initialize()` |
| `create-user` | Create an active canonical user and apply baseline access. | `--db-path`, `--config-dir`, `--user-id`, `--name`, `--email`, `--department`, `--role`, `--manager`, `--actor` | Full user-state payload | `create_user` |
| `import-users` | Import a JSON array of users. | `--db-path`, `--config-dir`, `--file`, `--actor` | `{"imported_users": [...]}` | `_import_users`, `create_user` |
| `change-role` | Change a user's role and reconcile baseline access. | `--db-path`, `--config-dir`, `--user-id`, `--new-role`, `--actor` | Full user-state payload | `change_role` |
| `terminate-user` | Terminate a user and revoke active access. | `--db-path`, `--config-dir`, `--user-id`, `--reason`, `--actor` | Full user-state payload | `terminate_user` |
| `reactivate-user` | Reactivate a terminated user and reconcile baseline access. | `--db-path`, `--config-dir`, `--user-id`, `--reason`, `--actor` | Full user-state payload | `reactivate_user` |
| `grant-break-glass` | Grant time-bound emergency access. | `--db-path`, `--config-dir`, `--user-id`, `--app`, `--permission`, `--resource-type`, `--resource-id`, `--entitlement`, `--hours`, `--requested-by`, `--reason`, `--actor` | Full user-state payload | `grant_break_glass` |
| `expire-access` | Revoke expired break-glass grants. | `--db-path`, `--config-dir`, `--actor` | `{"expired_count": ...}` | `expire_access` |
| `show-user` | Show canonical user state and effective access. | `--db-path`, `--config-dir`, `--user-id` | Full user-state payload | `get_user_state` |
| `list-users` | List users. | `--db-path`, `--config-dir` | `{"users": [...]}` | `list_users` |
| `sync-provider` | Run provider sync for one provider. | `--db-path`, `--config-dir`, `--provider`, `--direction`, `--actor` | Sync summary dict | `sync_provider` |
| `sync-all-providers` | Run sync for all configured providers. | `--db-path`, `--config-dir`, `--actor` | `{"providers": [...]}` | `sync_all_providers` |
| `show-sync-status` | Show connector health, sync state, backlog, and drift. | `--db-path`, `--config-dir` | Sync status dict | `list_sync_status` |
| `show-audit` | Show recent audit records. | `--db-path`, `--config-dir`, `--limit` | `{"events": [...]}` | `show_audit` |
| `verify-audit` | Verify the audit hash chain. | `--db-path`, `--config-dir` | `{"audit_chain_valid": true|false}` | `verify_audit` |

Notes:

- CLI output is JSON, but it is not documented as a versioned external API contract.
- `show-audit` currently exposes only `--limit` on the CLI even though the service method supports richer filters.
- The CLI surface is narrower than the full internal service surface documented in [service-api.md](./service-api.md).

## Current Flask route inventory

Unless noted otherwise, these routes are intended for browser-driven local operator workflows rather than machine-to-machine integrations.

### Overview and dashboard routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/` | Render the operator overview page. | None. | HTML render. | No. | Browser/UI only. | Internal UI route. | `list_users`, `list_sync_status`, `show_audit` |
| `GET` | `/dashboard` | Preserve the legacy dashboard URL. | None. | Redirect to `/`. | No. | Browser/UI only. | Internal legacy alias. | None directly. |

### User routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/users` | Render user search and create page. | Query params: `user_id`, `name`, `email`, `role`, `status`, `department`, `manager`, `linked_provider`, `page`, `per_page`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `search_users`, `list_roles` |
| `GET` | `/users/<user_id>` | Render user detail page. | Path param: `user_id`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `get_user_state`, `list_roles`, `list_break_glass_options` |
| `POST` | `/users` | Create a new canonical user. | Form fields: `_csrf_token`, `user_id`, `name`, `email`, `department`, `role`, `manager`, `actor`. | Redirect to `/users/<user_id>` on success; redirect to `/users` with flash error on domain error. | Yes. | Browser/UI only. | Internal UI mutation route. | `create_user` |
| `POST` | `/users/<user_id>/edit` | Update canonical user profile fields. | Path param: `user_id`. Form fields: `_csrf_token`, `name`, `email`, `department`, `manager`, `role`, `actor`. | Redirect to `/users/<user_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `update_user_profile` |
| `POST` | `/users/<user_id>/role` | Preserve the legacy role-only change flow. | Path param: `user_id`. Form fields: `_csrf_token`, `new_role`, `actor`. | Redirect to `/users/<user_id>`. | Yes. | Browser/UI only. | Internal legacy mutation route. | `change_role` |
| `POST` | `/users/<user_id>/terminate` | Terminate a user and revoke active access. | Path param: `user_id`. Form fields: `_csrf_token`, `reason`, `actor`. | Redirect to `/users/<user_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `terminate_user` |
| `POST` | `/users/<user_id>/reactivate` | Reactivate a terminated user. | Path param: `user_id`. Form fields: `_csrf_token`, `reason`, `actor`. | Redirect to `/users/<user_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `reactivate_user` |

### Group and org-unit routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/groups` | Render group search and org-unit edit page. | Query params: `edit_org_unit`, `group_id`, `name`, `provider`, `source`, `org_unit`, `page`, `per_page`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `get_org_unit_state` when `edit_org_unit` is set, `list_groups`, `list_org_units` |
| `GET` | `/groups/<group_id>` | Render group detail page. | Path param: `group_id`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `get_group_state`, `list_org_units`, `search_users`, `list_groups` |
| `POST` | `/groups` | Create a canonical group. | Form fields: `_csrf_token`, `group_id`, `name`, `description`, `org_unit_id`, `source`, `actor`. | Redirect to `/groups/<group_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `create_group` |
| `POST` | `/groups/<group_id>/edit` | Update canonical group metadata. | Path param: `group_id`. Form fields: `_csrf_token`, `name`, `description`, `org_unit_id`, `source`, `actor`. | Redirect to `/groups/<group_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `update_group` |
| `POST` | `/groups/<group_id>/members` | Add a direct member to a canonical group. | Path param: `group_id`. Form fields: `_csrf_token`, `member_id`, `member_type`, `actor`. | Redirect to `/groups/<group_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `add_group_member` |
| `POST` | `/groups/<group_id>/members/remove` | Remove a manual direct member from a canonical group. | Path param: `group_id`. Form fields: `_csrf_token`, `member_id`, `member_type`, `actor`. | Redirect to `/groups/<group_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `remove_group_member` |
| `POST` | `/org-units` | Create a canonical org unit. | Form fields: `_csrf_token`, `name`, `parent_org_unit_id`, `source`, `actor`. | Redirect to `/groups?edit_org_unit=<org_unit_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `create_org_unit` |
| `POST` | `/org-units/<org_unit_id>/edit` | Update a canonical org unit. | Path param: `org_unit_id`. Form fields: `_csrf_token`, `name`, `parent_org_unit_id`, `source`, `actor`. | Redirect to `/groups?edit_org_unit=<org_unit_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `update_org_unit` |

### Permission and compare routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/permissions` | Render permission search and manual-grant page. | Query params: `view`, `principal`, `app`, `resource_type`, `resource_id`, `permission`, `source`, `page`, `per_page`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `search_permissions`, `list_users`, `list_applications`, `list_break_glass_options` |
| `POST` | `/permissions/manual-grants` | Add a durable manual permission grant. | Form fields: `_csrf_token`, `user_id`, `app_id`, `permission`, `resource_type`, `resource_id`, `reason`, `actor`, `return_to`. | Redirect to `return_to` or `/permissions`. | Yes. | Browser/UI only. | Internal UI mutation route. | `add_manual_permission_grant` |
| `POST` | `/permissions/manual-grants/remove` | Remove a durable manual permission grant. | Form fields: `_csrf_token`, `user_id`, `app_id`, `permission`, `resource_type`, `resource_id`, `actor`, `return_to`. | Redirect to `return_to` or `/permissions`. | Yes. | Browser/UI only. | Internal UI mutation route. | `remove_manual_permission_grant` |
| `GET` | `/compare` | Render comparison workflows across users, groups, baselines, provider-linked state, and projection. | Query params: `mode`, `left_id`, `right_id`, `provider`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `compare_entities`, `list_users`, `list_groups`, `list_roles` |

### Break-glass and access-maintenance routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `POST` | `/break-glass` | Grant temporary emergency access. | Form fields: `_csrf_token`, `user_id`, `grant_selection`, `hours`, `requested_by`, `reason`, `actor`, `return_to`. `grant_selection` is a JSON-encoded string generated by the server-side helper, not a separately versioned API schema. | Redirect to `return_to` or a user/permissions page. | Yes. | Browser/UI only. | Internal UI mutation route. | `grant_break_glass` |
| `POST` | `/expire-access` | Revoke expired break-glass grants. | Form fields: `_csrf_token`, `actor`, `return_to`. | Redirect to `return_to` or `/sync`. | Yes. | Browser/UI only. | Internal UI mutation route. | `expire_access` |

### Sync routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/sync` | Render connector health, sync status, backlog, and drift. | None. | HTML render. | No. | Browser/UI only. | Internal UI route. | `list_sync_status` |
| `POST` | `/sync/provider` | Run sync for one provider and direction. | Form fields: `_csrf_token`, `provider`, `direction`, `actor`, `return_to`. | Redirect to `return_to` or `/sync`. | Yes. | Browser/UI only. | Internal UI mutation route. | `sync_provider` |
| `POST` | `/sync/all` | Run sync for all configured providers. | Form fields: `_csrf_token`, `actor`, `return_to`. | Redirect to `return_to` or `/sync`. | Yes. | Browser/UI only. | Internal UI mutation route. | `sync_all_providers` |

### Audit routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/audit` | Render recent audit events and audit-chain status. | Query params: `limit`, `event_type`, `actor`, `subject_id`. `limit` is clamped to `1..200` in the route handler. | HTML render. | No. | Browser/UI only. | Internal UI route. | `show_audit`, `verify_audit` |

### Health route

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/healthz` | Return a minimal health response. | None. | JSON: `{"status": "ok"}` with HTTP `200`. | No. | Health probe / local status check. | Minimal implemented endpoint, but still not versioned as a public API. | None. |

## CSRF, redirects, and error behavior

- All state-changing routes rely on the session-backed `_csrf_token` helper in `web.py`.
- The CSRF check applies to `POST`, `PUT`, `PATCH`, and `DELETE`, even though only `POST` routes are currently registered.
- Successful POST handlers redirect rather than returning rendered mutation responses.
- Recoverable domain errors in POST handlers are surfaced via flash messages and redirects.
- Invalid CSRF or other explicit `400` errors render `error.html`, not JSON.
- `NotFoundError` also renders `error.html`, with HTTP `404`.

## Stability expectations

- Treat the CLI as the current supported scriptable interface for local and demo workflows.
- Treat almost all Flask routes as UI implementation detail rather than integration contract.
- Do not assume stable HTML structure, query parameter names, flash-message text, or form field names across releases.
- Do not build machine-to-machine integrations against the HTML routes unless you are also willing to track UI changes closely.

## Future API direction

The README currently lists the following as future work:

- expose a small REST API on top of the service layer

That REST API does not exist today. If it is implemented later, it should be documented separately from the current UI route inventory and should not be inferred from the HTML form routes described above.
