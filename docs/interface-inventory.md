# CLI and Server-Rendered UI Inventory

## Purpose and scope

This repository exposes three interface categories:

- CLI commands in `src/identity_lifecycle_lab/cli.py`
- server-rendered Flask UI routes in `src/identity_lifecycle_lab/web.py`
- the versioned JSON REST API documented separately in [`api.md`](./api.md) and [`openapi.yaml`](./openapi.yaml)

This document covers the current CLI command surface and the current server-rendered Flask UI route surface.

Important scope notes:

- Most Flask routes in `web.py` are browser-oriented HTML routes, not versioned external API contracts.
- `/api/v1/...` routes are intentionally excluded here; they are documented separately as the formal JSON API.
- `GET /healthz` remains a minimal unversioned health route outside the versioned API.
- The internal application-service surface is documented separately in [service-api.md](./service-api.md).

## Interface categories

### CLI commands

The CLI is bootstrapped through `build_service(...)`, which initializes the SQLite schema before handling the command. Commands print JSON to stdout and exit non-zero on `IdentityLifecycleError`.

Global flags available on the root parser and subcommands:

- `--db-path`: SQLite database path
- `--config-dir`: configuration directory containing `apps.yaml`, `roles.yaml`, `policies.yaml`, and optional `iam.yaml`

### HTTP routes

The Flask app includes both the operator UI and the versioned JSON API. This document covers only the operator UI routes and the legacy unversioned health probe:

- `GET` UI routes usually render HTML templates.
- `POST` UI routes expect HTML form fields, not JSON request bodies.
- State-changing UI routes use POST-redirect-GET behavior.
- State-changing UI routes require a form field named `_csrf_token`.
- JSON API routes under `/api/v1` are documented separately and do not rely on the browser CSRF flow.

### Internal service API

The in-process control-plane API is `IdentityLifecycleService`. The CLI, UI, and `/api/v1` routes call into that layer rather than implementing business logic directly. See [service-api.md](./service-api.md).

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

## Current Flask UI route inventory

Unless noted otherwise, these routes are intended for browser-driven local operator workflows rather than machine-to-machine integrations.

### Overview and retained compatibility routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/` | Render the lightweight operator overview page with status summaries and workflow entry points. | None. | HTML render. | No. | Browser/UI only. | Internal UI route. | `list_users`, `list_sync_status`, `show_audit` |
| `GET` | `/dashboard` | Preserve the legacy dashboard URL. | None. | Redirect to `/`. | No. | Browser/UI only. | Internal legacy alias. | None directly. |

### User routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/users` | Render the search-first user lookup page with a secondary create-user panel. | Query params: `user_id`, `name`, `email`, `role`, `status`, `department`, `manager`, `linked_provider`, `page`, `per_page`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `search_users`, `list_roles` |
| `GET` | `/users/<user_id>` | Render the user detail console with primary actions separated from advanced state. | Path param: `user_id`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `get_user_state`, `list_roles`, `list_break_glass_options`, `list_applications` |
| `POST` | `/users` | Create a new canonical user. | Form fields: `_csrf_token`, `user_id`, `name`, `email`, `department`, `role`, `manager`, `actor`. | Redirect to `/users/<user_id>` on success; redirect to `/users` with flash error on domain error. | Yes. | Browser/UI only. | Internal UI mutation route. | `create_user` |
| `POST` | `/users/<user_id>/edit` | Update canonical user profile fields. | Path param: `user_id`. Form fields: `_csrf_token`, `name`, `email`, `department`, `manager`, `role`, `actor`. | Redirect to `/users/<user_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `update_user_profile` |
| `POST` | `/users/<user_id>/role` | Preserve the legacy role-only change flow. | Path param: `user_id`. Form fields: `_csrf_token`, `new_role`, `actor`. | Redirect to `/users/<user_id>`. | Yes. | Browser/UI only. | Internal legacy mutation route. | `change_role` |
| `POST` | `/users/<user_id>/terminate` | Terminate a user and revoke active access. | Path param: `user_id`. Form fields: `_csrf_token`, `reason`, `actor`. | Redirect to `/users/<user_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `terminate_user` |
| `POST` | `/users/<user_id>/reactivate` | Reactivate a terminated user. | Path param: `user_id`. Form fields: `_csrf_token`, `reason`, `actor`. | Redirect to `/users/<user_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `reactivate_user` |

### Group and org-unit routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/groups` | Render the group lookup page with secondary org-unit management panels. | Query params: `edit_org_unit`, `group_id`, `name`, `provider`, `source`, `org_unit`, `page`, `per_page`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `get_org_unit_state` when `edit_org_unit` is set, `list_groups`, `list_org_units` |
| `GET` | `/groups/<group_id>` | Render the group detail console with first-class membership management. | Path param: `group_id`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `get_group_state`, `list_org_units`, `search_users`, `list_groups` |
| `POST` | `/groups` | Create a canonical group. | Form fields: `_csrf_token`, `group_id`, `name`, `description`, `org_unit_id`, `source`, `actor`. | Redirect to `/groups/<group_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `create_group` |
| `POST` | `/groups/<group_id>/edit` | Update canonical group metadata. | Path param: `group_id`. Form fields: `_csrf_token`, `name`, `description`, `org_unit_id`, `source`, `actor`. | Redirect to `/groups/<group_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `update_group` |
| `POST` | `/groups/<group_id>/members` | Add a direct member to a canonical group. | Path param: `group_id`. Form fields: `_csrf_token`, `member_id`, `member_type`, `actor`. | Redirect to `/groups/<group_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `add_group_member` |
| `POST` | `/groups/<group_id>/members/remove` | Remove a manual direct member from a canonical group. | Path param: `group_id`. Form fields: `_csrf_token`, `member_id`, `member_type`, `actor`. | Redirect to `/groups/<group_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `remove_group_member` |
| `POST` | `/org-units` | Create a canonical org unit. | Form fields: `_csrf_token`, `name`, `parent_org_unit_id`, `source`, `actor`. | Redirect to `/groups?edit_org_unit=<org_unit_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `create_org_unit` |
| `POST` | `/org-units/<org_unit_id>/edit` | Update a canonical org unit. | Path param: `org_unit_id`. Form fields: `_csrf_token`, `name`, `parent_org_unit_id`, `source`, `actor`. | Redirect to `/groups?edit_org_unit=<org_unit_id>`. | Yes. | Browser/UI only. | Internal UI mutation route. | `update_org_unit` |

### Permission and compare routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/permissions` | Render the permission lookup page with secondary manual-grant and break-glass panels. | Query params: `view`, `principal`, `app`, `resource_type`, `resource_id`, `permission`, `source`, `page`, `per_page`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `search_permissions`, `list_users`, `list_applications`, `list_break_glass_options` |
| `POST` | `/permissions/manual-grants` | Add a durable manual permission grant. | Form fields: `_csrf_token`, `user_id`, `app_id`, `permission`, `resource_type`, `resource_id`, `reason`, `actor`, `return_to`. | Redirect to `return_to` or `/permissions`. | Yes. | Browser/UI only. | Internal UI mutation route. | `add_manual_permission_grant` |
| `POST` | `/permissions/manual-grants/remove` | Remove a durable manual permission grant. | Form fields: `_csrf_token`, `user_id`, `app_id`, `permission`, `resource_type`, `resource_id`, `actor`, `return_to`. | Redirect to `return_to` or `/permissions`. | Yes. | Browser/UI only. | Internal UI mutation route. | `remove_manual_permission_grant` |
| `GET` | `/compare` | Render the structured comparison workspace across users, groups, baselines, provider-linked state, and projection. | Query params: `mode`, `left_id`, `right_id`, `provider`. | HTML render. | No. | Browser/UI only. | Internal UI route. | `compare_entities`, `list_users`, `list_groups`, `list_roles` |

### Break-glass and access-maintenance routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `POST` | `/break-glass` | Grant temporary emergency access. | Form fields: `_csrf_token`, `user_id`, `grant_selection`, `app_id`, `resource_type`, `resource_id`, `permission`, `hours`, `requested_by`, `reason`, `actor`, `return_to`. The preferred UI flow submits staged `app_id` / `resource_type` / `resource_id` / `permission` fields; `grant_selection` remains as a legacy encoded fallback for compatibility. | Redirect to `return_to` or a user/permissions page. | Yes. | Browser/UI only. | Internal UI mutation route. | `grant_break_glass` |
| `POST` | `/expire-access` | Revoke expired break-glass grants. | Form fields: `_csrf_token`, `actor`, `return_to`. | Redirect to `return_to` or `/sync`. | Yes. | Browser/UI only. | Internal UI mutation route. | `expire_access` |

### Sync routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/sync` | Render the sync console with connector health, reconciliation controls, backlog, and drift. | None. | HTML render. | No. | Browser/UI only. | Internal UI route. | `list_sync_status` |
| `POST` | `/sync/provider` | Run sync for one provider and direction. | Form fields: `_csrf_token`, `provider`, `direction`, `actor`, `return_to`. | Redirect to `return_to` or `/sync`. | Yes. | Browser/UI only. | Internal UI mutation route. | `sync_provider` |
| `POST` | `/sync/all` | Run sync for all providers. | Form fields: `_csrf_token`, `actor`, `return_to`. | Redirect to `return_to` or `/sync`. | Yes. | Browser/UI only. | Internal UI mutation route. | `sync_all_providers` |

### Audit routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/audit` | Render audit search, recent events, and audit-chain status. | Query params: `limit`, `event_type`, `actor`, `subject_id`. `limit` is clamped to `1..200` in the route handler. | HTML render. | No. | Browser/UI only. | Internal UI route. | `show_audit`, `verify_audit` |

### Health route

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/healthz` | Return a minimal health response. | None. | JSON: `{"status": "ok"}` with HTTP `200`. | No. | Health probe / local status check. | Minimal unversioned health route. | None. |

## CSRF, redirects, and error behavior

- All state-changing UI routes rely on the session-backed `_csrf_token` helper in `web.py`.
- The CSRF check applies to `POST`, `PUT`, `PATCH`, and `DELETE`, even though the UI currently registers only `POST` mutation routes.
- Successful UI POST handlers redirect rather than returning rendered mutation responses.
- Recoverable domain errors in UI POST handlers are surfaced via flash messages and redirects.
- Invalid CSRF or other explicit `400` errors render `error.html`, not JSON.
- `/api/v1` routes use JSON request and response bodies and are documented separately.

## Stability expectations

- Treat the CLI as a supported local scriptable interface.
- Treat the server-rendered UI routes as operator-console implementation detail rather than long-term integration contract.
- Do not build machine-to-machine integrations against the HTML routes unless you are also willing to track UI changes closely.
- Use the documented `/api/v1` surface instead of HTML routes for programmatic access.
