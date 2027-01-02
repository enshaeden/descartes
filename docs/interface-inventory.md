# Descartes CLI and Server-Rendered UI Inventory

## What this is

This document records the current CLI command surface and the current server-rendered Flask UI route surface. It excludes `/api/v1`, which is documented separately in [`api.md`](./api.md) and [`openapi.yaml`](./openapi.yaml).

## Problem space

This repository exposes more than one operator interface. Reviewers need an exact inventory of what is scriptable, what is browser-only, and which inputs each route or command accepts. Without that separation it becomes easy to treat internal UI routes as stable integration points or to miss behavior that is only available through the local operator console.

## Design approach

The inventory follows the implementation rather than presenting an aspirational interface model.

- CLI commands are documented from `src/descartes/cli.py`.
- HTML routes are documented from `src/descartes/web.py` and `src/descartes/interfaces/portal.py`. See the [directory guide](directory.md) for action fields.
- `/api/v1` is intentionally excluded from the route inventory here.
- The CLI, UI, and JSON API all call the same `IdentityLifecycleService`.

Interface categories:

- CLI: local scripted workflows, JSON output, non-zero exit on `IdentityLifecycleError`.
- The HTML UI serves the employee directory and the operator console.
- Internal service API: in-process control-plane surface documented in [`service-api.md`](./service-api.md).

## Key capabilities

- Local lifecycle and sync workflows through the CLI.
- Employee profiles, group enrollment, manager approvals and administrator review through the portal.
- Search-first operator pages for users, groups, permissions, compare, sync, and audit.
- Explicit UI mutation routes for lifecycle, manual grants, break-glass, membership edits, and narrow remediation.
- Minimal unversioned health probing through `/healthz`.

## Architecture

The interface split is deliberate.

```text
CLI parser / HTML route
  -> build_service(...)
    -> IdentityLifecycleService
      -> store, policy, reconciliation, audit
```

Boundary notes:

- Treat the CLI as a supported local automation surface.
- Use HTML routes for browser interaction and the versioned API for HTTP automation.
- Use `/api/v1` for programmatic HTTP integrations instead of scraping or automating HTML form routes.
- The public health probes and static assets bypass Basic authentication. Operator reads require `reader` and writes require `operator`. The portal accepts readers, administrators and active mapped employees. See [directory permissions](directory.md#identity-and-permissions).

## Usage

CLI runtime notes:

- `init-db` is the explicit CLI migration entrypoint for existing databases.
- Fresh empty databases still bootstrap automatically when a runtime starts.
- Existing databases behind the current schema version fail fast until `init-db` applies the pending migrations.
- The YAML config files in `config/` now require a top-level `config_version: 1` header and fail fast on missing or unsupported versions.
- Root and subcommands accept `--db-path` and `--config-dir`.
- Commands print JSON to stdout.

Background runtime note:

- `descartes-worker` and `python3 -m descartes.worker` run the separate outbound worker introduced in Phase 1.
- `descartes-scheduler` and `python3 -m descartes.scheduler` run the scheduled maintenance loop introduced in Phase 2.
- The worker is not part of the main `descartes` subcommand tree, but it is now a supported local runtime for processing staged provider actions.
- The scheduler is also outside the main `descartes` subcommand tree and currently automates only break-glass expiry plus recurring provider reconciliation.
- Phase 3 adds one optional environment-driven live mode for Okta group membership projection, but it does not change the CLI or HTML route inventory.

### CLI command surface

| Command | Purpose | Key inputs | Output shape | Related service methods |
| --- | --- | --- | --- | --- |
| `init-db` | Apply pending SQLite schema migrations and record the resulting schema version. | `--db-path`, `--config-dir` | `{"status": "migrated", "previous_version": ..., "current_version": ..., "latest_version": ..., "applied_migrations": [...], "db_path": "..."}` | `migrate_database(...)` |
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

HTTP route notes:

- `GET` routes render HTML unless stated otherwise.
- `POST` routes expect HTML form fields rather than JSON.
- State-changing routes use POST-redirect-GET behavior.
- State-changing routes require `_csrf_token`.
- All non-health UI routes require HTTP Basic auth.
- `/api/v1` routes are documented separately and do not use the browser CSRF flow.

### Current Flask UI route inventory

Unless noted otherwise, these routes are intended for browser-driven local operator workflows rather than machine-to-machine integrations.

### Directory and operator overview

The [demo launcher](directory.md#test-the-three-roles) runs three copies of the Flask app against one temporary database. It is separate from the CLI subcommands. The portal routes live in `interfaces/portal.py`. The operator overview remains in `web.py`.

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/` | Search people and groups. | Query param: `q` | HTML. | No. | Directory viewer. | Internal UI route. | `store.search_directory` |
| `GET` | `/dashboard` | Operator overview. | None. | HTML. | No. | Reader. | Internal UI route. | `list_users`, `list_sync_status`, `show_audit` |
| `GET` | `/directory/users` | Employee directory. | None. | HTML. | No. | Directory viewer. | Internal UI route. | `store.list_users` |
| `GET` | `/directory/groups` | Group directory. | None. | HTML. | No. | Directory viewer. | Internal UI route. | `store.list_groups` |
| `GET` | `/directory/users/<uid>` | Employee profile. | Path param: `uid` Query param: `tab` | HTML. | No. | Directory viewer. | Internal UI route. | `directory.profile` |
| `GET` | `/directory/groups/<gid>` | Membership and settings. | Path param: `gid` | HTML. | No. | Directory viewer. | Internal UI route. | `directory.members` |
| `GET` | `/directory/new` | Propose a group. | None. | HTML. | No. | Mapped employee or administrator. | Internal UI route. | `list_applications` |
| `GET` | `/directory/requests` | Review requests. | None. | HTML. | No. | Mapped employee or administrator. | Internal UI route. | `requests_for_viewer` |
| `GET` | `/admin` | Routes, approvals and delivery backlog. | Query params: `page`, `status` | HTML. | No. | Administrator. | Internal UI route. | `requests_for_viewer` |
| `POST` | `/directory/actions/<action>` | Submit a directory action. | Path param: `action` Form fields: `_csrf_token` plus action-specific payload described in the directory guide. | Redirect after changes, HTML for preview, JSON for parse and matches. | Yes. | Action-specific authority. | Internal UI route. | `directory.command`, `parse_rule`, `directory.match` |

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
| `POST` | `/provider-actions/retry` | Re-queue a failed or retry-scheduled provider action with an operator reason. | Form fields: `_csrf_token`, `action_id`, `reason`, `actor`, `return_to`. | Redirect to `return_to` or `/sync`. | Yes. | Browser/UI only. | Internal UI remediation route. | `retry_provider_action` |
| `POST` | `/provider-actions/quarantine` | Stop retrying a failed or retry-scheduled provider action until an operator explicitly requeues it again. | Form fields: `_csrf_token`, `action_id`, `reason`, `actor`, `return_to`. | Redirect to `return_to` or `/sync`. | Yes. | Browser/UI only. | Internal UI remediation route. | `quarantine_provider_action` |
| `POST` | `/drift/acknowledge` | Resolve an open drift record with an acknowledgement reason. | Form fields: `_csrf_token`, `drift_id`, `reason`, `actor`, `return_to`. | Redirect to `return_to` or `/sync`. | Yes. | Browser/UI only. | Internal UI remediation route. | `acknowledge_drift` |

### Audit routes

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/audit` | Render audit search, recent events, and audit-chain status. | Query params: `limit`, `event_type`, `actor`, `subject_id`. `limit` is clamped to `1..200` in the route handler. | HTML render. | No. | Browser/UI only. | Internal UI route. | `show_audit`, `verify_audit` |

### Health route

| Method | Path | Purpose | Expected input source | Response type | CSRF required | Intended use | Stability | Related service methods |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/healthz` | Return a minimal health response. | None. | JSON: `{"status": "ok"}` with HTTP `200`. | No. | Health probe / local status check. | Minimal unversioned health route. | None. |

CSRF, redirects, and errors:

- State-changing UI routes rely on the session-backed `_csrf_token` helper in `web.py`.
- Successful UI POST handlers redirect rather than rendering mutation responses.
- Recoverable domain errors surface through flash messages and redirects.
- Invalid CSRF and other explicit `400` responses render `error.html`, not JSON.

## Tradeoffs and limitations

- The CLI is the only supported scripted interface in this document. The HTML routes are not intended as long-term machine integration points.
- The HTML UI uses form posts, redirects, and local Basic auth because it is a local operator console, not a general API surface.
- The sync console now includes small remediation panels, but the HTML surface is still browser-oriented and intentionally narrower than the internal service model.
- Route stability is intentionally lower for HTML pages than for `/api/v1`.
- Inventory accuracy matters more than presentation here, so the route tables remain implementation-oriented.

## Future work

- Keep this file synchronized with parser and route registration changes.
- Move any browser route that needs a stable machine contract into `/api/v1` instead of expanding the HTML surface.
