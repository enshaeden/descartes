# Internal Service API

## Purpose and scope

`IdentityLifecycleService` in `src/identity_lifecycle_lab/application/service.py` is the internal control-plane API for this repository.

This is not an external HTTP API. It is the in-process service layer used by:

- the CLI in `src/identity_lifecycle_lab/cli.py`
- the Flask UI in `src/identity_lifecycle_lab/web.py`
- tests and local automation that operate inside the repository

Important scope notes:

- Method return values are internal Python dict/list payloads consumed by templates and serialized by the CLI.
- Method shapes are useful for contributors, but they are not versioned external contracts.
- The `/api/v1` routes are documented separately and intentionally expose only part of this method surface.

## Service overview

`IdentityLifecycleService` is responsible for:

- lifecycle changes for canonical users
- RBAC and break-glass access changes
- provider sync and provider-action queue processing
- audit event creation
- control-plane read models for the UI
- comparison, lookup, group, org-unit, and permission workflows

`build_service(...)` in `src/identity_lifecycle_lab/bootstrap.py` wires the service with:

- `catalog`: loaded role and application configuration
- `store`: the SQLite-backed state store
- `provisioner`: the mock SaaS access provisioner
- `iam_config`: provider, projection, field-authority, and relationship config
- `connectors`: enabled provider connectors

## Common behavior

### Initialization

- `build_service(...)` calls `service.initialize()`.
- `initialize()` delegates to `store.initialize_schema()`.

### Validation and errors

- Service methods normalize and validate inputs before applying changes.
- Invalid operations raise `IdentityLifecycleError` subclasses such as `DomainValidationError` or `NotFoundError`.

### Transactions and audit events

- State-changing methods typically wrap persistence changes in `self.store.transaction()`.
- Audit records are appended through `self.store.append_audit_event(...)`.
- Some higher-level methods emit both a lifecycle event and lower-level access events during reconciliation.

### Reconciliation and provider effects

- Lifecycle and access changes that affect active users commonly call `_reconcile_user_to_outbound_providers(...)` after the main transaction.
- Provider sync methods update sync state, drift, projection bindings, external identity links, and provider action queue records.

### Persistence areas touched by this service

Depending on the method, the service reads or writes:

- users
- provisioned access
- audit events
- external identity links and field-source records
- groups, org units, memberships, and relationships
- canonical resources
- sync states and drift records
- provider actions and projection bindings

## Core lifecycle and access methods

### `initialize()`

- Purpose: ensure the backing schema exists.
- Major inputs: none.
- Major outputs: `None`.
- Important side effects: creates or migrates the SQLite schema through the store.
- Audit behavior: none in this method.
- Reconciliation behavior: none.
- Related persistence areas: schema initialization.

### `create_user(...)`

- Purpose: create an active canonical user and apply baseline access for the chosen role.
- Major inputs: required `user_id`, `name`, `department`, `role`, `manager`; optional `email`, `actor`, `occurred_at`.
- Major outputs: the same rich payload returned by `get_user_state(user_id)`.
- Important side effects:
  - creates a `UserRecord`
  - validates the role against the catalog
  - reconciles role-derived access grants
  - records scoped resources for any granted scoped permissions
- Audit behavior:
  - appends `USER_CREATED`
  - appends `ACCESS_GRANTED` events for baseline grants added during role reconciliation
- Reconciliation behavior:
  - runs `_reconcile_role_access(...)`
  - then runs `_reconcile_user_to_outbound_providers(..., reason="joiner")`
- Related persistence areas:
  - users
  - provisioned access
  - audit events
  - resources
  - provider-action / projection state through outbound reconciliation

### `change_role(...)`

- Purpose: change the role of an active user and reconcile role-derived access.
- Major inputs: `user_id`, `new_role`, optional `actor`, `occurred_at`.
- Major outputs: `get_user_state(user_id)`.
- Important side effects:
  - updates the stored user role
  - adds missing role-derived grants
  - revokes obsolete role-derived grants
- Audit behavior:
  - appends `USER_ROLE_CHANGED`
  - appends `ACCESS_GRANTED` and `ACCESS_REVOKED` events as reconciliation changes access
- Reconciliation behavior:
  - runs `_reconcile_role_access(...)`
  - then runs `_reconcile_user_to_outbound_providers(..., reason="mover")`
- Related persistence areas:
  - users
  - provisioned access
  - audit events
  - resources
  - provider-action / projection state through outbound reconciliation

### `terminate_user(...)`

- Purpose: mark a user terminated and revoke all active provisioned access.
- Major inputs: `user_id`, required `reason`, optional `actor`, `occurred_at`.
- Major outputs: `get_user_state(user_id)`.
- Important side effects:
  - revokes every currently active grant returned by the provisioner
  - updates user status to terminated
  - preserves the termination timestamp
- Audit behavior:
  - appends `USER_TERMINATED`
  - appends `ACCESS_REVOKED` for each revoked grant
- Reconciliation behavior:
  - runs `_reconcile_user_to_outbound_providers(..., reason=f"leaver:{reason}")`
- Related persistence areas:
  - users
  - provisioned access
  - audit events
  - provider-action / projection state through outbound reconciliation

### `reactivate_user(...)`

- Purpose: reactivate a terminated user and restore baseline access for the current role.
- Major inputs: `user_id`, required `reason`, optional `actor`, `occurred_at`.
- Major outputs: `get_user_state(user_id)`.
- Important side effects:
  - updates user status back to active
  - reconciles baseline role access
- Audit behavior:
  - appends `USER_REACTIVATED`
  - appends `ACCESS_GRANTED` and `ACCESS_REVOKED` events if role reconciliation changes access
- Reconciliation behavior:
  - runs `_reconcile_role_access(...)`
  - then runs `_reconcile_user_to_outbound_providers(..., reason=f"rehire:{reason}")`
- Related persistence areas:
  - users
  - provisioned access
  - audit events
  - resources
  - provider-action / projection state through outbound reconciliation

### `grant_break_glass(...)`

- Purpose: grant or extend time-bound emergency access for an active user.
- Major inputs:
  - required `user_id`, `app_id`, `duration_hours`, `requested_by`, `reason`
  - optional `permission`, `resource_type`, `resource_id`
  - optional legacy alias `entitlement`
  - optional `actor`, `occurred_at`
- Major outputs: `get_user_state(user_id)`.
- Important side effects:
  - validates the requested grant against break-glass policy
  - grants or updates a `BREAK_GLASS` access record
  - records a canonical resource when the grant is scoped
- Audit behavior:
  - appends `BREAK_GLASS_GRANTED` or `BREAK_GLASS_EXTENDED`
  - appends `ACCESS_GRANTED` when the grant is new
- Reconciliation behavior:
  - runs `_reconcile_user_to_outbound_providers(..., reason=f"break_glass:{app_id}")`
- Related persistence areas:
  - provisioned access
  - audit events
  - resources
  - provider-action / projection state through outbound reconciliation

### `expire_access(...)`

- Purpose: revoke break-glass grants whose expiry time has elapsed.
- Major inputs: optional `actor`, `occurred_at`.
- Major outputs: `{"expired_count": <int>}`.
- Important side effects:
  - revokes expired break-glass access
  - tracks the set of users touched during expiry
- Audit behavior:
  - appends `ACCESS_REVOKED` for each revoked grant
  - appends `BREAK_GLASS_EXPIRED` for each expired grant
- Reconciliation behavior:
  - runs `_reconcile_user_to_outbound_providers(..., reason="break_glass_expired")` for each touched user
- Related persistence areas:
  - provisioned access
  - audit events
  - provider-action / projection state through outbound reconciliation

### `update_user_profile(...)`

- Purpose: update canonical user profile fields from the operator workflow.
- Major inputs: `user_id`, `name`, `email`, `department`, `manager`, `role`, optional `actor`, `occurred_at`.
- Major outputs: `get_user_state(user_id)`.
- Important side effects:
  - updates canonical user fields
  - updates control-plane field-source records for fields managed by configured field authority
  - may trigger role reconciliation if the role changed and the user is active
- Audit behavior:
  - appends `USER_PROFILE_UPDATED`
  - appends `USER_ROLE_CHANGED` when the role changes through this method
  - appends access grant/revoke events if role reconciliation changes access
- Reconciliation behavior:
  - active users trigger `_reconcile_user_to_outbound_providers(..., reason="profile_update")`
- Related persistence areas:
  - users
  - user field sources
  - provisioned access when role changes
  - audit events
  - provider-action / projection state through outbound reconciliation

### `patch_user_profile(...)`

- Purpose: apply a partial user-profile change while reusing `update_user_profile(...)` for validation, audit, reconciliation, and side effects.
- Major inputs: `user_id`, any subset of `name`, `email`, `department`, `manager`, `role`, plus optional `actor`, `occurred_at`.
- Major outputs: `get_user_state(user_id)`.
- Important side effects:
  - resolves omitted fields from current canonical state
  - delegates all persistence and reconciliation behavior to `update_user_profile(...)`
- Audit behavior: inherited from `update_user_profile(...)`.
- Reconciliation behavior: inherited from `update_user_profile(...)`.
- Related persistence areas: same areas as `update_user_profile(...)`.

### `add_manual_permission_grant(...)`

- Purpose: grant durable operator-managed access outside the break-glass flow.
- Major inputs: `user_id`, `app_id`, optional `permission`, `resource_type`, `resource_id`, `reason`, legacy `entitlement`, optional `actor`, `occurred_at`.
- Major outputs: `get_user_state(user_id)`.
- Important side effects:
  - validates the permission against the catalog
  - grants or updates a `MANUAL` access record
  - records a canonical resource when the grant is scoped
- Audit behavior:
  - appends `MANUAL_PERMISSION_GRANTED` or `MANUAL_PERMISSION_UPDATED`
  - appends `ACCESS_GRANTED` when the grant is new
- Reconciliation behavior:
  - runs `_reconcile_user_to_outbound_providers(..., reason="manual_access_grant")`
- Related persistence areas:
  - provisioned access
  - audit events
  - resources
  - provider-action / projection state through outbound reconciliation

### `remove_manual_permission_grant(...)`

- Purpose: revoke durable operator-managed access previously granted through the manual-grant path.
- Major inputs: `user_id`, `app_id`, optional `permission`, `resource_type`, `resource_id`, legacy `entitlement`, optional `actor`, `occurred_at`.
- Major outputs: `get_user_state(user_id)`.
- Important side effects:
  - revokes the matching manual access record
- Audit behavior:
  - appends `MANUAL_PERMISSION_REMOVED`
  - appends `ACCESS_REVOKED`
- Reconciliation behavior:
  - active users trigger `_reconcile_user_to_outbound_providers(..., reason="manual_access_removed")`
- Related persistence areas:
  - provisioned access
  - audit events
  - provider-action / projection state through outbound reconciliation

## Sync and status methods

### `sync_provider(...)`

- Purpose: run inbound sync, outbound sync, or both for one provider.
- Major inputs: `provider_id`, optional `direction` (`inbound`, `outbound`, or `both`), optional `actor`, `occurred_at`.
- Major outputs:
  - always includes `{"provider": "<provider>"}` at the top level
  - includes `inbound` and/or `outbound` summaries depending on `direction`
- Important side effects:
  - inbound sync fetches provider users, groups, and memberships
  - inbound sync links external identities, merges authority-controlled fields, replaces provider-sourced relationships and memberships, and recalculates drift
  - outbound sync stages provider actions, processes the provider-action queue, updates projection bindings, and recalculates drift
- Audit behavior:
  - helper methods append `SYNC_RUN_STARTED`
  - helper methods append `SYNC_RUN_COMPLETED` or `SYNC_RUN_FAILED`
  - outbound queue processing appends `PROVIDER_ACTION_QUEUED` and `PROVIDER_ACTION_RESULT`
- Reconciliation behavior:
  - this is the reconciliation entry point for provider sync
  - outbound sync is idempotency-aware through provider action records and idempotency keys
- Related persistence areas:
  - external identity links
  - users and field-source records
  - groups, memberships, and relationships
  - sync states
  - drift records
  - provider actions
  - projection bindings
  - audit events

### `sync_all_providers(...)`

- Purpose: run `sync_provider(...)` for each configured connector.
- Major inputs: optional `actor`, `occurred_at`.
- Major outputs: `{"providers": [<sync summary>, ...]}` sorted by provider id.
- Important side effects: same provider-sync side effects as `sync_provider(...)`, repeated for each enabled provider.
- Audit behavior: inherited from each `sync_provider(...)` call.
- Reconciliation behavior: inherited from each `sync_provider(...)` call.
- Related persistence areas: same areas as `sync_provider(...)`.

### `list_sync_status()`

- Purpose: return a consolidated read model for sync and drift visibility.
- Major inputs: none.
- Major outputs:
  - `connector_health`
  - `sync_states`
  - `provider_action_backlog`
  - `provider_actions`
  - `drift_records`
  - `open_drift_count`
- Important side effects: none.
- Audit behavior: none.
- Reconciliation behavior: none.
- Related persistence areas:
  - sync states
  - provider actions
  - drift records
  - connector health checks

### `list_connector_health()`

- Purpose: read live connector health summaries for enabled providers.
- Major inputs: none.
- Major outputs: list of connector health dicts.
- Important side effects: none beyond connector health checks.
- Audit behavior: none.
- Reconciliation behavior: none.
- Related persistence areas: none directly; reads connector state only.

## Read and lookup methods

### `get_user_state(user_id)`

- Purpose: return the main control-plane view of a user.
- Major inputs: `user_id`.
- Major outputs:
  - `user`
  - `active_grants`
  - `effective_access`
  - `relationship_derived_access`
  - `linked_identities`
  - `field_sources`
  - `group_memberships`
  - `relationships`
  - `inverse_relationships`
  - `drift_records`
  - `projection_bindings`
  - `provider_actions`
  - `sync_states` relevant to linked providers
- Important side effects: none.
- Audit behavior: none.
- Reconciliation behavior: none.
- Related persistence areas:
  - users
  - provisioned access
  - external identity links and field sources
  - group memberships and relationships
  - drift records
  - projection bindings
  - provider actions
  - sync states

### `list_users()`

- Purpose: list all users without the richer search envelope.
- Major inputs: none.
- Major outputs: list of user dicts from the store.
- Important side effects: none.
- Audit behavior: none.
- Reconciliation behavior: none.
- Related persistence areas: users.

### `search_users(...)`

- Purpose: return filtered and paginated user lookup results for the UI.
- Major inputs: optional filters for `user_id`, `name`, `email`, `role`, `status`, `department`, `manager`, `linked_provider`, plus `page` and `per_page`.
- Major outputs: filter echo, paginated `users`, counts, and pagination metadata.
- Important side effects: none.
- Audit behavior: none.
- Reconciliation behavior: none.
- Related persistence areas: users and external identity links.

### `list_roles()`

- Purpose: return configured roles and their baseline access.
- Major inputs: none.
- Major outputs: list of role dicts with `role_id`, `description`, and `baseline_access`.
- Important side effects: none.
- Audit behavior: none.
- Reconciliation behavior: none.
- Related persistence areas: configuration only.

### `list_break_glass_options()`

- Purpose: return the configured set of allowed break-glass permissions.
- Major inputs: none.
- Major outputs: list of permission-grant dicts.
- Important side effects: none.
- Audit behavior: none.
- Reconciliation behavior: none.
- Related persistence areas: configuration only.

### `list_applications()`

- Purpose: return configured applications and permission-model details.
- Major inputs: none.
- Major outputs: app id, display name, legacy permissions, and scoped-resource definitions.
- Important side effects: none.
- Audit behavior: none.
- Reconciliation behavior: none.
- Related persistence areas: configuration only.

### `show_audit(...)`

- Purpose: return recent audit events with optional filters.
- Major inputs: optional `limit`, `event_type`, `actor`, `subject_id`.
- Major outputs: list of audit event dicts.
- Important side effects: none.
- Audit behavior: none beyond reading audit data.
- Reconciliation behavior: none.
- Related persistence areas: audit events.

### `verify_audit()`

- Purpose: verify the append-only audit chain.
- Major inputs: none.
- Major outputs: `{"audit_chain_valid": true|false}`.
- Important side effects: none.
- Audit behavior: none.
- Reconciliation behavior: none.
- Related persistence areas: audit events.

## Group, org-unit, permission, and compare methods

These methods are also part of the operator-facing internal API because the current Web UI calls them directly.

### Org units

| Method | Purpose | Major outputs | Important side effects | Audit behavior | Provider/reconciliation effects |
| --- | --- | --- | --- | --- | --- |
| `list_org_units()` | Return org units for filters and edit forms. | Org-unit list with counts and `is_editable`. | None. | None. | None. |
| `get_org_unit_state(org_unit_id)` | Return one org unit with parent, children, and related groups. | Rich org-unit state dict. | None. | None. | None. |
| `create_org_unit(...)` | Create a control-plane-managed org unit. | `get_org_unit_state(...)`. | Persists a new org unit. | Appends `ORG_UNIT_CREATED`. | None. |
| `update_org_unit(...)` | Update an editable control-plane-managed org unit. | `get_org_unit_state(...)`. | Updates org-unit metadata if changed. | Appends `ORG_UNIT_UPDATED` when changes exist. | None. |

### Groups

| Method | Purpose | Major outputs | Important side effects | Audit behavior | Provider/reconciliation effects |
| --- | --- | --- | --- | --- | --- |
| `list_groups(...)` | Return filtered and paginated group summaries. | Filter echo, paginated `groups`, counts, pagination. | None. | None. | None directly. |
| `get_group_state(group_id)` | Return one group's metadata, memberships, mappings, relationships, projection, and drift. | Rich group state dict. | None. | None. | None directly. |
| `create_group(...)` | Create a control-plane-managed canonical group. | `get_group_state(...)`. | Persists a new group. | Appends `GROUP_CREATED`. | None directly. |
| `update_group(...)` | Update an editable control-plane-managed group. | `get_group_state(...)`. | Updates group metadata if changed. | Appends `GROUP_UPDATED` when changes exist. | None directly. |
| `patch_group(...)` | Apply a partial group update through the canonical group-edit flow. | `get_group_state(...)`. | Resolves omitted fields from current state before delegating to `update_group(...)`. | Inherited from `update_group(...)`. | None directly. |
| `add_group_member(...)` | Add a manual direct user or nested-group membership. | `get_group_state(...)`. | Persists a manual membership. | Appends `GROUP_MEMBER_ADDED`. | None directly. |
| `remove_group_member(...)` | Remove a manual direct membership. | `get_group_state(...)`. | Deletes a manual membership. | Appends `GROUP_MEMBER_REMOVED`. | None directly. |

### Permissions and resources

| Method | Purpose | Major outputs | Important side effects | Audit behavior | Provider/reconciliation effects |
| --- | --- | --- | --- | --- | --- |
| `list_permissions(**filters)` | Alias for `search_permissions(...)`. | Same as `search_permissions(...)`. | None. | None. | None. |
| `search_permissions(...)` | Return filtered permission records for operator views. | Filter echo, `view`, `views`, paginated `permissions`, counts, `resource_catalog`. | None. | None. | None directly. |
| `search_resources(...)` | Return filtered canonical resource records. | `{"filters": ..., "resources": [...]}`. | None. | None. | None. |
| `update_resource_metadata(...)` | Update editable canonical resource metadata. | `{"resource": {...}}`. | Persists updated resource metadata when changed. | Appends `RESOURCE_UPDATED` when changes exist. | None directly. |

### Compare workflows

| Method | Purpose | Major outputs | Important side effects | Audit behavior | Provider/reconciliation effects |
| --- | --- | --- | --- | --- | --- |
| `compare_entities(...)` | Dispatch supported compare modes for the UI. | Comparison payload for the requested mode. | None. | None. | None directly. |
| `compare_user_access(...)` | Compare two users across profile, access, group, relationship, and drift state. | Comparison payload with attribute, permission, group, relationship, and drift diffs. | None. | None. | None directly. |
| `compare_user_to_role_baseline(...)` | Compare a user's effective access against a role baseline. | Comparison payload. | None. | None. | None directly. |
| `compare_user_to_provider_state(...)` | Compare canonical user state to the last linked provider snapshot. | Comparison payload. | None. | None. | Reads linked identity and provider-related state. |
| `compare_group_membership(...)` | Compare two groups across metadata, membership, relationships, and drift. | Comparison payload. | None. | None. | Reads projection-related state. |
| `compare_user_to_projection(...)` | Compare a user's effective access to desired projection targets for a provider. | Comparison payload. | None. | None. | Reads projection rules, bindings, and drift state. |

## Relationship to the CLI and Web UI

- The CLI exposes only a subset of the service API and serializes results as JSON.
- The Web UI exercises a broader set of read and mutation methods, especially for groups, org units, permissions, compare workflows, and sync operations.
- The service layer is the right place to look when reconciling current behavior across the CLI, Web UI, and `/api/v1`, because the route handlers in `web.py` are intentionally thin.

## What this documentation does not claim

- It does not claim that `IdentityLifecycleService` is stable for third-party embedding.
- It does not claim that method return shapes are frozen.
- It does not claim that `/api/v1` should mirror these methods one-to-one.
