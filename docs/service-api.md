# Descartes Internal Service API

## What this is

`IdentityLifecycleService` is the in-process control-plane API for this repository. The CLI, the server-rendered web UI, and `/api/v1` all delegate to this service instead of implementing lifecycle or reconciliation logic directly.

## Problem space

This repository has multiple operator surfaces but one control-plane model. Contributors need a single reference for where lifecycle state changes, access reconciliation, provider projection, audit writes, and operator read models actually happen. Without that boundary, route handlers and command handlers become the apparent source of behavior even though they are thin adapters.

## Design approach

The service layer is explicit by design.

- `build_service(...)` in `src/descartes/bootstrap.py` wires configuration, store, provisioner, IAM config, and connectors.
- `build_service(...)` validates catalog and IAM configuration versions. The web app loads `operator_auth.yaml` when no custom principal resolver is supplied.
- `build_service(...)` now also wires the default `ProviderActionRunner`, and the worker runtime uses that same seam for queued provider execution.
- `initialize()` delegates schema setup to the store.
- State-changing methods validate inputs, use store transactions, emit audit events, and trigger reconciliation where required.
- Provider sync methods own linking, field authority merges, drift recalculation, projection binding updates, and provider action staging. Outbound execution no longer runs inline during sync in this phase.
- Scheduled maintenance uses the same service layer through `run_scheduler_cycle(...)`, which drives existing expiry and sync methods instead of creating a second maintenance stack.
- In real integration mode, the Okta connector can execute queued group membership reconciliation against a live API while the rest of provider behavior stays on the fake local adapters.
- Return values are internal Python payloads for templates, CLI serialization, and route handlers. They are not versioned external contracts.

Common behavior:

- Validation failures raise `IdentityLifecycleError` subclasses such as `DomainValidationError` and `NotFoundError`.
- Audit records are appended through `self.store.append_audit_event(...)`.
- Active-user mutations commonly call `_reconcile_user_to_outbound_providers(...)` after the primary transaction.
- Persistence touched by this service includes users, grants, audit events, external identity links, groups, org units, resources, relationships, sync state, drift state, projection bindings, and provider actions.

## Key capabilities

- Canonical lifecycle management for users.
- Durable access management for role, manual, relationship-derived, and break-glass grants.
- Provider sync, projection, and drift inspection.
- Group, org-unit, resource, and comparison workflows for the operator UI.
- Audit inspection and append-only verification.

## Architecture

The service is the control-plane boundary inside the process.

```text
build_service(...)
  -> IdentityLifecycleService
    -> catalog / iam_config
    -> SQLite store
    -> mock provisioner
    -> provider connectors
    -> provider action runner
    -> directory -> enrollment rules, bindings, delivery jobs
```

This organization keeps domain rules, persistence, and provider concerns behind a single application boundary. It also allows the CLI, UI, and `/api/v1` to share reconciliation behavior, audit behavior, and read-model generation without route-specific branching.

Flask resolves an authenticated `OperatorPrincipal` and uses its actor for audit attribution. Operator routes require `reader` for reads and `operator` for writes. The portal derives a `Viewer` from the principal, the configured account mapping and active user status. Management authority comes from the specific group assignment.

### Directory operations

The service exposes a `directory` object. These operations live in `application/directory.py` and share the service store. They are separate from the lifecycle method inventory below.

- `profile(uid)` combines the canonical user, manager chain and optional provider metadata. Each optional field uses the first nonblank value in configured order, defaulting to Entra then Okta.
- `command(viewer, action, data)` runs authorization and writes in one SQLite transaction. It returns a request ID, delivery ID, membership preview or status. Administrators call `review` with a creation request ID before approving. The version binds the request, route, targets and membership impact. The portal handles `parse` and `matches` separately. See the [action reference](directory.md#routes-and-connectors).
- `preview(gid, rule)` returns added and removed user IDs plus a version derived from group ID, revision, expression, current members and proposed members. Publication recomputes the version, including when an administrator approves a reviewed edit.
- `reconcile(gid)` updates membership sources, marks pending joins fulfilled when membership already exists and stages changes for the bound permission.
- `work()` refreshes enrollment and processes due delivery jobs. Only unfiltered `run_worker_cycle()` calls it. Canonical user creation, profile and role changes, termination and reactivation call `refresh_enrollments()` inside the existing transaction. The [runtime guide](../architecture/runtime-topology.md) distinguishes directory deliveries from provider actions.

## Usage

Use this file when tracing behavior from an operator interface back to the implementation. The CLI covers only part of this surface. The web UI uses a broader set of read and mutation methods, especially for groups, compare flows, and sync inspection.

Bootstrap:

- `build_service(...)` checks schema compatibility before constructing the service and registering configured ticket destinations. Empty databases bootstrap automatically. Existing older databases require explicit migration.

### Lifecycle and access methods

| Method | Purpose | Key outputs | Notable side effects |
| --- | --- | --- | --- |
| `initialize()` | Ensure the backing schema exists. | `None`. | Delegates schema initialization to the store. |
| `create_user(...)` | Create an active canonical user and apply baseline role access. | `get_user_state(user_id)`. | Persists the user, reconciles role-derived grants, records scoped resources, emits `USER_CREATED`, emits access audit events, and triggers outbound reconciliation with reason `joiner`. |
| `change_role(...)` | Change the role of an active user and reconcile baseline access. | `get_user_state(user_id)`. | Updates the stored role, adds missing role grants, revokes obsolete role grants, emits `USER_ROLE_CHANGED`, emits access audit events, and triggers outbound reconciliation with reason `mover`. |
| `terminate_user(...)` | Mark a user terminated and revoke active access. | `get_user_state(user_id)`. | Revokes active grants, updates lifecycle state, emits `USER_TERMINATED`, emits `ACCESS_REVOKED` events, and triggers outbound reconciliation with reason `leaver:<reason>`. |
| `reactivate_user(...)` | Reactivate a terminated user and restore baseline access. | `get_user_state(user_id)`. | Restores active lifecycle state, reconciles role access, emits `USER_REACTIVATED`, emits access audit events when grants change, and triggers outbound reconciliation with reason `rehire:<reason>`. |
| `grant_break_glass(...)` | Grant or extend time-bound emergency access for an active user. | `get_user_state(user_id)`. | Validates against break-glass policy, stores or updates a `BREAK_GLASS` grant, records scoped resources, emits `BREAK_GLASS_GRANTED` or `BREAK_GLASS_EXTENDED`, emits `ACCESS_GRANTED` when new, and triggers outbound reconciliation with reason `break_glass:<app_id>`. |
| `expire_access(...)` | Revoke break-glass grants whose expiry has elapsed. | `{"expired_count": <int>}`. | Revokes expired grants, emits `ACCESS_REVOKED` and `BREAK_GLASS_EXPIRED`, and reconciles each touched user with reason `break_glass_expired`. |
| `update_user_profile(...)` | Replace mutable canonical user profile fields. | `get_user_state(user_id)`. | Updates canonical fields, updates field-source records when configured, may reconcile role changes, emits `USER_PROFILE_UPDATED`, may emit `USER_ROLE_CHANGED`, emits access audit events if reconciliation changes access, and reconciles active users with reason `profile_update`. |
| `patch_user_profile(...)` | Apply a partial profile update through `update_user_profile(...)`. | `get_user_state(user_id)`. | Resolves omitted fields from current state and inherits the audit and reconciliation behavior of `update_user_profile(...)`. |
| `add_manual_permission_grant(...)` | Grant durable operator-managed access outside break-glass. | `get_user_state(user_id)`. | Validates the requested grant, stores or updates a `MANUAL` grant, records scoped resources, emits `MANUAL_PERMISSION_GRANTED` or `MANUAL_PERMISSION_UPDATED`, emits `ACCESS_GRANTED` when new, and reconciles active users with reason `manual_access_grant`. |
| `remove_manual_permission_grant(...)` | Revoke durable operator-managed access. | `get_user_state(user_id)`. | Revokes the matching manual grant, emits `MANUAL_PERMISSION_REMOVED`, emits `ACCESS_REVOKED`, and reconciles active users with reason `manual_access_removed`. |

### Sync and status methods

| Method | Purpose | Key outputs | Notable side effects |
| --- | --- | --- | --- |
| `sync_provider(...)` | Run inbound sync, outbound sync, or both for one provider. | Summary dict including `provider` plus `inbound` and or `outbound` sections. | Inbound sync links identities, merges authority-controlled fields, replaces provider-sourced relationships and memberships, and recalculates drift. Outbound sync stages provider actions, refreshes projection bindings, recalculates drift, and emits sync and provider-action audit events without executing queued actions inline. |
| `sync_all_providers(...)` | Run `sync_provider(...)` for each configured connector. | `{"providers": [<summary>, ...]}` sorted by provider id. | Repeats the same sync behavior for every enabled provider. |
| `run_worker_cycle(...)` | Run one worker pass against queued outbound actions. | `{"status": ..., "worker_id": ..., "run_id": ..., "providers": [...]}`. | Runs directory work when no provider filter is selected, claims eligible provider actions, executes queued outbound work, emits worker audit events, updates worker state, and refreshes projection and drift state as follow-on work completes. |
| `run_scheduler_cycle(...)` | Run one scheduled maintenance pass. | `{"status": ..., "scheduler_id": ..., "run_id": ..., "jobs": [...]}`. | Executes break-glass expiry and or recurring provider reconciliation through existing service methods, emits scheduler audit events, and leaves reconciliation visibility in the existing sync state model. |
| `list_sync_status()` | Return the consolidated sync and drift read model. | `connector_health`, `sync_states`, `worker_states`, `provider_action_backlog`, `provider_actions`, `drift_records`, and `open_drift_count`. | Read-only. |
| `list_connector_health()` | Return live connector health summaries for enabled providers. | List of connector health dicts. | Read-only aside from connector health probes. |

### Remediation methods

| Method | Purpose | Key outputs | Notable side effects |
| --- | --- | --- | --- |
| `retry_provider_action(...)` | Re-queue a failed or retry-scheduled provider action with explicit operator intent. | Updated provider-action dict. | Moves the action back to `pending`, preserves retry metadata, and emits `PROVIDER_ACTION_RETRY_REQUESTED`. |
| `quarantine_provider_action(...)` | Stop retrying a failed or retry-scheduled provider action until an operator explicitly requeues it again. | Updated provider-action dict. | Leaves the action in a failed terminal state with an operator-authored quarantine note and emits `PROVIDER_ACTION_QUARANTINED`. |
| `acknowledge_drift(...)` | Resolve an open drift record with an explicit operator acknowledgement reason. | Updated drift-record dict. | Marks drift as `resolved`, records the operator reason in `resolution_note`, and emits `DRIFT_RECORD_ACKNOWLEDGED`. |

### Read and lookup methods

| Method | Purpose | Key outputs | Notable side effects |
| --- | --- | --- | --- |
| `search_users(...)` | Return filtered and paginated user lookup results. | Filter echo, paginated `users`, counts, and pagination metadata. | Read-only. |
| `get_user_state(user_id)` | Return the main control-plane view of a user. | `user`, `active_grants`, `effective_access`, `relationship_derived_access`, `linked_identities`, `field_sources`, `group_memberships`, `relationships`, `inverse_relationships`, `drift_records`, `projection_bindings`, `provider_actions`, and relevant `sync_states`. | Read-only. |
| `list_users()` | Return user summaries without the richer search envelope. | List of user dicts. | Read-only. |
| `list_applications()` | Return configured applications and permission-model details. | Application metadata including display name, legacy permissions, and scoped-resource definitions. | Read-only; configuration-backed. |
| `list_roles()` | Return configured roles and baseline access. | Role dicts with `role_id`, `description`, and `baseline_access`. | Read-only; configuration-backed. |
| `list_break_glass_options()` | Return configured break-glass grant options. | List of permission grant dicts. | Read-only; configuration-backed. |
| `show_audit(...)` | Return recent audit events with optional filters. | List of audit event dicts. | Read-only. |
| `verify_audit()` | Verify the append-only audit chain. | `{"audit_chain_valid": true|false}`. | Read-only. |

### Org-unit and group methods

| Method | Purpose | Key outputs | Notable side effects |
| --- | --- | --- | --- |
| `list_org_units()` | Return org units for filters and edit forms. | Org-unit list with counts and `is_editable`. | Read-only. |
| `get_org_unit_state(org_unit_id)` | Return one org unit with parent, children, and related groups. | Rich org-unit state dict. | Read-only. |
| `create_org_unit(...)` | Create a control-plane-managed org unit. | `get_org_unit_state(...)`. | Persists a new org unit and emits `ORG_UNIT_CREATED`. |
| `update_org_unit(...)` | Update an editable control-plane-managed org unit. | `get_org_unit_state(...)`. | Updates org-unit metadata when changed and emits `ORG_UNIT_UPDATED`. |
| `list_groups(...)` | Return filtered and paginated group summaries. | Filter echo, paginated `groups`, counts, and pagination metadata. | Read-only. |
| `get_group_state(group_id)` | Return one group's metadata, memberships, mappings, relationships, projection, and drift. | Rich group state dict. | Read-only. |
| `create_group(...)` | Create a control-plane-managed canonical group. | `get_group_state(...)`. | Persists a new group and emits `GROUP_CREATED`. |
| `update_group(...)` | Update an editable control-plane-managed group. | `get_group_state(...)`. | Updates group metadata when changed and emits `GROUP_UPDATED`. |
| `patch_group(...)` | Apply a partial group update through `update_group(...)`. | `get_group_state(...)`. | Resolves omitted fields from current state and inherits `update_group(...)` audit behavior. |
| `add_group_member(...)` | Add a manual direct user or nested-group membership. | `get_group_state(...)`. | Persists a manual membership and emits `GROUP_MEMBER_ADDED`. |
| `remove_group_member(...)` | Remove a manual direct membership. | `get_group_state(...)`. | Deletes a manual membership and emits `GROUP_MEMBER_REMOVED`. |

### Permissions, resources, and compare methods

| Method | Purpose | Key outputs | Notable side effects |
| --- | --- | --- | --- |
| `list_permissions(**filters)` | Alias for `search_permissions(...)`. | Same payload as `search_permissions(...)`. | Read-only. |
| `search_permissions(...)` | Return filtered permission records for operator views. | Filter echo, `view`, `views`, paginated `permissions`, counts, and `resource_catalog`. | Read-only. |
| `search_resources(...)` | Return filtered canonical resources. | `{"filters": ..., "resources": [...]}`. | Read-only. |
| `update_resource_metadata(...)` | Update editable canonical resource metadata. | `{"resource": {...}}`. | Persists changed metadata and emits `RESOURCE_UPDATED` when the resource changes. |
| `compare_entities(...)` | Dispatch supported compare modes. | Comparison payload for the requested mode. | Read-only. |
| `compare_user_access(...)` | Compare two users across profile, access, group, relationship, and drift state. | Comparison payload with attribute, permission, group, relationship, and drift diffs. | Read-only. |
| `compare_user_to_role_baseline(...)` | Compare a user's effective access against a role baseline. | Comparison payload. | Read-only. |
| `compare_user_to_provider_state(...)` | Compare canonical user state to the last linked provider snapshot. | Comparison payload. | Read-only; inspects linked identity and provider-related state. |
| `compare_group_membership(...)` | Compare two groups across metadata, membership, relationships, and drift. | Comparison payload. | Read-only. |
| `compare_user_to_projection(...)` | Compare a user's effective access to desired projection targets for a provider. | Comparison payload. | Read-only; inspects projection rules, bindings, and drift state. |

## Tradeoffs and limitations

- This is an internal API. Method shapes are useful for contributors but are not stable third-party contracts.
- The service returns UI-friendly and CLI-friendly Python payloads rather than strongly versioned schemas.
- Reconciliation and sync behavior are centralized here, which keeps interfaces thin but makes this class the main place where behavioral complexity accumulates.
- Scheduler execution is intentionally small in this phase. It automates expiry and recurring sync, but it does not replace the separate worker runtime for queued outbound actions.
- Real provider behavior is intentionally narrow in this phase. Only the Okta group membership reconciliation path can be live, and the rest of provider reads and mutations remain simulated.
- Operator auth is intentionally minimal in this phase. It is local Basic auth backed by configuration, not SSO or federation.
- Config compatibility is intentionally narrow in this phase. YAML files are version-checked at startup, but there is no config migration tool yet.
- `/api/v1` intentionally exposes only part of this surface.

## Future work

- Split the service if reconciliation, projection, or operator read models outgrow a single application boundary.
- Add scheduled maintenance around the existing service methods for break-glass expiry and recurring reconciliation.
- Keep public HTTP contracts narrower than this internal method surface.
- Add deeper typed response objects only if that reduces ambiguity without duplicating the current service boundary.
