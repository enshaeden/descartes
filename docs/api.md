# Descartes JSON API

## What this is

This document describes the versioned JSON API exposed under `/api/v1`. It is the programmatic interface for the same control-plane behavior used by the CLI and the server-rendered web UI.

The [directory guide](directory.md) documents the employee routes under `/api/v1/directory`, including request fields and authorization.

## Problem space

Operators and local automation need an HTTP surface for lifecycle and reconciliation workflows without coupling to internal Python method shapes or browser-oriented form routes. The API exists to expose the implemented control-plane behavior without widening the system boundary beyond what the service already supports.

## Design approach

The API stays close to the service layer and avoids route-local business logic.

- The portal uses `service.directory` for directory commands. Operator routes call `IdentityLifecycleService`.
- Versioning uses the path prefix `/api/v1`.
- Request and response bodies use JSON.
- Error responses use a consistent object shape.
- HTML operator routes and `/api/v1` routes are documented separately.

JSON conventions:

- Detail reads return a JSON object.
- Operator collection reads return an object with an `items` array and filter or pagination metadata where applicable.
- `POST /users` and `POST /groups` return `201 Created`.
- Other mutations currently return `200 OK`.

Most errors follow this shape. Directory rule parsing and command authorization can return a string in `error` instead. An early permission check can return an HTML 403 response.

```json
{
  "error": {
    "code": "validation_error",
    "message": "Field 'name' is required.",
    "details": {}
  }
}
```

Typical status mapping:

- `400` for malformed requests and validation failures.
- `404` for missing records and unknown API paths.
- `405` for unsupported methods.
- `409` for service-layer conflicts.
- `500` for unexpected failures.

## Key capabilities

- User lifecycle reads and mutations.
- Group reads and membership management.
- Durable manual permission grant management.
- Canonical resource listing and metadata updates.
- Comparison workflows.
- Provider sync status and sync triggers.
- Narrow remediation flows for failed provider actions and open drift.
- Audit reads and audit verification.

## Architecture

The API is one interface over a shared control-plane implementation.

```text
/api/v1 route
  -> Flask handler
    -> IdentityLifecycleService
      -> store, policy, reconciliation, audit, connectors
```

Boundary notes:

- `/api/v1` is the supported JSON HTTP surface in this repository.
- The CLI and HTML UI call the same service layer.
- HTML routes remain browser-oriented operator flows and are not part of this API contract.
- The internal in-process method surface is documented in [`service-api.md`](./service-api.md).

## Usage

Base URL:

- Base path: `/api/v1`
- Example local URL: `http://127.0.0.1:8000/api/v1`

The health probe is public. Other API routes use HTTP Basic authentication. Operator reads require `reader` and writes require `operator`. The directory also accepts active mapped employees. JSON requests do not use browser CSRF tokens.

### Directory

| Method | Path | Result |
| --- | --- | --- |
| GET | `/api/v1/directory?q=jane` | Up to 20 user and group hits under `results`. A missing or blank query returns an empty array. |
| POST | `/api/v1/directory/{action}` | A JSON command result, rule inspection or membership preview. |

Search matches substrings of IDs, names and user email. Exact IDs rank first, then name prefixes. Each hit contains `kind`, `id`, `name` and `detail` (email for users, null for groups).

Use the [action table](directory.md#routes-and-connectors) for required fields and the [OpenAPI contract](openapi.yaml) for JSON types. Send a JSON object. The server resolves the actor from the login. For example, as Jane in a fresh demo, send the following body to `POST /api/v1/directory/join`.

```json
{"group_id":"app-slack-workspace-admin"}
```

A successful submission returns HTTP 200 with a numeric `request_id` and `status` of `pending`. A group manager can send that ID and `"decision":"approved"` to `POST /api/v1/directory/decide`. Review requests in the [WebGUI](directory.md#test-the-three-roles). There is no JSON request-list endpoint. Approval records local membership. Check delivery separately.

For a new application group, the administrator first sends `{"id":5}` to `POST /api/v1/directory/review`, substituting the pending request ID. Check the returned `proposal`, `route`, `live_projection`, `targets` and `initial_members`. Submit the returned `version` with `id` and `decision` to `POST /api/v1/directory/decide`. If the review expires, load and inspect the new review before approving. Older clients that omit this field cannot approve group creation. Other decisions still use just the ID and decision.

The OpenAPI document lists each directory action as a separate path with its own required fields. The client URLs remain the same. Directory rule expressions accept up to 1,000 characters.

Duplicate pending requests, stale creation or rule reviews and blocked activation return 400. Missing credentials return 401. A signed-in user without the required authority receives 403.


### Health

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/healthz` | Versioned API health probe. |

### Users

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/users` | List users with filtering and pagination. |
| `POST` | `/api/v1/users` | Create a canonical user. |
| `GET` | `/api/v1/users/{user_id}` | Return full user state. |
| `PATCH` | `/api/v1/users/{user_id}` | Partially update mutable user profile fields. |
| `POST` | `/api/v1/users/{user_id}/role` | Change the user role through the service layer. |
| `POST` | `/api/v1/users/{user_id}/terminate` | Terminate a user and revoke active access. |
| `POST` | `/api/v1/users/{user_id}/reactivate` | Reactivate a terminated user. |

### Groups

Operator group detail returns `is_editable` for metadata and `membership_editable` for legacy membership changes. The `direct_members` list groups records by user and includes a `sources` array. The `memberships` list retains individual source records. Enrolled groups require the directory workflow for membership changes.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/groups` | List groups with filtering and pagination. |
| `POST` | `/api/v1/groups` | Create a canonical group. |
| `GET` | `/api/v1/groups/{group_id}` | Return full group state. |
| `PATCH` | `/api/v1/groups/{group_id}` | Partially update mutable group metadata. |
| `POST` | `/api/v1/groups/{group_id}/members` | Add a direct user or nested-group member. |
| `DELETE` | `/api/v1/groups/{group_id}/members` | Remove a manual direct member. |

### Permissions and resources

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/permissions` | List effective or source-specific permission records. |
| `POST` | `/api/v1/permissions/grants` | Add a durable manual permission grant. |
| `DELETE` | `/api/v1/permissions/grants` | Remove a durable manual permission grant. |
| `GET` | `/api/v1/resources` | List canonical resources used by permission workflows. |
| `PATCH` | `/api/v1/resources/{resource_id}` | Update editable canonical resource metadata. |

Notes:

- Permission grant routes manage durable `manual` grants, not break-glass access.
- Resource patching is limited to editable metadata such as display name, org-unit linkage, external resource ID, and attributes.

### Compare

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/compare` | Run a supported comparison workflow. |

Example request:

```json
{
  "mode": "user_vs_user",
  "left": {"type": "user", "id": "u1001"},
  "right": {"type": "user", "id": "u1002"}
}
```

Supported modes:

- `user_vs_user`
- `user_vs_role_baseline`
- `user_vs_provider_linked_state`
- `group_vs_group`
- `effective_access_vs_projection`

Response groups:

- `field_differences`
- `permission_differences`
- `group_differences`
- `relationship_differences`
- `drift_differences`

Each diff group returns `shared`, `only_left`, `only_right`, and `mismatched`.

### Sync

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/sync/status` | Return connector health, sync state, backlog, and drift. |
| `POST` | `/api/v1/sync/providers/{provider_id}` | Run sync for one provider. |
| `POST` | `/api/v1/sync/all` | Run sync for every configured provider. |

Notes:

- Provider sync accepts `direction` values `inbound`, `outbound`, or `both`.
- `sync/all` uses the same service behavior as repeated single-provider sync calls.

### Remediation

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/provider-actions/{action_id}/retry` | Re-queue a failed or retry-scheduled provider action with a required reason. |
| `POST` | `/api/v1/provider-actions/{action_id}/quarantine` | Stop retrying a failed or retry-scheduled provider action with a required reason. |
| `POST` | `/api/v1/drift/{drift_id}/acknowledge` | Resolve an open drift record with an acknowledgement reason. |

Notes:

- Remediation routes are intentionally small and auditable.
- Provider-action remediation returns the updated durable outbox record.
- Drift acknowledgement returns the updated drift record with its resolution note.

### Audit

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/audit` | List recent audit events with filters. |
| `GET` | `/api/v1/audit/verify` | Verify the immutable audit hash chain. |

Programmatic scope versus UI-only behavior:

- Exposed under `/api/v1`: users, groups, permission grants, resources, compare, sync, remediation, and audit.
- Still UI-only: break-glass grant creation, break-glass expiry processing, and org-unit create or edit flows.

The machine-readable specification is in [`openapi.yaml`](./openapi.yaml).

## Tradeoffs and limitations

- API auth is intentionally local-only Basic auth with static role assignment from configuration.
- Remediation is intentionally limited to retry or quarantine for failed provider actions and acknowledgement for open drift.
- Pagination uses the current page and per-page service model rather than cursor-based iteration.
- There is no single-resource read route for canonical resources.
- The API intentionally reflects the implemented control plane instead of describing broader workflows that do not exist in the service layer.

## Future work

- Replace the local Basic auth model only if the API boundary needs a stronger operated-system identity layer.
- Expand resource-specific reads if resource workflows become more central to external automation.
- Continue narrowing the API to stable contracts where the internal service surface is intentionally broader.
