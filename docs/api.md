# JSON REST API

## Purpose and scope

This repository exposes a versioned JSON REST API beside the existing CLI and server-rendered Flask UI.

The API exists to provide a clean programmatic control-plane interface for the same IAM workflows already implemented in the application service:

- canonical users and lifecycle changes
- canonical groups and memberships
- effective and direct permission views
- durable manual permission grants
- canonical resource metadata
- compare workflows
- provider sync operations
- audit inspection and verification

Important scope notes:

- The API is additive. It does not replace the HTML operator console.
- Route handlers call `IdentityLifecycleService`; they do not bypass the service layer or talk directly to the store.
- This API documents only `/api/v1/...`.
- The CLI and server-rendered UI inventory remains documented in [`interface-inventory.md`](./interface-inventory.md).
- The internal in-process service surface remains documented in [`service-api.md`](./service-api.md).

## Base URL and versioning

- Base path: `/api/v1`
- Versioning model: path versioning
- Content type: JSON request and response bodies

Example local base URL:

```text
http://127.0.0.1:8000/api/v1
```

## JSON conventions

### Successful reads

- Detail reads return JSON objects directly.
- Collection reads return an object with an `items` array plus filter and pagination metadata where applicable.

### Mutations

- Mutations return the updated resource state or the service result for the affected control-plane object.
- `POST /users` and `POST /groups` return `201 Created`.
- Other mutations currently return `200 OK`.

### Errors

Errors use a consistent structure:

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

- `400` for malformed requests and domain validation failures
- `404` for missing records and unknown API paths
- `405` for unsupported methods
- `409` for other service-layer conflicts
- `500` for unexpected failures

## Authentication and security assumptions

This API is currently local and demo-oriented.

- No production-grade authentication or authorization layer is implemented for `/api/v1`.
- API routes are intentionally separated from the browser form routes.
- Browser CSRF protection remains in place for the HTML UI, while `/api/v1` uses JSON requests and does not depend on the browser CSRF token flow.

If stronger authentication is added later, it should be documented as a change to the API contract rather than inferred from the current demo behavior.

## Route groups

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

- The permission grant routes are for durable `manual` grants, not break-glass access.
- Resource patching is limited to editable metadata such as display name, org-unit linkage, external resource ID, and attributes.

### Compare

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/compare` | Run a supported comparison workflow. |

Request shape:

```json
{
  "mode": "user_vs_user",
  "left": {"type": "user", "id": "u1001"},
  "right": {"type": "user", "id": "u1002"}
}
```

Current supported modes:

- `user_vs_user`
- `user_vs_role_baseline`
- `user_vs_provider_linked_state`
- `group_vs_group`
- `effective_access_vs_projection`

Response shape:

- `mode`
- `left`
- `right`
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
- `sync/all` currently uses the existing service behavior for all configured providers.

### Audit

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/audit` | List recent audit events with filters. |
| `GET` | `/api/v1/audit/verify` | Verify the immutable audit hash chain. |

## Relationship to the CLI and HTML UI

- The CLI remains available for local scripted flows and demos.
- The Flask UI remains the browser-oriented operator console.
- `/api/v1` is the supported JSON HTTP surface implemented in this repo.
- All three interfaces rely on the same `IdentityLifecycleService`.

## What is exposed programmatically vs. still UI-only

Exposed under `/api/v1`:

- user search, read, patch, role change, termination, and reactivation
- group search, read, patch, and membership edits
- permission search and durable manual grant management
- canonical resource listing and limited metadata edits
- compare workflows
- sync status and sync triggers
- audit reads and audit verification

Still UI-only in this repository:

- server-rendered overview, detail, and operator-console pages
- break-glass grant creation
- break-glass expiry processing
- org-unit create and edit flows

## Limitations

- No production authentication or authorization is implemented for the API.
- No cursor-based pagination is implemented; current list routes use page/per-page metadata from the existing service layer.
- No dedicated single-resource read route exists for canonical resources today; the current resource API exposes listing plus metadata patching.
- The API remains intentionally close to the current control-plane implementation rather than inventing broader unsupported workflows.

## Machine-readable specification

The implemented `/api/v1` surface is defined in [`openapi.yaml`](./openapi.yaml).
