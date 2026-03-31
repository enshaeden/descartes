# identity-lifecycle-lab

`identity-lifecycle-lab` is a local identity lifecycle and IAM control-plane simulator. It includes joiner, mover, leaver, and rehire workflows; RBAC + ReBAC evaluation; bi-directional Okta and Microsoft Entra ID sync; provider projection; immutable audit logging; and SQLite-backed state.

The implementation is intentionally vendor-neutral. It uses general IAM concepts that are common across Okta, Entra ID, Google Workspace, GitHub, Jira, and PagerDuty style environments without copying any employer-specific workflows or data.

The access model uses `app + optional resource scope + permission`. GitHub repository access, Jira project access, and Okta application access all use that same core shape.

## Why this project exists

IT and Systems Engineers are often expected to automate lifecycle tasks that touch HR-driven onboarding, role-based access changes, termination revocation, privileged access controls, and audit evidence. This repo packages those concerns into a small but realistic service with:

- clean architecture boundaries between domain, application, and infrastructure
- YAML-driven RBAC policy
- YAML-driven field authority, provider projection, and relationship policy
- SQLite-backed state storage
- durable outbound provider action queue with retry state
- append-only audit events with trigger-based immutability and hash chaining
- a local web client for interactive lifecycle flows, plus CLI commands for scripted demos
- automated tests covering baseline access, provider linking, sync, projection, ReBAC, migration, deprovisioning, break-glass expiry, and audit behavior

## Architecture

```text
Web client / CLI
  -> application service
    -> domain policy model
    -> canonical identity + relationship model
    -> provider connectors + projection engine
    -> SQLite identity store
    -> mock SaaS provisioner
    -> immutable audit log
```

Key runtime components:

- `src/identity_lifecycle_lab/domain/`: immutable domain types and RBAC catalog logic
- `src/identity_lifecycle_lab/application/`: lifecycle orchestration, sync, and relationship-aware authorization
- `src/identity_lifecycle_lab/infrastructure/`: YAML loading, SQLite persistence, mock provisioning target, and provider connectors
- `config/`: application catalog, role baselines, break-glass policy, and IAM control-plane config
- `data/`: sample users for demo import
- `docs/`: interface and internal service documentation
- `architecture/decisions.md`: design decisions, tradeoffs, rollback approach, and limitations

## Repository layout

```text
identity-lifecycle-lab/
├── architecture/
│   └── decisions.md
├── config/
│   ├── apps.yaml
│   ├── iam.yaml
│   ├── policies.yaml
│   └── roles.yaml
├── data/
│   └── sample_users.json
├── docs/
│   ├── api.md
│   ├── interface-inventory.md
│   ├── openapi.yaml
│   └── service-api.md
├── scripts/
│   └── run_demo.sh
├── src/
│   └── identity_lifecycle_lab/
│       ├── application/
│       ├── domain/
│       ├── infrastructure/
│       ├── bootstrap.py
│       ├── cli.py
│       ├── logging_utils.py
│       ├── static/
│       ├── templates/
│       └── web.py
├── tests/
├── pyproject.toml
└── README.md
```

## Quick start

Create a virtual environment, install the package, initialize a fresh database, and launch the local Web client:

```bash
cd identity-lifecycle-lab
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m identity_lifecycle_lab init-db
identity-lifecycle-lab-web --db-path state/identity-lifecycle-lab.db --port 8000
```

Then open `http://127.0.0.1:8000`.

The default database path is `state/identity-lifecycle-lab.db`. Override it with `--db-path` when needed.

By default the CLI and web entry points read configuration from `config/` and expect `apps.yaml`, `roles.yaml`, `policies.yaml`, and optional `iam.yaml`.

If you prefer the module entry point instead of the installed script:

```bash
python -m identity_lifecycle_lab.web --db-path state/identity-lifecycle-lab.db --port 8000
```

## Operator console

The Flask UI is organized as a server-rendered operator console rather than a single dashboard page. The primary navigation is:

- `Overview`: lightweight status, connector posture, queued work, recent audit activity, and workflow entry points
- `Users`: search-first user lookup with a secondary create-user panel and a dedicated user detail console
- `Groups`: group lookup, org-unit registry, and membership-management entry points
- `Permissions`: access search, durable manual grant edits, and separate staged break-glass flow
- `Compare`: side-by-side comparison workspace for users, groups, roles, provider-linked state, and projection
- `Sync`: provider reconciliation controls, connector health, backlog, and drift review
- `Audit`: append-only evidence search plus audit-chain verification

The UI is intentionally lookup-first:

- Overview stays lightweight and does not duplicate every operational table.
- User and group detail pages keep primary actions obvious and move advanced control-plane state lower on the page.
- Break-glass uses a staged flow: choose application, then scope if needed, then permission, then duration and request context.
- Advanced state such as field sources, projection bindings, provider actions, and drift remains visible but does not compete with the primary edit workflow.

## Interface documentation

The current interface surface is documented explicitly in:

- [`docs/api.md`](docs/api.md): human-readable guide to the versioned JSON REST API under `/api/v1`
- [`docs/openapi.yaml`](docs/openapi.yaml): machine-readable OpenAPI description of the implemented `/api/v1` routes
- [`docs/interface-inventory.md`](docs/interface-inventory.md): CLI command inventory and server-rendered Flask UI route inventory
- [`docs/service-api.md`](docs/service-api.md): the internal `IdentityLifecycleService` method surface used by the CLI, Web UI, and JSON API

Current interface boundaries:

- the CLI remains available for local scripted workflows
- the Flask app exposes both the server-rendered operator UI and the versioned `/api/v1` JSON API
- the application service remains the internal control-plane API inside the process

## CLI demo flows

If you want scripted examples after the Web client is running, use the CLI commands below.

Import sample users and inspect their baseline access:

```bash
python -m identity_lifecycle_lab import-users --file data/sample_users.json
python -m identity_lifecycle_lab show-user --user-id u1001
```

Run provider sync to ingest or project canonical state:

```bash
python -m identity_lifecycle_lab sync-provider --provider okta --direction inbound
python -m identity_lifecycle_lab sync-provider --provider entra --direction outbound
python -m identity_lifecycle_lab show-sync-status
```

Run a mover event:

```bash
python -m identity_lifecycle_lab change-role --user-id u1001 --new-role platform_engineer --actor manager.approval
python -m identity_lifecycle_lab show-user --user-id u1001
```

Grant temporary break-glass access:

```bash
python -m identity_lifecycle_lab grant-break-glass \
  --user-id u1002 \
  --app github \
  --resource-type repository \
  --resource-id acme/platform-api \
  --permission manage \
  --hours 2 \
  --requested-by incident.commander \
  --reason "P1 identity outage"
```

Expire any break-glass grants whose time window has elapsed:

```bash
python -m identity_lifecycle_lab expire-access
```

Terminate a user and verify access is fully revoked:

```bash
python -m identity_lifecycle_lab terminate-user \
  --user-id u1003 \
  --actor hr.workflow \
  --reason "employment ended"
python -m identity_lifecycle_lab show-user --user-id u1003
```

Reactivate a previously terminated user:

```bash
python -m identity_lifecycle_lab reactivate-user \
  --user-id u1003 \
  --actor hr.workflow \
  --reason "rehire approved"
```

Inspect and verify the audit log:

```bash
python -m identity_lifecycle_lab show-audit --limit 20
python -m identity_lifecycle_lab verify-audit
```

## CLI commands

- `init-db`: create or update the SQLite schema
- `create-user`: create an active user and apply role baseline access
- `import-users`: import a JSON array of users and apply baseline access
- `change-role`: reconcile access when a user moves to a different role
- `terminate-user`: revoke all access and mark the user terminated
- `reactivate-user`: restore a terminated user and reconcile baseline access
- `grant-break-glass`: grant time-bound emergency access using `--permission` and optional scope fields; `--entitlement` remains as a legacy alias for flat permissions
- `expire-access`: revoke expired break-glass grants
- `show-user`: show identity record, active grants, and effective access
- `list-users`: show all users and statuses
- `sync-provider`: run inbound and/or outbound sync for Okta or Entra
- `sync-all-providers`: run sync for every enabled provider
- `show-sync-status`: show connector health, sync state, and drift summary
- `show-audit`: return recent audit records
- `verify-audit`: validate the audit hash chain

## Configuration model

RBAC and the new IAM control-plane behavior are driven from YAML rather than hardcoded logic.

- `config/apps.yaml` defines each application's permission model
- `config/roles.yaml` maps each role to baseline access
- `config/policies.yaml` defines break-glass guardrails such as max duration and allowed privileged grants
- `config/iam.yaml` defines provider seeds, field authority, provider projection rules, inbound group mappings, and relationship-derived grant rules

The repo previously modeled access as a flat `app + entitlement` pair. The current internal model is:

- `app`
- `resource_type` and `resource_id` for scoped permissions
- `permission`
- `source`, timestamps, request context, and optional attributes on provisioned grants

Current YAML uses a generic `permission` field for both flat and scoped entries. GitHub is now modeled as a scoped application:

```yaml
- app: github
  resource_type: repository
  resource_id: acme/platform-api
  permission: write
```

Jira now demonstrates a mixed model in a single app definition: global flat permissions can still exist alongside project-scoped permissions.

```yaml
- app: jira
  permission: audit_reader

- app: jira
  resource_type: project
  resource_id: PLATFORM
  permission: administer
```

Okta now demonstrates a non-repository, non-project resource type using application-scoped access:

```yaml
- app: okta
  resource_type: application
  resource_id: workforce-identity
  permission: manage
```

Applications can expose either:

- `legacy_entitlements` for flat permissions such as `okta/app_admin`
- `scoped_resources` for resource-aware permissions such as GitHub repositories, Jira projects, or Okta applications

Retained compatibility:

- legacy YAML keys such as `supported_entitlements`, `entitlement`, and `allowed_entitlements` are still accepted by the loader
- legacy flat grants stored in SQLite are migrated to the new schema on startup
- GitHub in this repo is intentionally migrated to the new scoped repository model rather than keeping `repo_reader`, `repo_writer`, and `repo_admin`

Reconciliation behavior is exact-match on the full scoped key. For example, `manage` does not expand into synthetic `write` and `read` grants for the same resource.

## Canonical IAM control plane

The current implementation keeps the scoped-permission core intact and extends the domain around it with canonical IAM entities:

- canonical users stored in `users`
- external identity links for Okta and Entra
- canonical groups and memberships
- org units
- canonical resources
- relationship tuples for ReBAC
- sync state, drift state, and provider projection bindings
- provider action outbox for outbound connector retries

Field authority is deterministic and per field. `config/iam.yaml` controls precedence and writeback targets, so different profile fields can come from different systems. The default example configuration uses:

- display name from Okta first
- department from Entra first
- manager from Entra then Okta
- lifecycle status from the control plane

Inbound sync behavior:

- fetch users, groups, and memberships from Okta or Entra
- link provider identities to canonical users by existing link or email match
- auto-create canonical users with the `external_identity_only` role when no match exists
- apply field authority rules to merge provider profile data
- store org-unit and manager relationships
- record drift when provider state diverges from desired group membership or lifecycle status

Outbound sync behavior:

- project canonical lifecycle status outward to linked provider accounts
- auto-create provider users when configured
- project role-, permission-, and group-derived membership into provider groups
- queue outbound provider actions durably before delivery
- retry failed outbound actions on later sync runs with explicit retry state
- persist projection bindings for audit and admin visibility
- reconcile drift idempotently

## RBAC + ReBAC

The repo still uses scoped permissions as the base grant model. Effective access is now the union of:

- durable manual scoped grants stored in `provisioned_access` with source `manual`
- role-derived grants from `config/roles.yaml` with source `role`
- relationship-derived grants evaluated from canonical tuples and group memberships
- time-bound emergency grants with source `break_glass`

Operational distinction:

- `manual`: durable operator-managed assignments created from the Web UI permissions page
- `role`: baseline grants reconciled from the user's canonical role
- `relationship`: computed access emitted from canonical tuples and group memberships
- `break_glass`: temporary emergency elevation with expiry and explicit request context

Relationship-derived access is emitted using the same scoped grant shape through the internal `control_plane` application. This keeps authorization provider-agnostic while allowing policies such as:

- managers approve access for direct reports
- delegated support teams administer resources in an org unit
- owners manage specific resources without a global admin role
- delegated admins manage only the groups or resources they administer

## Provider projection

Internal policy is not defined in Okta groups or Entra directory roles. Instead:

1. the control plane computes canonical desired state
2. projection rules translate that state into provider targets
3. connectors reconcile those provider targets outward

The current repo models provider projection through group membership because it is simple, auditable, and testable with fake clients. Provider-specific target details stay in the connector and projection layers instead of leaking into the core authorization model.

## Web client

The project includes a server-rendered Flask + Jinja operator console on top of the same lifecycle service used by the CLI. The UI stays thin: routes parse forms and filters, then delegate lifecycle, IAM, sync, compare, and audit behavior to the application service.

If your environment is already set up and you only need to relaunch the Web client:

```bash
identity-lifecycle-lab-web --db-path state/identity-lifecycle-lab.db --port 8000
```

You can also use the module entry point:

```bash
python -m identity_lifecycle_lab.web --db-path state/identity-lifecycle-lab.db --port 8000
```

Then open `http://127.0.0.1:8000`.

Navigation and page purpose:

- `Overview`: counts, provider health, drift summary, queued action summary, and recent audit
- `Users`: searchable and paginated user table, create flow, and user detail pages for profile edits, lifecycle, access, groups, relationships, linked identities, provider state, and drift
- `Groups`: searchable and paginated group table, canonical group creation, org unit registry and edit workflows, group detail pages, and direct membership or nested group edits for manual groups
- `Permissions`: searchable and paginated effective access and source-specific permission views, durable manual scoped grants, break-glass workflow, and resource catalog visibility
- `Compare`: side-by-side diffs for user vs user, user vs role baseline, user vs provider-linked state, group vs group, and effective access vs desired provider projection
- `Sync`: connector health, sync state, provider action backlog, detailed provider actions, drift records, and provider sync controls
- `Audit`: append-only audit verification plus event type, actor, and subject filters

Operator console behavior:

- users can be edited from the UI for `name`, `email`, `department`, `manager`, and `role`
- lifecycle actions stay explicit: terminate and reactivate remain separate audited actions
- org units can be created and edited from the Groups console when they are canonical/manual rather than provider-managed
- groups can be created and updated when they are canonical/manual rather than provider-managed
- direct group membership and nested group membership can be added or removed for canonical groups
- permission scope edits use durable source `manual`; break-glass remains a separate temporary path and is not reused for permanent grants
- compare views expose mismatched attributes, permission differences, membership differences, relationship differences, and drift context where relevant
- high-volume lookup pages keep filter state while operators page through results and adjust row counts

Scoped permissions are displayed with resource type, resource identifier, and permission. The current UI still uses friendly labels for GitHub repositories, Jira projects, and Okta applications, while the underlying service and domain logic remain app-agnostic.

Implementation notes:

- the web layer is intentionally thin and delegates all lifecycle behavior to the application service
- group, permission, compare, and audit filtering logic is implemented in service/store methods rather than Flask routes
- provider connectors are fake/local by design; no live Okta or Entra credentials are required

## Limitations

- Okta and Entra connectors use in-memory fake clients rather than live APIs
- sync is polling-style only; webhook handling is not implemented
- provider action retry is durable and auditable, but it is still processed inline during sync runs rather than by a separate worker
- relationship policy is intentionally pragmatic and currently focused on common admin patterns
- provider projection currently targets group membership only
- forms use POST-redirect-GET to avoid accidental resubmission
- CSRF protection is enabled for state-changing routes
- SQLite connections are scoped per request thread, which keeps the Flask UI compatible with threaded request handling
- the built-in Flask server is suitable for local demo use only; a real deployment would place the app behind a production WSGI server and authentication layer

## Data model

The SQLite store persists more than the original lifecycle-demo schema. Current persisted areas include:

- canonical users and active grants
- append-only audit events
- external identity links and field-source metadata
- canonical groups, org units, resources, and relationship tuples
- sync state, drift records, provider projection bindings, and provider action outbox records

Audit events are protected by SQLite triggers that reject updates and deletes. A hash chain provides tamper-evident verification for local audit review.

Schema migration behavior:

- older `provisioned_access.entitlement` rows are migrated to `permission`
- migrated rows keep `resource_type` and `resource_id` null because the legacy data had no resource scope
- no external provisioning API changes are introduced by this refactor

## Tradeoffs

- SQLite is single-node and file-backed, which is fine for this local simulator but not a multi-operator production control plane
- Break-glass expiry is triggered by the CLI command instead of a background scheduler to keep runtime dependencies minimal
- The mock provisioning layer simulates SaaS targets in SQLite instead of calling external APIs, which keeps the project deterministic and safe to publish
- The web UI uses Flask for maintainable routing and templating, which introduces one extra dependency but keeps the UI layer clear and testable

## Security considerations

- Input validation rejects empty identifiers and unknown roles, permissions, or resource shapes
- Break-glass grants are constrained by configured duration and allowed privileged permissions
- Audit logging records actors and reasons without requiring secret material
- The CLI and web UI are intentionally local and unauthenticated; real deployment would need strong authentication, authorization, and secrets management
- Web forms include CSRF protection, but the app still assumes a trusted local operator model and should not be exposed publicly as-is

## Performance considerations

- Role reconciliation uses set comparisons for predictable access diffing
- SQLite primary keys keep the common lookup paths simple and fast for small to medium local datasets
- Per-thread SQLite connections avoid cross-thread contention errors in the web UI while keeping the storage layer simple
- Hash-chain verification is linear in audit event count, which is acceptable for a local evidence log

## Testing

Run the full test suite:

```bash
.venv/bin/pytest
```

Coverage includes:

- YAML-driven RBAC resolution
- scoped permission parsing and validation
- mixed flat-plus-scoped app definitions
- multiple scoped resource types across different services
- legacy flat-config compatibility
- joiner baseline provisioning
- mover reconciliation and deprovisioning
- leaver full revocation
- break-glass expiry behavior
- SQLite schema migration for legacy grants
- audit immutability and chain verification
- web UI route and scoped break-glass form behavior for GitHub repositories, Jira projects, and Okta applications
- versioned JSON API coverage for users, groups, permissions, compare, sync, audit, and structured error handling
