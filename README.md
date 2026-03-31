# identity-lifecycle-lab

`identity-lifecycle-lab` is a portfolio project that simulates an identity and access management lifecycle using production-style patterns instead of ad hoc scripts. It demonstrates joiner, mover, leaver, RBAC reconciliation, emergency break-glass access, immutable audit logging, and local persistence with SQLite.

The implementation is intentionally vendor-neutral. It uses general IAM concepts that are common across Okta, Entra ID, Google Workspace, GitHub, Jira, and PagerDuty style environments without copying any employer-specific workflows or data.

The current version uses a generic permission model based on `app + optional resource scope + permission`. GitHub repository access is the first scoped implementation in the repo, Jira project access is the second, and Okta application access is the third. The model is intended to support future services such as Google Workspace and PagerDuty without another domain rewrite.

## Why this project exists

IT and Systems Engineers are often expected to automate lifecycle tasks that touch HR-driven onboarding, role-based access changes, termination revocation, privileged access controls, and audit evidence. This repo packages those concerns into a small but realistic service with:

- clean architecture boundaries between domain, application, and infrastructure
- YAML-driven RBAC policy
- SQLite-backed state storage
- append-only audit events with trigger-based immutability and hash chaining
- a simple CLI to demo real lifecycle flows
- automated tests covering baseline access, reconciliation, deprovisioning, break-glass expiry, and audit behavior

## Architecture

```text
CLI / Web UI
  -> application service
    -> domain policy model
    -> SQLite identity store
    -> mock SaaS provisioner
    -> immutable audit log
```

Key runtime components:

- `src/identity_lifecycle_lab/domain/`: immutable domain types and RBAC catalog logic
- `src/identity_lifecycle_lab/application/`: lifecycle orchestration and reconciliation rules
- `src/identity_lifecycle_lab/infrastructure/`: YAML loading, SQLite persistence, and mock provisioning target
- `config/`: application catalog, role baselines, and break-glass policy
- `data/`: sample users for demo import
- `architecture/decisions.md`: design decisions, tradeoffs, rollback approach, and limitations

## Repository layout

```text
identity-lifecycle-lab/
├── architecture/
│   └── decisions.md
├── config/
│   ├── apps.yaml
│   ├── policies.yaml
│   └── roles.yaml
├── data/
│   └── sample_users.json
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

Create a virtual environment, install the package, and initialize a fresh database:

```bash
cd identity-lifecycle-lab
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m identity_lifecycle_lab init-db
```

The default database path is `state/identity-lifecycle-lab.db`. Override it with `--db-path` when needed.

## Demo flows

Import sample users and inspect their baseline access:

```bash
python -m identity_lifecycle_lab import-users --file data/sample_users.json
python -m identity_lifecycle_lab show-user --user-id u1001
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
- `grant-break-glass`: grant time-bound emergency access using `--permission` and optional scope fields; `--entitlement` remains as a legacy alias for flat permissions
- `expire-access`: revoke expired break-glass grants
- `show-user`: show identity record, active grants, and effective access
- `list-users`: show all users and statuses
- `show-audit`: return recent audit records
- `verify-audit`: validate the audit hash chain

## Configuration model

RBAC is driven from YAML rather than hardcoded logic.

- `config/apps.yaml` defines each application's permission model
- `config/roles.yaml` maps each role to baseline access
- `config/policies.yaml` defines break-glass guardrails such as max duration and allowed privileged grants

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

Compatibility decision:

- legacy YAML keys such as `supported_entitlements`, `entitlement`, and `allowed_entitlements` are still accepted by the loader
- legacy flat grants stored in SQLite are migrated to the new schema on startup
- GitHub in this repo is intentionally migrated to the new scoped repository model rather than keeping `repo_reader`, `repo_writer`, and `repo_admin`

Reconciliation behavior is exact-match on the full scoped key. For example, `manage` does not expand into synthetic `write` and `read` grants for the same resource.

## Web UI

The project now includes a lightweight server-rendered GUI on top of the same lifecycle service used by the CLI.

Start the web UI:

```bash
python -m identity_lifecycle_lab.web --db-path state/identity-lifecycle-lab.db --port 8000
```

You can also use the installed script entry point:

```bash
identity-lifecycle-lab-web --db-path state/identity-lifecycle-lab.db --port 8000
```

Then open `http://127.0.0.1:8000`.

The UI supports:

- creating users from a form
- browsing all users and viewing a detailed user page
- changing a role and reconciling access
- granting break-glass access with policy-enforced expiry
- terminating a user and revoking access
- reviewing recent audit events and audit-chain verification

Scoped permissions are displayed with resource type, resource identifier, and permission. The current UI includes GitHub repository, Jira project, and Okta application labels for break-glass selections, while the underlying service and domain logic remain app-agnostic.

Implementation notes:

- the web layer is intentionally thin and delegates all lifecycle behavior to the application service
- forms use POST-redirect-GET to avoid accidental resubmission
- CSRF protection is enabled for state-changing routes
- SQLite connections are scoped per request thread, which keeps the Flask UI compatible with threaded request handling
- the built-in Flask server is suitable for local demo use only; a real deployment would place the app behind a production WSGI server and authentication layer

## Data model

The SQLite database contains three operational concerns:

- `users`: current lifecycle state for each identity
- `provisioned_access`: currently active access in the mock SaaS estate, including `resource_type`, `resource_id`, `permission`, `source`, and `attributes_json`
- `audit_events`: append-only audit evidence for identity and access changes

Audit events are protected by SQLite triggers that reject updates and deletes. A hash chain provides tamper-evident verification for portfolio demos.

Schema migration behavior:

- older `provisioned_access.entitlement` rows are migrated to `permission`
- migrated rows keep `resource_type` and `resource_id` null because the legacy data had no resource scope
- no external provisioning API changes are introduced by this refactor

## Tradeoffs

- SQLite is single-node and file-backed, which is enough for a portfolio demo but not a multi-operator production control plane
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
- SQLite primary keys keep the common lookup paths simple and fast for small to medium demo datasets
- Per-thread SQLite connections avoid cross-thread contention errors in the web UI while keeping the storage layer simple
- Hash-chain verification is linear in audit event count, which is acceptable for a local evidence log

## Testing

Run the full test suite:

```bash
pytest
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

## Future improvements

- add a scheduler or queue worker for automatic expiry processing
- add approval workflows and ticket references for privileged access
- add CSV or HRIS import adapters
- expose a small REST API on top of the service layer
- add migration tooling and versioned schema upgrades
