# Design Decisions

## Scope

This project simulates identity lifecycle orchestration for a portfolio setting. It is intentionally designed to demonstrate systems engineering judgment, not to mimic a specific employer environment. The focus is reliability, traceability, modularity, and clear operational behavior.

## Decision 1: Use clean architecture boundaries

### Decision

Separate the code into domain, application, and infrastructure layers.

### Why

- keeps RBAC and lifecycle rules independent from CLI and storage choices
- makes the logic easier to test in isolation
- supports future changes such as replacing SQLite with a service-backed repository

### Tradeoffs

- adds more files and indirection than a single-script demo
- slightly increases upfront implementation cost

## Decision 1b: Add a thin Flask web layer

### Decision

Provide a server-rendered Flask UI that sits on top of the same application service used by the CLI.

### Why

- gives the portfolio project a GUI for demos without duplicating business logic
- keeps lifecycle rules centralized in the service layer
- allows route-level regression tests with stable HTML form flows

### Tradeoffs

- introduces an extra dependency
- the bundled Flask server is not intended to be the final production serving model

## Decision 2: Store operational state in SQLite

### Decision

Use a local SQLite database for user state, active access grants, and audit events.

### Why

- durable and easy to inspect locally
- stable standard library dependency
- transactional behavior helps keep lifecycle operations consistent
- per-thread connections allow the web UI to serve requests safely without violating SQLite thread affinity

### Tradeoffs

- not designed for distributed writes
- schema changes would need migration handling if the project grows
- the web layer must manage connection lifecycle carefully to avoid leaking idle connections

### Rollback strategy

- stop the CLI workflow that is applying changes
- restore the SQLite file from backup if a destructive test or schema change goes wrong
- re-run `verify-audit` after recovery to confirm the audit chain is intact

## Decision 3: Keep RBAC externalized in YAML

### Decision

Define applications, permission models, roles, and break-glass policy in YAML files under `config/`.

### Why

- avoids hardcoded permission logic
- allows safe, reviewable policy edits without changing business logic
- mirrors common infrastructure-as-code and policy-as-code patterns

### Tradeoffs

- bad configuration can still cause incorrect access behavior
- config schema validation is intentionally lightweight in this version

## Decision 3b: Use a generic scoped permission model with app-specific schemas

### Decision

Model access internally as `app + optional resource_type + optional resource_id + permission`, and let each application declare whether it uses legacy flat entitlements, scoped permissions, or both.

GitHub repository access is the first scoped implementation:

- `app: github`
- `resource_type: repository`
- `resource_id: owner/repository`
- `permission: read | write | manage`

Jira project access is now the second scoped implementation and demonstrates that one application can expose both global flat permissions and scoped permissions:

- `app: jira`
- `resource_type: project`
- `resource_id: PROJECTKEY`
- `permission: browse | edit | administer`

Okta application access is now the third scoped implementation and exercises a non-repository, non-project resource shape:

- `app: okta`
- `resource_type: application`
- `resource_id: app-key`
- `permission: assign | manage | administer`

### Why

- keeps the domain model reusable for future services such as Jira, Okta, Google Workspace, and PagerDuty
- keeps service-specific validation in the catalog/config layer instead of leaking vendor fields into the core domain
- allows a controlled migration path from flat access to resource-aware access
- proves the model can support mixed permission shapes within a single service definition
- proves the model can support different scoped resource kinds across services without further domain changes

### Tradeoffs

- the catalog schema is more complex than a flat list of permissions
- SQLite uniqueness and migration logic are more involved because scope is now part of the access key
- this implementation intentionally uses exact-match reconciliation instead of permission hierarchy expansion, so `manage` does not automatically materialize `write` and `read`

## Decision 3c: Keep a canonical identity model separate from provider state

### Decision

Keep the current `users` table as the canonical lifecycle backbone and extend the system with provider links, field-source metadata, groups, org units, resources, relationship tuples, sync state, drift state, and projection bindings.

### Why

- preserves continuity with the existing lifecycle and scoped-permission implementation
- avoids coupling the core model to Okta or Entra schemas
- gives the service a durable source of truth for reconciliation and audit
- supports future providers without another domain rewrite

### Tradeoffs

- canonical state and provider-observed state must now be merged intentionally
- the persistence layer is materially larger than the original lifecycle demo

## Decision 3d: Use per-field authority instead of a single authoritative provider

### Decision

Field authority is configured per field with precedence and writeback rules in `config/iam.yaml`.

### Why

- real identity environments often split responsibility across systems
- prevents a false assumption that one provider owns every profile field
- keeps lifecycle status under explicit control-plane orchestration

### Tradeoffs

- merge behavior is more complex than a single source-of-truth flag
- audit volume increases because merge decisions and provider actions are now recorded

## Decision 3e: Project canonical policy downstream into provider constructs

### Decision

Keep internal authorization provider-agnostic and translate it into provider group membership through a projection layer.

### Why

- avoids leaking Okta and Entra primitives into the core authorization model
- keeps the scoped permission model and ReBAC rules reusable
- makes provider reconciliation testable with mocked clients

### Tradeoffs

- current projection is intentionally narrower than a full provider admin-role model
- drift detection must compare desired provider projection against observed provider membership

## Decision 3f: Use a durable outbound provider action outbox

### Decision

Queue outbound provider operations in SQLite before delivery and track retry state explicitly instead of calling connectors only in-memory from reconciliation logic.

### Why

- preserves auditability when provider calls fail
- allows idempotent re-runs without recomputing whether an operation was already attempted
- keeps failure handling explicit and inspectable from the admin surface

### Tradeoffs

- adds another persistence concern to the service
- current implementation processes the queue inline during sync runs rather than with a separate worker

## Decision 4: Use append-only audit events with hash chaining

### Decision

Audit evidence is stored in an `audit_events` table protected by SQLite triggers and linked with a hash chain.

### Why

- every lifecycle and access change becomes traceable
- update/delete protection demonstrates immutability controls
- hash-chain verification adds tamper evidence without introducing heavyweight tooling

### Tradeoffs

- verification becomes linearly slower as the log grows
- this is not a replacement for external WORM storage in a regulated environment

## Decision 5: Model break-glass as source-aware access

### Decision

Store permission grants with a `source` attribute such as `role` or `break_glass`.

### Why

- makes reconciliation explicit
- allows a role-based grant and a temporary emergency grant to coexist without losing intent
- avoids accidental removal of access that is still justified by another source

### Tradeoffs

- effective access must be deduplicated when presented to users
- reconciliation logic is slightly more complex than a flat permission list

## Decision 6: Extend authorization with ReBAC on top of scoped permissions

### Decision

Relationship-derived permissions are evaluated into the same scoped grant shape through an internal `control_plane` application instead of inventing a parallel authorization result model.

### Why

- keeps the existing grant model central to the system
- allows effective access to combine direct grants, role grants, and relationship-derived grants without special-case callers
- supports organization-aware access decisions such as manager approvals and delegated administration

### Tradeoffs

- relationship evaluation requires extra graph state and traversal
- the current implementation focuses on a pragmatic subset of common admin relationships rather than a general policy language

## Observability

- lifecycle service actions emit structured log events with user, role, app, resource scope, permission, and actor context
- audit records capture inputs that matter for traceability without requiring secret material
- errors surface directly to the CLI instead of failing silently
- the web layer closes request-scoped SQLite connections at teardown to keep connection ownership explicit

## Security review

### Input validation

- user fields are normalized and required
- roles, permissions, and scoped resource identifiers are validated against configuration
- break-glass duration is constrained by policy

### Injection risk

- all SQLite writes use parameterized queries
- YAML is loaded with `yaml.safe_load`

### Authorization gaps

- the CLI and web UI are local and unauthenticated by design
- the web UI includes CSRF protection, but real deployment would still require operator authentication, authorization, TLS, and approval workflows

### Sensitive data exposure

- sample data is fictional
- logs and audit payloads avoid secrets but may still contain business context entered by the operator, so production use would require retention and privacy review

## Performance review

- access reconciliation uses set arithmetic and indexed lookups
- SQLite is appropriate for a demo-scale workload
- audit verification cost is acceptable because it is typically invoked on demand

## Known limitations

- Okta and Entra connectors are fake/in-memory adapters; live API integration is intentionally out of scope for this repo
- sync is polling-based; webhook processing is only a future extension point
- no background scheduler for automatic expiry cleanup
- no standalone migration framework yet because the schema is intentionally small
- permission hierarchy expansion is not implemented; reconciliation uses exact matches on the full scoped key
- provider projection currently targets group membership only
- no external secrets management because there are no third-party API credentials in this project
