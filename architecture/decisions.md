# Architecture Decisions

## What this is

This document records the architectural decisions behind Descartes. It explains why the system is organized as a local control-plane model, which constraints were chosen deliberately, and where the current implementation stops.

## Problem space

Identity lifecycle tooling is easy to oversimplify. The difficult part is maintaining a canonical model while role baselines, manual exceptions, temporary elevation, provider state, and audit evidence all change over time. A system that looks broad but does not control boundaries tightly becomes hard to reason about, hard to reconcile, and hard to trust during failure analysis.

## Design approach

The design favors explicit boundaries and deterministic behavior over breadth.

- Keep lifecycle and authorization logic behind a single application service.
- Keep policy in configuration rather than hardcoded rule branches.
- Keep provider-specific representations out of the core authorization model.
- Keep reconciliation observable through audit records, drift records, and queued provider actions.
- Keep the runtime local and inspectable so behavior can be reviewed without external dependencies.

## Key capabilities

- Canonical lifecycle management backed by SQLite.
- Provider-agnostic scoped permissions with role, manual, relationship, and break-glass sources.
- Inbound and outbound provider reconciliation with drift tracking.
- Append-only audit evidence with tamper-evident verification.
- Shared control-plane behavior across CLI, web UI, and JSON API.

## Architecture

### Decision 1: Keep domain, application, and infrastructure boundaries explicit

Separate the code into domain, application, and infrastructure layers.

Why:

- Lifecycle and authorization rules remain independent from CLI, web, and storage choices.
- Reconciliation logic can be tested without interface concerns.
- Storage and provider implementations stay replaceable at the edge.

Tradeoffs:

- The codebase has more files and more indirection than a single-process implementation.
- Contributors need to follow the boundary model instead of editing interface code directly.

### Decision 2: Add a thin Flask web layer on top of the same service used by the CLI

Provide a server-rendered Flask UI that delegates to the same `IdentityLifecycleService` used by the CLI and `/api/v1`.

Why:

- The browser workflow does not duplicate lifecycle or reconciliation logic.
- Route tests can verify local operator flows without creating a second control plane.

Tradeoffs:

- Flask is an extra dependency.
- The bundled server is suitable for local operation, not for internet-facing deployment.

### Decision 3: Use SQLite as the canonical local state store

Store users, grants, audit events, sync state, drift state, and related control-plane records in SQLite.

Why:

- The state is durable, inspectable, and transactional.
- SQLite keeps the implementation local and dependency-light.
- Per-thread connection handling keeps the Flask layer compatible with threaded requests.

Tradeoffs:

- SQLite is a single-node store and not suitable for distributed writes.
- Schema evolution requires migration handling as the model grows.
- Request lifecycle management must close connections explicitly.

Rollback strategy:

- Stop the workflow that is mutating state.
- Restore the SQLite file from backup if a destructive schema or data change fails.
- Re-run `verify-audit` after recovery to confirm audit-chain integrity.

### Decision 4: Keep policy externalized in YAML

Define applications, permission models, roles, break-glass policy, field authority, projection rules, and provider seeds in `config/`.

Why:

- Policy changes remain reviewable and do not require code edits.
- The system avoids hardcoded provider or role logic.

Tradeoffs:

- Incorrect configuration can still produce incorrect access behavior.
- Configuration validation is intentionally narrower than a full policy compiler.
- Phase 6 follow-on work adds explicit `config_version` checks for the local YAML files, but there is still no config migration workflow.

### Decision 5: Model access as scoped permissions instead of provider-specific entitlements

Model access as `app + optional resource_type + optional resource_id + permission`.

Why:

- The control plane can represent flat and scoped permission models with one internal shape.
- Provider-specific validation stays in the catalog layer rather than in the core domain.
- Mixed application models such as flat Jira permissions plus project-scoped Jira permissions remain possible.

Tradeoffs:

- Catalog and persistence logic become more complex than a flat entitlement list.
- Reconciliation uses exact matches on the scoped key. `manage` does not imply `write` or `read`.

### Decision 6: Keep canonical lifecycle state separate from provider-observed state

Use the `users` table as the lifecycle backbone and layer provider links, field-source metadata, groups, org units, resources, relationships, sync state, drift state, and projection bindings around it.

Why:

- The control plane remains vendor-neutral.
- Reconciliation has a durable source of truth even when provider state is incomplete or conflicting.
- Provider snapshots do not become the system of record by accident.

Tradeoffs:

- Canonical state and provider state must be merged intentionally.
- The persistence model is larger than a narrow lifecycle-only implementation.

### Decision 7: Use per-field authority instead of a single authoritative provider

Field precedence and writeback targets are configured per field in `config/iam.yaml`.

Why:

- Real identity environments split profile ownership across systems.
- Lifecycle status remains under explicit control-plane control.

Tradeoffs:

- Merge behavior is more complex than a single source-of-truth flag.
- Audit volume increases because merge outcomes and provider actions are recorded.

### Decision 8: Project canonical policy into provider constructs instead of adopting provider-native semantics

Translate internal authorization state into provider group membership through a projection layer.

Why:

- Provider-specific groups and roles do not leak into the core authorization model.
- Projection stays testable with mocked connectors.
- The same control-plane model can drive more than one provider.

Tradeoffs:

- Current projection is narrower than a full provider administration model.
- Drift detection must compare desired projection against observed provider state.

### Decision 9: Use a durable outbound provider action outbox

Queue outbound provider operations in SQLite before delivery and track retry state explicitly.

Why:

- Failed provider work remains visible and retryable.
- Idempotent retries do not rely on in-memory state.
- Operators can inspect why a provider change is pending or failed.

Tradeoffs:

- The service owns another persistence concern.
- Phase 1 adds a separate worker runtime, which introduces another operational role to run during local review.

### Decision 10: Keep audit evidence append-only and tamper-evident

Store audit records in `audit_events`, protect them with SQLite triggers, and link them with a hash chain.

Why:

- Lifecycle and access changes remain traceable.
- Local evidence review does not depend on an external logging system.

Tradeoffs:

- Verification cost is linear in event count.
- This is not a substitute for external WORM storage in regulated environments.

### Decision 11: Track grant source explicitly

Store permission grants with a source such as `role`, `manual`, `relationship`, or `break_glass`.

Why:

- Reconciliation can distinguish baseline access from operator exceptions and emergency elevation.
- Multiple justifications for the same effective access can coexist without losing intent.

Tradeoffs:

- Effective access views must deduplicate grants for presentation.
- Grant reconciliation is more complex than a flat effective-access cache.

### Decision 12: Add relationship-derived access without creating a second authorization result model

Emit relationship-derived permissions into the same scoped grant shape through the internal `control_plane` application.

Why:

- Effective access remains a single concept across role, manual, relationship, and break-glass sources.
- Relationship policies can stay provider-agnostic.

Tradeoffs:

- Relationship evaluation requires additional graph state and traversal.
- The current policy model is pragmatic, not a general authorization language.

### Decision 13 — Resolve management rights per group

The portal maps an authenticated account to an active user ID before applying group-specific checks. A manager assignment authorizes decisions for that group. It does not grant access to the operator console. An administrator can restore manager assignments and review group proposals. To approve a manual join, that administrator must also manage the group.

Keep assignments in `group_managers` separate from membership sources. Manual and Descartes groups include active managers in membership. For externally controlled groups the source provider determines eligibility, so a manager can work without receiving the permission. Require two distinct active managers on save. A later deactivation can leave fewer than two, which raises an Admin alert. One remaining manager can still approve joins.

The legacy operator membership service rejects changes to enrolled groups, including nested additions. Group metadata retains its own edit policy. The operator read model aggregates sources by user so a manager who also matches the rule appears once. Canonical lifecycle changes update eligibility and queue delivery before the transaction commits.

Directory profiles and group pages expose pending joins to other directory viewers. Request details and correction reports have narrower audiences. This distinction matters when choosing which employees can browse the directory.

### Decision 14 — Commit approval and access intent together

The portal routes share `Directory.command`. It starts a SQLite `BEGIN IMMEDIATE` transaction before checking authority. This serializes competing decisions. A partial unique index permits only one pending request for each kind, subject and requester. Duplicate submissions and failed validations roll back.

A creation proposal contains the scoped grant, enrollment settings, managers and initial members. The administrator reviews a version derived from the request ID, proposal, resolved route, projection targets, matching users and effective initial members. Approval checks that version and the catalog inside the write transaction. A stale review leaves the proposal pending until an administrator reviews it again. It creates the group, records a unique binding, assigns managers, reconciles membership and stages delivery in the same transaction. A missing route leaves the request pending. A later route change applies to future activations. Existing bindings retain their route.

Admin and Requests isolate preview failures for both creation and rule proposals. Rule proposals use the same requester and preview version checks as the approval transaction. A preview error disables approval for that proposal and leaves denial available. Listing a proposal does not change its status. The decision handler independently validates the rule before applying it.

Rule publication compares a fresh membership preview with the submitted version. A change to the expression, enrollment revision, current membership or proposed membership invalidates the preview. Review also requires the original requester to still manage the group. This protects the reviewer from applying an outdated membership change at the cost of another preview when the population changes.

### Decision 15 — Track delivery separately from approval

```mermaid
flowchart TD
    UI[HTML form or directory JSON action] --> Auth[Resolve viewer and check authority]
    Auth --> Request[Store pending request]
    Request --> Decision{Authorized decision}
    Decision -->|Deny| Denied[Record denial]
    Decision -->|Approve| Local[Commit membership and access intent]
    Local -->|Application connector| Jobs[Directory deliveries]
    Local -->|Identity projection| Outbox[Provider action outbox]
    Auth -->|Eligibility correction| Jobs
    Jobs -->|Application job| Simulation[Simulated application access]
    Jobs -->|Correction job| Ticket[External ticket]
    Jobs -->|Needs attention| Admin[Admin follow-up]
    Outbox --> Provider[Provider group membership]
```

The worker handles two kinds of durable work. Provider actions use the existing outbox and provider remediation tools. Directory deliveries cover direct application access and correction reports. Each uses its own status and retry rules. A correction has no path to a membership grant. Successful provider projection confirms a group update only. An application may still need to consume that group.

A worker uses a unique claim token in the existing outbox correlation field while processing. Completion updates only a matching active claim. If an older projection finishes after a newer write, the worker keeps the latest payload and schedules reconciliation. An obsolete target records a terminal failure for that action. Direct application jobs record desired subjects and compare settled state with the connector outside the write transaction to detect drift.

See the [runtime guide](runtime-topology.md) for queue recovery and the [directory guide](../docs/directory.md) for the user-visible behavior.

### Decision 16 — Preserve approval and enrollment authority during reconciliation

Provider bindings store their approved route, target IDs and execution mode in `portal_settings` under `projection`, keyed by group ID. Activation writes this record in the approval transaction. Before a membership write, the shared provider outbox checks the worker configuration against approvals covering the current or previously approved target. A mismatch fails that action. An administrator can renew approval from the group page. The review version includes the binding, previous approval, proposed configuration and current permission holders. Renewal stages a fresh write even for a previously successful payload.

Each direct delivery describes one desired population. A change atomically marks the previous unfinished job `superseded` and queues a new snapshot. The worker checks the current job and attempt before each write and conditionally records completion. A connector call already in flight can still complete. Drift checks repair differences on later cycles. Delivery cannot guarantee immediate remote revocation during an outage.

Inbound sync checks group ownership before importing people and again inside the transaction that replaces group memberships. A matching provider and external ID may refresh a group. An ownership change requires explicit resolution outside sync. Local rows left on a provider group cannot grant membership. A local ID collision cannot supply a provider-mapped group projection.

Reconciliation accepts legacy saved rules up to 2,048 characters while new submissions remain bounded at 1,000. Invalid enrollment clears the affected rule-derived set, records `ENROLLMENT_INVALID` once until recovery and allows lifecycle operations to continue. Independent manager assignments still apply. Directory membership and ownership views filter inactive users.

## Operational considerations

Observability:

- Structured logs include user, role, app, resource scope, permission, and actor context.
- Audit records capture the inputs required for traceability without storing secret material.
- Errors surface to the CLI and UI instead of failing silently.

Security review:

- Inputs are normalized and validated against configuration where applicable.
- SQLite writes use parameterized queries and YAML is loaded with `yaml.safe_load`.
- Except for health probes and static assets, web and API routes require an authenticated principal. The local resolver uses HTTP Basic authentication.
- The runtime still remains local in posture, so any broader deployment would require stronger authentication, authorization, TLS, retention review, and privacy review for operator-entered context.

## Usage

Read this file after the README when reviewing system shape or evaluating whether a behavior is deliberate. Then use:

1. [`docs/service-api.md`](../docs/service-api.md) for the lifecycle and reconciliation surface.
2. [`architecture/runtime-topology.md`](./runtime-topology.md) for the intended app, worker, and scheduler runtime split and the current phase baseline.
3. [`docs/interface-inventory.md`](../docs/interface-inventory.md) for the operator-facing interfaces.
4. [`docs/api.md`](../docs/api.md) for the versioned JSON contract.

## Tradeoffs and limitations

- Okta and Entra default to fake local adapters. Phase 3 adds one optional live Okta group-membership projection path, but broader live provider coverage is still intentionally out of scope.
- Sync is polling-driven. Webhook ingestion is not implemented.
- Phase 2 adds a small internal scheduler runtime for expiry and recurring reconciliation, but it is still a single-process local loop rather than a distributed scheduler.
- Phase 4 adds local Basic auth with static configured users and roles, but it is not an enterprise identity integration.
- Phase 5 adds explicit operator remediation for failed provider actions and open drift, but it is intentionally limited to retry, quarantine, and acknowledgement rather than broader incident-management workflows.
- Phase 6 adds explicit schema version tracking and startup compatibility checks, but the workflow still stays intentionally SQLite-local and single-node.
- Projection currently targets group membership only.
- The local runtime avoids external credentials and services, which keeps behavior deterministic but narrows deployment realism.

## Future work

- Broaden live provider support only when a concrete provider use case justifies additional complexity beyond the current Okta group-membership surface.
