# Runtime Topology

## What this is

This note records the intended near-term runtime shape for Descartes as it moves from a local control-plane case study toward a service-shaped proof of concept. It describes the seams introduced in Phase 0, the worker runtime introduced in Phase 1, the scheduler runtime introduced in Phase 2, the narrow live provider mode introduced in Phase 3, and the minimal local operator auth model introduced in Phase 4.

This is not a statement that every runtime described here already exists as an executable process today.

## Current baseline

Today, Descartes still runs as a local, inspectable control plane:

- the Flask app serves the server-rendered UI and `/api/v1`
- the CLI and web app both call the same in-process `IdentityLifecycleService`
- provider action staging is durable in SQLite, and outbound provider execution now runs through a dedicated worker runtime
- break-glass expiry can now run through the scheduler runtime, while the manual `expire_access` path remains available
- real integration mode is optional and narrow: Okta outbound group membership projection can use a live API, while the rest of provider behavior remains fake or local-only
- web and API routes now require local Basic auth, with read-only versus operator mutation access enforced by role

Current runtime seams include:

- provider action execution
- runtime role naming
- request principal resolution
- schema initialization and ad hoc migrations

Those seams exist so later phases can add operational realism without rewriting the current control-plane core.

## Intended runtime roles

### `app`

Purpose:
Serve the Flask UI and `/api/v1`, expose read models, accept operator-initiated mutations, and stage control-plane work.

Expected boundaries:

- request-serving only
- no long-running background loops as the primary control path
- may stage provider actions during reconciliation, but should not remain the long-term home of outbound provider execution

### `worker`

Purpose:
Consume durable provider actions from SQLite and perform outbound provider calls through the existing connector boundary.

Expected boundaries:

- owns provider action claiming and execution
- preserves idempotency, retry metadata, audit emission, and backlog visibility
- remains on the same SQLite-backed outbox in the early proof-of-concept stages

Phase status:

- implemented in Phase 1 as `python -m descartes.worker` and `descartes-worker`
- keeps sync focused on staging desired outbound work instead of executing it inline

### `scheduler`

Purpose:
Run time-based maintenance operations against existing service methods.

Planned initial operations:

- break-glass expiry through `expire_access`
- recurring reconciliation through `sync_provider` or `sync_all_providers`

Expected boundaries:

- operationally distinct from request handling
- intentionally generic about hosting shape in Phase 0
- may later run as a separate process or as an embedded scheduled runner, but the control-plane responsibility remains distinct either way

Phase status:

- implemented in Phase 2 as `python -m descartes.scheduler` and `descartes-scheduler`
- currently automates break-glass expiry and recurring reconciliation only
- records outcomes through the existing audit and sync surfaces instead of a separate scheduler state store

## Phase alignment

### Phase 1

- move outbound provider execution behind a real worker runtime
- keep sync focused on staging and reconciliation intent
- surface worker status through existing sync and backlog views

### Phase 2

- add scheduled maintenance execution for break-glass expiry and recurring reconciliation
- keep the scheduler surface small and local

## Local review versus later modes

The repository should keep a clear distinction between modes:

- local review mode: current default, local Basic auth, fake connectors unless real integration mode is explicitly enabled
- fake provider mode: current provider behavior for tests and offline review
- real integration mode: Phase 3 adds one narrow live Okta group membership projection path behind the same connector, queue, and worker boundaries

Phase 4 adds minimal real operator auth, and Phase 5 adds narrow remediation flows on top of the existing sync, provider-action, and drift surfaces. Broader live provider coverage, deeper auth integration, and wider remediation remain deferred to later phases.
