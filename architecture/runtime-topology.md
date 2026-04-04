# Runtime Topology

## What this is

This note records the intended near-term runtime shape for Descartes as it moves from a local control-plane case study toward a service-shaped proof of concept. It describes the seams introduced in Phase 0 and the runtime roles those seams are intended to support.

This is not a statement that every runtime described here already exists as an executable process today.

## Current baseline

Today, Descartes still runs as a local, inspectable control plane:

- the Flask app serves the server-rendered UI and `/api/v1`
- the CLI and web app both call the same in-process `IdentityLifecycleService`
- provider action staging is durable in SQLite, but outbound provider execution still runs inline during outbound sync
- break-glass expiry still runs through explicit operator invocation of `expire_access`
- web and API mutations still run in trusted local-review mode with no real authentication or authorization enforcement

Phase 0 adds internal seams for:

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

- target role documented in Phase 0
- separate runtime introduced in Phase 1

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

- target role documented in Phase 0
- scheduled execution introduced in Phase 2

## Phase alignment

### Phase 0

- document runtime targets
- add internal seams only
- preserve current inline outbound execution and manual expiry behavior

### Phase 1

- move outbound provider execution behind a real worker runtime
- keep sync focused on staging and reconciliation intent

### Phase 2

- add scheduled maintenance execution for break-glass expiry and recurring reconciliation

## Local review versus later modes

The repository should keep a clear distinction between modes:

- local review mode: current default, trusted operator surfaces, fake connectors, no real auth enforcement
- fake provider mode: current provider behavior for tests and offline review
- real integration mode: later narrow live provider support behind the same connector and queue boundaries

Phase 0 does not change those runtime truths. It only makes the future topology easier to add without collapsing domain, application, and infrastructure boundaries.
