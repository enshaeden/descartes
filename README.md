# Descartes

Descartes is an identity lifecycle and reconciliation control-plane case study. It models how canonical workforce state, access intent, provider projection, drift, and audit evidence interact when user changes cross system boundaries.

The repository is intentionally local and inspectable. SQLite holds canonical state, YAML holds policy, fake Okta and Entra adapters exercise reconciliation paths without live credentials, and the CLI, server-rendered web UI, and `/api/v1` all execute through the same application service.

The [directory guide](docs/directory.md) covers the new Home page, employee identity mapping, group requests and simulated connectors. The operator overview is at `/dashboard`. Existing databases need the explicit version 4 migration before this version can start.

Phase 6 of the next-stage roadmap formalizes schema migrations and the local multi-process runtime shape. Sync still stages durable provider actions, the worker still executes queued outbound work, the scheduler still automates expiry and recurring reconciliation, one optional Okta group-membership projection path can run against a live API, the web UI plus `/api/v1` require authenticated local operator accounts, operators can retry or quarantine failed provider actions and acknowledge open drift, and runtime startup now checks schema compatibility instead of silently upgrading an existing database.

## Try the three-role WebGUI

From the repository root, run `uv run scripts/demo.py`. The terminal prints a
temporary password for all three accounts. Open each role in its own browser tab.

| Role | Login | Try this |
| --- | --- | --- |
| [Employee](http://127.0.0.1:8101/) | `jane` | Search for `app-slack-workspace-admin` and request access. |
| [Group manager](http://127.0.0.1:8102/directory/requests) | `jill` | Review Jane's request and the sample GitLab request. |
| [Administrator](http://127.0.0.1:8103/admin) | `admin` | Review the proposed GitHub group for `acme/tools`. |

Type `reset` in the running terminal and press Enter to discard changes and
restore the sample data. Refresh all tabs before submitting another form.
The URLs and password stay the same until you stop the demo with Ctrl+C.
Each launch starts fresh with a new password.

The servers listen on loopback and share a temporary SQLite database separate
from `state/`. Providers are simulated and external ticket delivery is disabled.
If the ports are busy, run `uv run scripts/demo.py --port 8211` to use 8211–8213.

## What Problem It Models

Identity operations are rarely hard because a user record exists. They become hard when role baselines, temporary elevation, manual exceptions, provider state, and audit evidence must stay coherent through the same change. Descartes focuses on that control-plane problem:

- canonical state versus provider-observed state
- scoped access policy versus provider-native constructs
- durable outbound action staging and retry visibility
- drift detection and projection review
- audit evidence that can be verified after the fact

## Implemented Scope

- Canonical lifecycle operations for create, role change, termination, and reactivation.
- Scoped access derived from role baselines, manual grants, break-glass grants, and relationship-based rules.
- Inbound and outbound Okta and Entra sync with provider-linked identities and projection bindings.
- Durable provider action staging in SQLite with visible action history and retry metadata.
- Drift inspection and compare workflows across canonical, projected, and provider-linked state.
- Narrow remediation flows for failed provider actions and open drift.
- Append-only audit events with hash-chain verification.
- One application service shared by the CLI, server-rendered UI, and `/api/v1`.

## Inspect First

1. [`architecture/decisions.md`](architecture/decisions.md) for the system boundaries, tradeoffs, rollback posture, and implementation limits.
2. [`architecture/runtime-topology.md`](architecture/runtime-topology.md) for the intended app, worker, and scheduler runtime shape and what remains true in the current phase.
3. [`docs/service-api.md`](docs/service-api.md) for the application-service boundary that every interface shares.
4. [`scripts/review_walkthrough.sh`](scripts/review_walkthrough.sh) and the walkthrough below for the fastest end-to-end path through lifecycle, reconciliation, and audit behavior.

## Review In 5 Minutes

Install and initialize an isolated review database:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e ".[dev]"
python3 -m descartes init-db --db-path state/review.db
```

`init-db` is now the explicit migration entry point. Fresh databases bootstrap to the latest schema automatically, but existing databases that are behind the current schema version must be migrated with `init-db` before starting the app, worker, or scheduler.

The checked-in YAML files in `config/` now also declare `config_version: 1`. Runtime startup validates those versions and fails fast if a local config file is missing `config_version` or uses an unsupported value.

After `pip install -e`, the `descartes`, `descartes-web`, and `descartes-worker` console scripts are also available. The walkthrough below keeps the invocation path explicit with `python3 -m ...`.

Local operator access is now enabled by default for the web UI and `/api/v1` through `config/operator_auth.yaml`.

- reader account: `reviewer` / `reader-demo-password`
- operator account: `operator` / `operator-demo-password`

Use the operator account for the walkthrough below when you open the browser UI or call the JSON API.

Create a canonical user and inspect the baseline access derived from role policy:

```bash
python3 -m descartes create-user \
  --db-path state/review.db \
  --user-id u2001 \
  --name "Morgan Lee" \
  --email "morgan.lee@example.com" \
  --department Identity \
  --role iam_analyst \
  --manager "Taylor Morgan" \
  --actor hr.workflow

python3 -m descartes show-user --db-path state/review.db --user-id u2001
```

Reviewer takeaway: the user view exposes canonical lifecycle state, baseline grants, effective access, linked identities, and projection-related read models from one control-plane mutation.

Grant temporary emergency access and inspect the resulting user state:

```bash
python3 -m descartes grant-break-glass \
  --db-path state/review.db \
  --user-id u2001 \
  --app github \
  --resource-type repository \
  --resource-id acme/platform-api \
  --permission manage \
  --hours 2 \
  --requested-by incident.commander \
  --reason "P1 identity outage" \
  --actor incident.commander

python3 -m descartes show-user --db-path state/review.db --user-id u2001
```

Reviewer takeaway: emergency elevation appears as a distinct time-bound grant source alongside baseline access.

Stage outbound work, then process it through the worker runtime:

```bash
python3 -m descartes sync-provider \
  --db-path state/review.db \
  --provider okta \
  --direction outbound \
  --actor sync.operator

python3 -m descartes.worker \
  --db-path state/review.db \
  --provider okta \
  --once \
  --actor worker.runtime

python3 -m descartes show-sync-status --db-path state/review.db
python3 -m descartes show-user --db-path state/review.db --user-id u2001
```

Reviewer takeaway: outbound sync now stages queue work, and the worker runtime performs provider side effects while keeping backlog, worker state, projection bindings, and drift-related state visible.

Terminate the user, inspect the resulting lifecycle state, then reactivate and verify the evidence chain:

```bash
python3 -m descartes terminate-user \
  --db-path state/review.db \
  --user-id u2001 \
  --actor hr.workflow \
  --reason "employment ended"

python3 -m descartes show-user --db-path state/review.db --user-id u2001

python3 -m descartes reactivate-user \
  --db-path state/review.db \
  --user-id u2001 \
  --actor hr.workflow \
  --reason "rehire approved"

python3 -m descartes show-audit --db-path state/review.db --limit 20
python3 -m descartes verify-audit --db-path state/review.db
```

Reviewer takeaway: lifecycle changes continue to stage provider actions, and the resulting queue and audit evidence remain visible in the user and sync views.

If you prefer a browser view after running the walkthrough:

```bash
descartes-web --db-path state/review.db --port 8000
```

Inspect `/users/u2001`, `/sync`, and `/audit`.

The browser will prompt for HTTP Basic auth credentials. Use `operator` / `operator-demo-password` for mutation-capable access or `reviewer` / `reader-demo-password` for read-only access.

The same walkthrough is scripted in [`scripts/review_walkthrough.sh`](scripts/review_walkthrough.sh).

To exercise the scheduler runtime directly against the same review database:

```bash
python3 -m descartes.scheduler \
  --db-path state/review.db \
  --once \
  --actor scheduler.runtime
```

Reviewer takeaway: scheduled maintenance now runs through the same application service and shows up in existing audit and sync surfaces. The scheduler does not replace the separate worker runtime; outbound queued actions still require the worker to execute them.

## Runtime Modes

Descartes now has an explicit local runtime topology:

- app: `descartes-web --db-path state/review.db --port 8000`
- worker: `python3 -m descartes.worker --db-path state/review.db --actor worker.runtime`
- scheduler: `python3 -m descartes.scheduler --db-path state/review.db --actor scheduler.runtime`

Typical local review flow:

1. Run `python3 -m descartes init-db --db-path state/review.db` whenever you create a new database or pull a schema change.
2. Start the app runtime for UI and `/api/v1`.
3. Start the worker runtime if you want queued outbound provider actions to execute.
4. Start the scheduler runtime if you want automated expiry and recurring reconciliation.

The worker and scheduler remain optional for static inspection, but they are now first-class documented runtimes rather than implied background behavior.

To exercise the Phase 5 remediation surfaces after creating drift or a failed provider action, open `/sync` and use the remediation panels to:

- retry a failed or retry-scheduled provider action with an audited reason
- quarantine a failed or retry-scheduled provider action until an operator explicitly requeues it
- acknowledge an open drift record with a reason when you want to defer outward correction

Reviewer takeaway: remediation stays explicit and auditable. The sync console now exposes a small set of operator actions on top of the existing backlog and drift views rather than inventing a separate incident workflow.

## Operator Access

The web UI and `/api/v1` now use a minimal local-only Basic auth model.

- Operator `GET` requests require the `reader` role. Mapped employees can use the separate directory routes.
- Operator mutations require the `operator` role. Directory changes use employee, manager and administrator checks.
- Audit attribution for web and API mutations is bound to the authenticated username, not an arbitrary submitted actor string.

Bootstrap configuration lives in `config/operator_auth.yaml`. To customize local accounts, replace the checked-in demo users with your own password hashes and roles.

`operator_auth.yaml`, `apps.yaml`, `roles.yaml`, `policies.yaml`, and `iam.yaml` are now explicit versioned config files. If you maintain local overrides, preserve the top-level `config_version: 1` header so startup compatibility checks remain green.

Example API call:

```bash
curl -u operator:operator-demo-password \
  http://127.0.0.1:8000/api/v1/users
```

## Remediation Scope

Phase 5 keeps remediation intentionally small.

- supported failed-action remediation: retry a failed or retry-scheduled provider action, or quarantine it with a reason
- supported drift remediation: acknowledge an open drift record with a reason
- all remediation actions emit audit events tied to the authenticated operator principal
- updated provider-action and drift state remains visible in `/sync`, `/users/<user_id>`, `/groups/<group_id>`, and `/audit`

## Real Integration Mode

Descartes still defaults to local review mode with fake Okta and Entra adapters. Phase 3 adds one optional live path:

- live: Okta outbound group membership projection
- still fake: Okta inbound sync, Okta user create or deactivate or reactivate operations, and all Entra operations

Enable the narrow live Okta path with environment variables:

```bash
export DESCARTES_OKTA_GROUP_MEMBERSHIP_MODE=real
export DESCARTES_OKTA_BASE_URL="https://your-org.okta.com"
export DESCARTES_OKTA_API_TOKEN="your-okta-api-token"
export DESCARTES_OKTA_TIMEOUT_SECONDS=10
```

In this mode:

- queued Okta `reconcile_group_membership` actions run against the live Okta Groups API through the worker runtime
- projection binding refresh uses live Okta group membership reads
- rate limits and `5xx` responses are treated as retryable
- client errors such as `401`, `403`, and `404` are treated as terminal failures

What this mode is not:

- not full Okta CRUD
- not a production-ready Okta integration
- not a replacement for the fake adapters used in local review and tests

## Repository Map

- `src/descartes/domain/`: immutable domain types, IAM configuration types, and access validation rules.
- `src/descartes/application/`: lifecycle orchestration, reconciliation, comparison logic, and operator read models.
- `src/descartes/infrastructure/`: SQLite persistence, YAML loading, fake provider adapters, and projection plumbing.
- `config/`: application catalog, role baselines, break-glass policy, field authority, and provider seed data.
- `docs/api.md`: versioned JSON API contract.
- `docs/interface-inventory.md`: CLI and server-rendered UI inventory.
- `docs/service-api.md`: internal application-service reference.

## Deliberate Limits

- SQLite is used as a single-node canonical store. This is not a distributed or multi-operator deployment target.
- Okta and Entra default to fake local adapters. Phase 3 adds one optional live Okta surface for outbound group membership projection only.
- Provider work is durable and retryable, and outbound execution now runs through a separate SQLite-backed worker runtime.
- Break-glass expiry and recurring provider reconciliation can now run through a simple scheduler runtime, but it remains a single-process internal loop rather than a distributed or HA scheduler.
- Provider projection currently targets group membership rather than the full administrative surface of each provider.
- The web UI and JSON API now use local Basic auth with checked-in demo accounts. This is intentionally limited local operator auth, not enterprise SSO, federation, or production-grade secret management.
- Operator remediation is intentionally narrow: retry or quarantine failed provider actions and acknowledge open drift. The product does not yet attempt full auto-remediation, incident management, or broader suppression workflows.
- Existing databases behind the current schema version must now be migrated explicitly with `init-db`. Fresh empty databases still bootstrap automatically so local review stays simple.
- The worker and scheduler are still separate local runtimes. The scheduler does not execute queued outbound provider actions itself, and there is still no external queue, multi-worker coordination layer, or HA runtime model.
- Real integration mode currently uses an Okta API token from the environment and intentionally leaves all non-membership provider behavior in fake or local-review mode.

## Validation

Run the full test suite with:

```bash
pytest
```
