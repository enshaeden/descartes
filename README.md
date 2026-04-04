# Descartes

Descartes is an identity lifecycle and reconciliation control-plane case study. It models how canonical workforce state, access intent, provider projection, drift, and audit evidence interact when user changes cross system boundaries.

The repository is intentionally local and inspectable. SQLite holds canonical state, YAML holds policy, fake Okta and Entra adapters exercise reconciliation paths without live credentials, and the CLI, server-rendered web UI, and `/api/v1` all execute through the same application service.

## What Problem It Models

Identity operations are rarely hard because a user record exists. They become hard when role baselines, temporary elevation, manual exceptions, provider state, and audit evidence must stay coherent through the same change. Descartes focuses on that control-plane problem:

- canonical state versus provider-observed state
- scoped access policy versus provider-native constructs
- durable outbound action staging and retry visibility
- drift detection and projection review
- audit evidence that can be verified after the fact

## Why This Implementation Is Worth Reviewing

- A single `IdentityLifecycleService` owns lifecycle mutation, access reconciliation, audit writes, and provider projection so interface layers stay thin.
- Access is modeled as `app + optional resource scope + permission`, which keeps provider-specific semantics at the edge instead of inside the core domain.
- Outbound provider work is staged in SQLite before execution, which makes retry state, failures, and pending actions inspectable.
- Audit records are append-only and hash-linked, so lifecycle and access changes can be verified instead of only displayed.
- The repo stays honest about its limits: the connectors are fake, the queue runs inline, and the runtime is local-only.

## Inspect First

1. [`architecture/decisions.md`](architecture/decisions.md) for the system boundaries, tradeoffs, rollback posture, and implementation limits.
2. [`docs/service-api.md`](docs/service-api.md) for the application-service boundary that every interface shares.
3. [`scripts/review_walkthrough.sh`](scripts/review_walkthrough.sh) and the walkthrough below for the fastest end-to-end path through lifecycle, reconciliation, and audit behavior.

## Review In 5 Minutes

Install and initialize an isolated review database:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e ".[dev]"
python3 -m descartes init-db --db-path state/review.db
```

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

Reviewer takeaway: canonical user state, baseline grants, effective access, and projection-related read models are generated from one control-plane mutation.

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

Reviewer takeaway: emergency elevation is tracked separately from baseline access and remains visible as a time-bound source of authority.

Project the current state to a provider and inspect sync visibility:

```bash
python3 -m descartes sync-provider \
  --db-path state/review.db \
  --provider okta \
  --direction outbound \
  --actor sync.operator

python3 -m descartes show-sync-status --db-path state/review.db
python3 -m descartes show-user --db-path state/review.db --user-id u2001
```

Reviewer takeaway: Descartes keeps desired state, provider actions, projection bindings, and drift records inspectable even though provider processing still runs inline.

Terminate the user, inspect the queued retry state, then reactivate and verify the evidence chain:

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

Reviewer takeaway: lifecycle changes can schedule retryable provider work, that retry state stays visible in the user view, and the audit chain still ties the full sequence together.

If you prefer a browser view after running the walkthrough:

```bash
descartes-web --db-path state/review.db --port 8000
```

Inspect `/users/u2001`, `/sync`, and `/audit`.

The same walkthrough is scripted in [`scripts/review_walkthrough.sh`](scripts/review_walkthrough.sh).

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
- Okta and Entra connectors are fake local adapters. They are present to exercise reconciliation logic, not to represent live provider integration.
- Provider work is durable and retryable, but queue processing still runs inline during sync instead of in a separate worker.
- Break-glass expiry is operator-triggered through `expire-access`; there is no background scheduler.
- Provider projection currently targets group membership rather than the full administrative surface of each provider.
- The web UI and JSON API are intentionally unauthenticated for local review. A real deployment would require authentication, authorization, TLS, secret management, and retention controls.

## Validation

Run the full test suite with:

```bash
pytest
```
