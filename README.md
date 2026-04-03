# Descartes

## What this is

Descartes is a local control-plane model for identity lifecycle, access state, and provider reconciliation. It stores canonical state in SQLite, applies policy from YAML, and exposes the same behavior through a CLI, a server-rendered web UI, and a versioned JSON API. The current Python package and entry points retain the `identity_lifecycle_lab` and `identity-lifecycle-lab` names.

## Problem space

Identity lifecycle work becomes difficult when role baselines, manual exceptions, temporary elevation, provider state, and audit evidence must remain consistent across the same change. The operational problem is not creating records. It is reconciling canonical intent with projected provider state and retaining deterministic evidence for what changed, why it changed, and what remains out of sync.

## Design approach

The system keeps a canonical control plane and pushes provider-specific behavior to the edge.

- Canonical users, groups, org units, resources, and relationship tuples are stored locally.
- Access is modeled as `app + optional resource scope + permission` instead of provider-native grant shapes.
- Lifecycle and access changes flow through `IdentityLifecycleService`, which owns reconciliation, audit emission, and provider projection.
- Policy remains in `config/` so role baselines, break-glass policy, application schemas, field authority, and projection rules do not require code changes.
- Outbound provider work is staged durably before execution so retries and drift remain inspectable.

## Key capabilities

- Canonical lifecycle operations for create, role change, terminate, and reactivate.
- Scoped RBAC, relationship-derived access, durable manual grants, and time-bound break-glass access.
- Inbound and outbound Okta and Entra sync with drift tracking and projection bindings.
- Append-only audit records with trigger-enforced immutability and hash-chain verification.
- A shared application service behind the CLI, web UI, and `/api/v1`.

## Architecture

The repository is organized around control-plane boundaries rather than interface boundaries.

```text
CLI / Web UI / JSON API
  -> bootstrap.build_service(...)
    -> IdentityLifecycleService
      -> domain policy and grant model
      -> SQLite store
      -> provider connectors and projection engine
      -> audit log
```

Primary directories:

- `src/identity_lifecycle_lab/domain/`: immutable domain types, IAM config types, and access validation.
- `src/identity_lifecycle_lab/application/`: lifecycle orchestration, reconciliation, comparison, sync, and operator read models.
- `src/identity_lifecycle_lab/infrastructure/`: YAML loading, SQLite persistence, fake provider connectors, and mock provisioning targets.
- `config/`: application catalog, role baselines, break-glass policy, and IAM control-plane configuration.
- `docs/`: operator and contributor interface references.
- `architecture/decisions.md`: design constraints, tradeoffs, rollback notes, and known limits.

Reviewer entry points:

1. Read [`architecture/decisions.md`](architecture/decisions.md) for the system boundaries and tradeoffs.
2. Read [`docs/service-api.md`](docs/service-api.md) for the lifecycle and reconciliation surface.
3. Read [`docs/api.md`](docs/api.md) and [`docs/interface-inventory.md`](docs/interface-inventory.md) for the operator-facing interfaces.

## Usage

Local setup:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m identity_lifecycle_lab init-db
identity-lifecycle-lab-web --db-path state/identity-lifecycle-lab.db --port 8000
```

The default database path is `state/identity-lifecycle-lab.db`. Override it with `--db-path` when required.

Core operator flows:

```bash
python -m identity_lifecycle_lab import-users --file data/sample_users.json
python -m identity_lifecycle_lab show-user --user-id u1001
python -m identity_lifecycle_lab change-role --user-id u1001 --new-role platform_engineer --actor manager.approval
python -m identity_lifecycle_lab sync-provider --provider okta --direction inbound
python -m identity_lifecycle_lab show-sync-status
python -m identity_lifecycle_lab verify-audit
```

Break-glass and lifecycle examples:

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

python -m identity_lifecycle_lab terminate-user \
  --user-id u1003 \
  --actor hr.workflow \
  --reason "employment ended"

python -m identity_lifecycle_lab reactivate-user \
  --user-id u1003 \
  --actor hr.workflow \
  --reason "rehire approved"
```

Validation:

```bash
.venv/bin/pytest
```

Interface references:

- [`docs/api.md`](docs/api.md): `/api/v1` JSON API.
- [`docs/interface-inventory.md`](docs/interface-inventory.md): CLI and server-rendered UI inventory.
- [`docs/service-api.md`](docs/service-api.md): internal service surface used by every interface.

## Tradeoffs and limitations

- SQLite keeps the system deterministic and inspectable, but it is a single-node store and not a multi-operator production control plane.
- Okta and Entra integrations are fake local connectors. They exercise lifecycle and reconciliation behavior without live provider credentials.
- Outbound provider work is durable and retryable, but queue processing still runs inline during sync rather than in a separate worker.
- Break-glass expiry is operator-triggered through `expire-access`; there is no background scheduler.
- Permission reconciliation is exact-match on the full scoped key. Permission hierarchy expansion is out of scope.
- Provider projection currently targets group membership. It does not model the full administrative surface of each provider.
- The web UI is local and unauthenticated by design. A real deployment would require authentication, authorization, TLS, and externalized secrets handling.

## Future work

- Move provider action processing and expiry cleanup into separate background execution paths.
- Add a migration workflow beyond startup schema updates if the persistence model grows further.
- Add deployment-facing authentication and authorization only if the tool stops being local-only.
