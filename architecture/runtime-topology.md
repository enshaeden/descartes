# Runtime topology

Descartes runs locally with SQLite. The standard setup has three runtime roles. The [three-role demo](../docs/directory.md#test-the-three-roles) runs a smaller setup in one process. Employee, manager and administrator describe user permissions, independent of the runtime roles below.

## Standard runtime

| Process | Command | Responsibility |
| --- | --- | --- |
| App | `uv run descartes-web --db-path "$db"` | Serve the portal, operator console and JSON API. Resolve identities, validate submissions and persist decisions. |
| Worker | `uv run descartes-worker --db-path "$db"` | Refresh enrollment, handle directory deliveries and process provider actions. |
| Scheduler | `uv run descartes-scheduler --db-path "$db"` | Expire temporary access and run recurring provider reconciliation. |

Use the same absolute path for `$db` in each shell and the same application and provider configuration. The CLI can operate on that file too. The worker and scheduler run independently of Flask. The scheduler does not process delivery jobs.

The app resolves HTTP Basic credentials through the configured principal resolver. The public health endpoints are `/healthz` and `/api/v1/healthz`. The operator console starts at `/dashboard`. The employee directory starts at `/`. Set `DESCARTES_IDENTITIES` on the app to map login names to canonical user IDs. See [directory permissions](../docs/directory.md#identity-and-permissions).

## Worker cycle and recovery

Run `uv run descartes-worker --db-path "$db" --once` for one cycle. **Leave at least one worker unfiltered.** Supplying `--provider okta` or `--provider entra` skips directory work entirely. In a local setup a single unfiltered worker covers both queues.

1. The worker refreshes each configured enrollment, updates membership sources and stages any required access changes.
2. It marks expired directory claims for attention and claims up to 25 due jobs. Each claim has a five-minute deadline. Delivery occurs after the claim. A successful attempt records the result.
3. The worker processes provider actions for enabled outbound providers. Provider actions retain their own idempotency keys, retry schedule and audit events.

| Work | Persisted state | Recovery |
| --- | --- | --- |
| Direct application grant or removal | `deliveries` with kind `application` | The simulated connector compares effective access with `simulated_access`. Check Admin for jobs requiring attention. |
| Eligibility correction | `deliveries` with kind `correction` | A missing destination immediately requires administrator attention. Check the external system before retrying an uncertain delivery. |
| Identity provider group projection | `provider_action_outbox` | Inspect Sync for provider errors. Retry or quarantine through provider remediation. |

The ticket connector validates `deduplicates` at startup. Only JSON booleans are accepted. The default is `false`. Check both web and worker settings for quoted booleans before upgrading. Custom hooks must also declare `deduplicates` as the boolean `True`. The worker checks this before scheduling and sending a retry. Administrator retries use the same check.

A failed application job or a correction to a deduplicating destination can retry once automatically after 60 seconds. Other failures require attention. An administrator can retry a correction after setting a destination if there were no attempts. After an attempt the original destination must support deduplication. The worker records an endpoint fingerprint before sending and blocks retries if the URL changes. Older attempted reports without a fingerprint require manual verification. Admin shows the full backlog in pages of 100. Filter by status with `/admin?status=attention&page=2`. The attention count covers all pages.

After upgrading an earlier version 4 installation, run the worker with the web and worker configurations aligned. Review `ENROLLMENT_INVALID` events and repair affected groups. Provider bindings without a saved projection approval require administrator review on the group page. Check the original remote target separately when retiring or changing a mapping. A new approval cannot remove residual access from an unmapped target. If only a worker was misconfigured, restore the approved configuration and retry the failed provider action. No schema migration is needed for these checks.

Direct application deliveries marked `superseded` are historical. Inspect the newest job for the group and verify remote access after an outage. Separate failures for individual users do not prevent attempts for the remaining users.

For provider actions, the worker records superseded completions as `PROVIDER_ACTION_SUPERSEDED`. A removed projection mapping fails only its own job. Inspect the mapping before retrying. Use the same build for all workers during rollout so that every writer checks claim ownership. The [webhook contract](../docs/directory.md#ticket-delivery) applies to both app and worker configuration.

## Disposable demo

`uv run scripts/demo.py` starts three loopback listeners at ports 8101 through 8103. `--port` changes the first port. Each Flask app has its own resolver, session key and cookie name. Browsers share cookies across ports on the same host, so each app uses a different cookie name. The three apps share one temporary database and a generated password.

The launcher seeds five users, three active application groups, a pending join and a pending creation proposal. It forces fake Okta membership, disables ticket destinations and selects simulated application routes. After initial seeding, it runs directory work every four seconds. Use the standard runtime to test continuous provider action processing or scheduled maintenance.

The terminal command `reset` waits for the request lock, closes the old sample environment and builds a fresh one while keeping the listeners and password. Refresh tabs to replace stale sessions and form tokens. Ctrl+C closes the listeners and removes the temporary database. Reset and exit leave the repository database alone.

## Schema workflow

The supported schema is version 4. A fresh empty SQLite file initializes automatically. The app, worker, scheduler and ordinary CLI commands reject older or newer schemas before processing work. For an authorized upgrade, the explicit command is `uv run descartes init-db --db-path "$db"`. It records applied versions in `schema_migrations`. No automatic downgrade is available.

Version 4 adds manager assignments, enrollment settings, application bindings, access requests, portal settings, delivery tracking and simulated access. Optional profile fields come from existing identity link metadata. Existing groups have no automatic manager assignments. Review Admin alerts and assign two active managers per group.

## Config compatibility

The supported `config_version` is 1 for `apps.yaml`, `roles.yaml`, `policies.yaml`, `iam.yaml` and `operator_auth.yaml`. Loaders reject missing or unsupported versions. There is no automatic config migration.

The normal local configuration uses fake providers. The optional live Okta integration covers outbound group membership only. A configured HTTPS ticket destination is a separate external integration. The [architecture decisions](decisions.md) describe approval and delivery boundaries.
