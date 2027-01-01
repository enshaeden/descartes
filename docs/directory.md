# Descartes directory

Home searches names, IDs and email. Users and Groups open the employee directory. The original operator overview is now at `/dashboard`. Its links retain lifecycle, nested membership, comparison, audit and sync tools.

## Local review

Use a fresh disposable database for a local walkthrough. The first launch initializes an empty database. Version 4 adds workflow tables. An existing database requires a separately authorized upgrade with the repository's explicit init-db command. Older groups start with no assigned managers. An administrator should review them in Admin before enabling requests.

Run from the repository root with the existing environment. This example uses an empty database and the checked-in mock provider configuration. Keep live integrations disabled. Use the same database path for the app and worker.

```sh
demo_dir=$(mktemp -d)
export PYTHONPATH=src
uv run --no-sync python -m descartes.web --db-path "$demo_dir/demo.db" --port 8000
```

Sign in with the existing local operator account. Use the operator console to create two or more active people or run the sample inbound sync. In Admin, select a simulated application route. Open Groups, request an application group, select at least two managers and review it under Admin. Use the existing worker to deliver queued changes. In a separate shell set the database path to the same temporary file.

```sh
uv run --no-sync python -m descartes.worker --db-path "$demo_dir/demo.db" --once
```

## Identity and permissions

The local Basic resolver accepts the employee role. Use a deployment-specific auth configuration. Map authenticated account names to stable user IDs through the web process environment, for example `DESCARTES_IDENTITIES='{"jane":"u1001","jill":"u1002"}'`. These are example IDs. Mapping does not create accounts. Only active people with an employee or operator role receive self-service actions. Unmapped operators may still review requests. Reader accounts remain read-only.

An operator acts as administrator. A manager must have an active assignment for the exact group. At least two managers are required when saving. If no manager is available, requests remain pending while the operator restores assignments. The Admin page lists groups below the minimum. A single manager can approve subsequent manual membership requests. Pending status is public to signed-in viewers. Correction details are restricted to the requester and administrator.

## Routes and connectors

Send JSON to `POST /api/v1/directory/{action}`. Browser equivalents use `/directory/actions/{action}`, form encoding and a session CSRF token. Repeat fields for multi-select lists. Search with `GET /api/v1/directory?q=example`.

| Action | Fields and effect |
| --- | --- |
| create | Supply app, resource_type, resource_id, permission, managers, members and mode. For rule enrollment, omit manual members and supply rule. Destination is an optional configured webhook name. |
| join, remove | Use group_id. Removal also requires member_id and group manager authority. |
| configure | Send group_id and the complete managers list. Optional keep retains outgoing managers in manual groups. Set destination, policy and administrator minimum where applicable. Policy values are direct, review and admin. |
| preview, publish | Use group_id and rule. Include the preview version when publishing. Stale previews are rejected. |
| parse, matches | Send rule to inspect the parsed expression or matching names without changing membership. |
| decide | Send id and decision, either approved or denied. Group managers decide joins. Administrators decide creation and rule review. |
| correct | Supply group_id and details. The worker sends the report to the assigned destination. |
| route | Administrators set app and route for new groups. Options are simulated, okta and entra. |
| retry | Administrators send a failed delivery id. Ambiguous ticket attempts require a destination that deduplicates requests. |

A sample creation body follows.

```json
{"app":"gitlab","resource_type":"project","resource_id":"platform/api","permission":"developer","mode":"manual","managers":["u1001","u1002"],"members":[]}
```

Manual groups accept explicit members. Descartes rules use the mode `descartes` and conditions such as `department = "IT" AND (team = "Support" OR title CONTAINS "Engineer")`. Profile fields follow `config/iam.yaml` priorities. Optional title, team, subteam, start_date and gitlab values come from provider snapshot attributes. Use the local canonical group ID of a synchronized provider group as the rule for okta or entra. Provider rules stay with their provider.

Approval pins the provisioning route to that binding. Simulated grants stay in SQLite. GitLab, AWS and Slack catalog entries are examples. No direct live application connector is bundled. Identity routes need an exact permission mapping in the existing projection rules. Provider group confirmation establishes membership only. The existing optional live Okta path remains subject to its original configuration.

## Ticket delivery

Configure the same named destinations on the app and worker. An example value for `DESCARTES_TICKET_DESTINATIONS` is `{"IT":{"url":"https://tickets.example.invalid/corrections","deduplicates":true}}`. Only declare deduplication if the receiver honors the Idempotency-Key header. The worker sends group, user and details as JSON over HTTPS without redirects. It expects a successful JSON response containing an HTTPS url. Missing or unconfirmed deliveries appear under Admin for follow-up. A ticket never grants access.
