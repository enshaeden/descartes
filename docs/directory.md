# Descartes directory

Home searches names, IDs and email. Users and Groups open the employee directory. The original operator overview is now at `/dashboard`. Its links retain lifecycle, nested membership, comparison, audit and sync tools.

## Test the three roles

Run `uv run scripts/demo.py` from the repository root. Use the password printed in that terminal for all three logins. If the default ports are busy, pass `--port 8211` and use the three URLs the script prints.

| Account | Start here | Expected result |
| --- | --- | --- |
| Jane Doe, employee | [Home](http://127.0.0.1:8101/) | Search for Jane and open **Member of**. The GitLab platform request is pending. Search for `app-slack-workspace-admin` and request access. |
| Jill Lian, manager | [Requests](http://127.0.0.1:8102/directory/requests) | Review the GitLab and Slack joins. Approve Slack and refresh Jane’s profile to see active membership. |
| Jac Son, administrator | [Admin](http://127.0.0.1:8103/admin) | Approve the GitHub `acme/tools` proposal. The new group binds write access and includes Jane and both managers. |

Type `reset` and press Enter in the same terminal. Reload open tabs to obtain fresh form tokens. The original GitLab and GitHub requests return. The Slack request disappears. Ctrl+C stops the servers. Every launch starts with a new disposable database and password.

The demo uses simulated Slack, GitLab and GitHub routes. To test blocked activation, propose a scoped grant for an application without a route. To test correction fallback, open the GitLab IT service group as Jane and select **Request eligibility correction**. The demo has no ticket destinations, so a submitted correction appears in Admin for follow-up.

## Running the normal services

Use the same SQLite file for the app and an unfiltered worker. Fresh databases initialize automatically. Existing databases below version 4 need an explicit upgrade. The [runtime guide](../architecture/runtime-topology.md) describes startup checks and worker responsibilities. Review existing groups under Admin and assign managers before inviting employees to request access.

## Identity and permissions

The local Basic resolver accepts the employee role. Use a deployment-specific auth configuration. Map authenticated account names to stable user IDs through the web process environment, for example `DESCARTES_IDENTITIES='{"jane":"u1001","jill":"u1002"}'`. These are example IDs. Mapping does not create accounts. Only active people with an employee or operator role receive self-service actions. Unmapped operators may still review requests. Reader accounts remain read-only.

An operator acts as administrator. A manager must have an active assignment for the exact group. At least two managers are required when saving. If no manager is available, requests remain pending while the operator restores assignments. The Admin page lists groups below the minimum. A single manager can approve subsequent manual membership requests. Pending status is public to signed-in viewers. Correction details are restricted to the requester and administrator.

## Membership and approval rules

| Enrollment | Who becomes a member | How membership changes |
| --- | --- | --- |
| Manual | Managers, approved initial members and approved joiners | One active group manager can approve a join or remove a manual membership. Administrator status alone cannot authorize either action. |
| Descartes | Active users who match the expression, plus active managers | A permitted editor previews and publishes the rule. Employees can report eligibility errors. |
| Okta or Entra | Active users in the selected synchronized source group | The provider controls membership. An excluded manager retains management rights. |

Managers and administrators can replace the manager list. Save at least two distinct active people. In manual groups, `keep=true` retains outgoing managers as manual members. Removing the manager assignment alone leaves any independent membership intact. Rule groups reject manual exceptions.

**Member of** shows active direct memberships and pending joins. **Owner of** lists active manager assignments. Inactive users retain historical records but appear in neither active list. The group table shows active users and pending joins. It uses the earliest available manual, manager or local rule membership timestamp. Provider-only dates are unknown. Signed-in directory viewers can see pending joins on these pages. The Requests page limits full records to the requester, relevant join managers and administrators.

For Descartes rules, the default `direct` policy lets managers publish. Under `review`, manager publication submits a proposal for administrator approval. Under `admin`, only administrators can preview and publish. Managers can set a policy at least as restrictive as the administrator’s minimum. Administrators may publish directly. If the preview becomes stale, preview again. A stale pending proposal must be denied before the same manager can resubmit it. Admin and Requests disable approval for stale rule previews, proposals from former managers and invalid rules in either a rule change or a group creation request. Both pages show the reason beside the affected proposal. An administrator can deny it and continue reviewing other proposals. The 1,000-character limit applies to pending proposals from earlier builds, even when longer published rules still run.

## Routes and connectors

Send JSON to `POST /api/v1/directory/{action}`. The review endpoint is for API clients. The browser loads the same review automatically. Browser forms use `/directory/actions/{action}`, form encoding and a session CSRF token. Repeat fields for multi-select lists. Search with `GET /api/v1/directory?q=example`.

| Action | Fields and effect |
| --- | --- |
| create | Supply app, resource_type, resource_id, permission, managers, members and mode. For rule enrollment, omit manual members and supply rule. Destination is an optional configured webhook name. |
| join, remove | Use group_id. Removal also requires member_id and group manager authority. |
| configure | Send group_id and the complete managers list. Optional keep retains outgoing managers in manual groups. Set destination, policy and administrator minimum where applicable. Policy values are direct, review and admin. |
| preview, publish | Use group_id and rule. Include the preview version when publishing. Stale previews are rejected. |
| parse, matches | Send rule to inspect the parsed expression or matching names without changing membership. |
| review | Administrators send a pending creation request ID in `id`. Inspect the proposal, route, provider targets, matches and initial members. Save the returned `version`. |
| decide | Send `id` and `decision` (`approved` or `denied`). Creation approval also requires the current review `version`. Group managers decide joins. Administrators decide creation and rule review. |
| correct | Supply group_id and details. The worker sends the report to the assigned destination. |
| route | Administrators set app and route for new groups. Options are simulated, okta and entra. |
| retry | Administrators send a failed delivery id. Ambiguous ticket attempts require a destination that deduplicates requests. |

A creation proposal covers the binding, enrollment, managers and initial membership together. The group name uses `app-{app}-{resource slug}-{permission}`. Descartes lowercases the resource ID and replaces runs of characters outside `a-z`, digits and underscores with hyphens, trimming outer hyphens. Distinct inputs can produce the same name. The service checks availability again on approval.

This example sends a proposal to `POST /api/v1/directory/create` on a fresh instance with users `u1001` and `u1002`.

```json
{"app":"gitlab","resource_type":"project","resource_id":"platform/api","permission":"developer","mode":"manual","managers":["u1001","u1002"],"members":[]}
```

Manual groups accept explicit members. Descartes rules use the mode `descartes` and conditions such as `department = "IT" AND (team = "Support" OR title CONTAINS "Engineer")`. Profile fields follow `config/iam.yaml` priorities. Optional title, team, subteam, start_date and gitlab values come from provider snapshot attributes. Use the local canonical group ID of a synchronized provider group as the rule for okta or entra. Provider rules stay with their provider.

The visual builder and advanced editor use the same grammar. Compare `user_id`, `name`, `email`, `department`, `manager`, `role` or any optional profile field with a double-quoted string. Comparisons support `=`, `!=` and `CONTAINS` and ignore case. A missing field never matches, even with `!=`. Parentheses override the default precedence of `AND` before `OR`. New expressions and edits are limited to 1,000 characters. Descartes still evaluates saved expressions up to the earlier 2,048-character limit. If a saved rule cannot be evaluated, its rule-derived members lose that source of access. Manager membership remains independent. Managers and administrators can correct the expression on the group page. Other groups and employee terminations continue to process. `matches` returns names for the expression alone. `preview` includes managers and reports the membership changes by user ID.

The administrator must review again if the route, targets or initial member list changes before approval. The request remains pending. Denial does not require a review version. Refresh an older Admin tab before approving.

Approval pins the provisioning route to that binding. Simulated grants stay in SQLite. GitLab, AWS and Slack catalog entries are examples. No direct live application connector is bundled. Identity routes need an exact permission mapping in the existing projection rules. Provider group confirmation establishes membership only. The existing optional live Okta path remains subject to its original configuration.

## Changes after approval

For provider groups, the approval covers the live or simulated execution mode and the exact target IDs. Missing approval records and changed configurations block affected writes. Align the web and worker configuration first. If the change is intentional, an administrator must open the group, check the mode, targets and current users, and select **Approve projection**. The browser submits `group_id`, `version` and the CSRF token to `POST /directory/actions/approve_projection`. A stale review requires a refresh. A removed mapping must be restored or replaced before review.

For direct connectors, a membership change supersedes unfinished deliveries for the same binding. The worker attempts removals first and continues with other users after a failure. Admin lists superseded jobs for history. Only the latest failed job can be retried.

Inbound sync rejects a canonical group ID already owned locally or by a different provider identity. Resolve the mapping explicitly before retrying sync. A synchronized group accepts only memberships from its owning provider, even if an earlier build left local memberships or manual settings behind.

## Ticket delivery

Configure the same named destinations on the app and worker. An example value for `DESCARTES_TICKET_DESTINATIONS` is `{"IT":{"url":"https://tickets.example.invalid/corrections","deduplicates":true}}`. Set `deduplicates` to the JSON boolean `true` only if the receiver honors the Idempotency-Key header. Omitting the field or setting it to `false` disables automatic retries after an uncertain send. Quoted values such as `"false"` and other non-boolean values prevent startup. The worker sends group, user and details as JSON over HTTPS without redirects. It expects a successful JSON response containing an HTTPS url. Missing or unconfirmed deliveries appear under Admin for follow-up. A ticket never grants access.

Admin shows 100 deliveries per page. Use the status filters and the total **Attention** count to find unresolved reports. Before the first attempt, setting a missing destination lets an administrator retry. After an attempt, retries use the original destination and idempotency key. A changed URL under the same destination name blocks retries. Verify uncertain reports directly with the original ticket system.

## Operator compatibility

For groups with enrollment settings, use the directory for membership changes. Legacy operator forms and JSON membership endpoints can still edit unmanaged manual groups. The operator detail page distinguishes metadata editing from membership editing. Each person appears once with all membership sources. Canonical profile changes recompute local eligibility in the same transaction. The worker delivers changes to external systems asynchronously.
