"""Directory operations shared by the portal and its JSON endpoints."""

import hashlib
import json
import re
import sqlite3
import time
from dataclasses import dataclass

from descartes.domain.enrollment import PROFILE_FIELDS, evaluate_rule, parse_rule
from descartes.domain.exceptions import DomainValidationError as Invalid
from descartes.domain.models import PermissionGrant
from descartes.infrastructure.connectors.application import SimulatedConnector

POLICIES = ("direct", "review", "admin")
MODES = ("manual", "descartes", "okta", "entra")


@dataclass(frozen=True)
class Viewer:
    actor: str
    user_id: str | None
    admin: bool = False


def require(test, message):
    if not test:
        raise Invalid(message)


def authorize(test):
    if not test:
        raise PermissionError("You do not have permission for this action.")


def permission(spec):
    return PermissionGrant(
        app_id=spec["app"],
        resource_type=spec["resource_type"],
        resource_id=spec["resource_id"],
        permission=spec["permission"],
    )


class Directory:
    def __init__(self, service):
        self.service = service
        self.store = service.store
        self.connectors = {"simulated": SimulatedConnector(service)}
        self.webhooks = {}

    @property
    def db(self):
        return self.store.connection

    def rows(self, sql, *args):
        return [dict(row) for row in self.db.execute(sql, args)]

    def one(self, sql, *args):
        row = self.db.execute(sql, args).fetchone()
        return dict(row) if row else {}

    def audit(self, actor, event, subject, **details):
        self.store.append_audit_event(
            event_type=event,
            actor=actor,
            subject_id=subject,
            payload=details,
            occurred_at=self.service._utcnow(),
        )

    def active(self, uid):
        return bool(
            self.one("SELECT 1 FROM users WHERE user_id=? AND status='active'", uid)
        )

    def profile(self, uid):
        user = self.service._require_user(uid)
        profile = user.to_dict()
        sources = {
            link.provider_id.value: dict(link.metadata)
            for link in self.store.list_external_identity_links(user_id=uid)
        }
        for key in PROFILE_FIELDS:
            rule = self.service.iam_config.field_authority.get(key)
            order = rule.precedence if rule else ("entra", "okta")
            profile[key] = next(
                (
                    sources[p][key]
                    for p in order
                    if sources.get(p, {}).get(key, "").strip()
                ),
                None,
            )
        manager = self.store.get_user(user.manager)
        if manager and manager.user_id != uid:
            profile["manager_name"] = manager.name
            skip = self.store.get_user(manager.manager)
            if skip and skip.user_id not in {uid, manager.user_id}:
                profile["skip_manager"] = skip.name
        return profile

    def settings(self, gid):
        group = self.service._require_group(gid)
        return self.one("SELECT * FROM enrollment WHERE group_id=?", gid) or {
            "mode": group.provider_id.value if group.provider_id else "manual",
            "policy": "direct",
            "minimum": "direct",
            "revision": 0,
            "rule": gid if group.provider_id else "",
            "destination": "",
        }

    def managers(self, gid):
        return self.rows(
            """SELECT u.user_id,u.name FROM users u JOIN group_managers m USING(user_id)
                         WHERE m.group_id=? AND u.status='active' ORDER BY u.name""",
            gid,
        )

    def manages(self, uid, gid):
        return any(m["user_id"] == uid for m in self.managers(gid))

    def members(self, gid):
        return self.rows(
            """SELECT u.user_id,u.name,u.email,
            min(CASE WHEN m.source IN ('manual','manager','rule') THEN m.created_at END) joined
            FROM group_memberships m JOIN users u ON m.member_id=u.user_id
            WHERE m.group_id=? AND m.member_type='user' AND u.status='active'
            GROUP BY u.user_id ORDER BY u.name""",
            gid,
        )

    def source_members(self, gid, source):
        return {
            r["member_id"]
            for r in self.rows(
                "SELECT member_id FROM group_memberships WHERE group_id=? AND source=? AND member_type='user'",
                gid,
                source,
            )
        }

    def set_members(self, gid, source, desired):
        old = self.source_members(gid, source)
        now = self.service._utcnow().isoformat()
        for uid in old - desired:
            self.db.execute(
                """DELETE FROM group_memberships WHERE group_id=? AND member_id=?
                            AND member_type='user' AND source=?""",
                (gid, uid, source),
            )
        for uid in desired - old:
            self.db.execute(
                """INSERT INTO group_memberships
                (group_id,member_type,member_id,source,created_at,updated_at)
                VALUES (?,'user',?,?,?,?)""",
                (gid, uid, source, now, now),
            )
        if old != desired:
            self.audit(
                "directory",
                "MEMBERSHIP_RECONCILED",
                gid,
                source=source,
                added=sorted(desired - old),
                removed=sorted(old - desired),
            )

    def match(self, mode, rule):
        if mode == "descartes":
            tree = parse_rule(rule)
            return {
                u.user_id
                for u in self.store.list_users()
                if u.status.value == "active"
                and evaluate_rule(tree, self.profile(u.user_id))
            }
        group = self.store.get_group(rule)
        require(
            group and group.provider_id and group.provider_id.value == mode,
            "Select a synchronized group from the chosen identity provider.",
        )
        return {r["user_id"] for r in self.members(rule)}

    def preview(self, gid, rule):
        settings = self.settings(gid)
        require(
            settings["mode"] == "descartes",
            "Only Descartes rules can be published here.",
        )
        current = {r["user_id"] for r in self.members(gid)}
        desired = self.match("descartes", rule) | {
            m["user_id"] for m in self.managers(gid)
        }
        data = [gid, settings["revision"], rule, sorted(current), sorted(desired)]
        return {
            "added": sorted(desired - current),
            "removed": sorted(current - desired),
            "version": hashlib.sha256(json.dumps(data).encode()).hexdigest(),
        }

    def reconcile(self, gid):
        settings = self.settings(gid)
        mode = settings["mode"]
        managers = {m["user_id"] for m in self.managers(gid)}
        self.set_members(gid, "manager", managers if mode in MODES[:2] else set())
        if mode != "manual" and not self.store.get_group(gid).provider_id:
            self.set_members(
                gid,
                "rule" if mode == "descartes" else "external",
                self.match(mode, settings["rule"]),
            )
        self.db.execute(
            """UPDATE access_requests SET status='fulfilled', decided_at=?
            WHERE kind='join' AND subject=? AND status='pending' AND requester IN
            (SELECT member_id FROM group_memberships WHERE group_id=? AND member_type='user')""",
            (self.service._utcnow().isoformat(), gid, gid),
        )
        self.queue_access(gid)

    def assign(self, gid, ids):
        require(
            len(ids) >= 2 and all(self.active(uid) for uid in ids),
            "Select at least two distinct active managers.",
        )
        self.db.execute("DELETE FROM group_managers WHERE group_id=?", (gid,))
        self.db.executemany(
            "INSERT INTO group_managers VALUES (?,?)", [(gid, uid) for uid in ids]
        )

    def configure(self, viewer, gid, data):
        settings = self.settings(gid)
        managers = {m["user_id"] for m in self.managers(gid)}
        authorize(viewer.admin or viewer.user_id in managers)
        ids = set(data["managers"])
        removed = managers - ids
        self.assign(gid, ids)
        if data.get("keep") in (True, "yes"):
            require(settings["mode"] == "manual", "No manual rule exceptions.")
            self.set_members(
                gid, "manual", self.source_members(gid, "manual") | removed
            )
        minimum = data.get("minimum", settings["minimum"])
        authorize(viewer.admin or minimum == settings["minimum"])
        policy = data.get("policy", settings["policy"])
        require(
            policy in POLICIES
            and minimum in POLICIES
            and POLICIES.index(policy) >= POLICIES.index(minimum),
            "Policy exceeds administrator limits.",
        )
        destination = data.get("destination", settings["destination"])
        require(
            not destination
            or destination in self.webhooks
            or destination == settings["destination"],
            "Unknown correction destination.",
        )
        self.db.execute(
            """INSERT INTO enrollment VALUES (?,?,?,?,?,?,1)
             ON CONFLICT(group_id) DO UPDATE SET destination=excluded.destination,
             policy=excluded.policy, minimum=excluded.minimum, revision=revision+1""",
            (gid, settings["mode"], settings["rule"], destination, policy, minimum),
        )
        self.audit(
            viewer.actor,
            "GROUP_MANAGERS_UPDATED",
            gid,
            managers=sorted(ids),
            removed=sorted(removed),
            policy=policy,
            minimum=minimum,
            destination=destination,
        )
        self.reconcile(gid)

    def submit(self, viewer, kind, subject, data):
        requester = viewer.user_id or viewer.actor
        cursor = self.db.execute(
            """INSERT INTO access_requests(kind,subject,requester,data,created)
            VALUES (?,?,?,?,?)""",
            (
                kind,
                subject,
                requester,
                json.dumps(data),
                self.service._utcnow().isoformat(),
            ),
        )
        self.audit(
            viewer.actor,
            "REQUEST_OPENED",
            subject,
            kind=kind,
            request_id=cursor.lastrowid,
        )
        return {"request_id": cursor.lastrowid, "status": "pending"}

    def validate_spec(self, spec):
        grant = permission(spec)
        require(
            grant.app_id != "control_plane"
            and grant.resource_type
            and grant.resource_id,
            "Choose a scoped application permission.",
        )
        self.service.catalog.validate_permission_grant(grant)
        mode = spec["mode"]
        require(mode in MODES, "Unknown enrollment mode.")
        ids = set(spec["managers"])
        require(
            len(ids) >= 2 and all(self.active(uid) for uid in ids),
            "Select two active managers.",
        )
        if mode != "manual":
            require(not spec["members"], "Rule groups cannot include manual members.")
            self.match(mode, spec["rule"])
        else:
            require(
                all(self.active(uid) for uid in spec["members"]),
                "Select active members.",
            )
        slug = re.sub("[^a-z0-9_]+", "-", grant.resource_id.lower()).strip("-")
        require(
            slug and len(grant.resource_id) <= 160,
            "Enter a resource name up to 160 characters.",
        )
        name = f"app-{grant.app_id}-{slug}-{grant.permission}"
        require(not self.store.get_group(name), "Group already exists.")
        return name

    def route(self, spec):
        grant = permission(spec)
        route = self.one(
            "SELECT value FROM portal_settings WHERE kind='route' AND name=?",
            grant.app_id,
        ).get("value")
        if route in self.connectors:
            try:
                self.connectors[route].validate_target(grant)
            except (Invalid, OSError, RuntimeError):
                return None
            return route
        for rule in self.service.iam_config.projection_rules:
            provider = rule.provider_id
            if (
                route == provider.value
                and rule.permission_grant == grant
                and provider in self.service.connectors
                and self.service.iam_config.providers[provider].enabled
                and self.service.iam_config.providers[provider].outbound_enabled
            ):
                return route
        return None

    def creation_review(self, request_id, spec):
        route = self.route(spec)
        matches = sorted(
            spec["members"]
            if spec["mode"] == "manual"
            else self.match(spec["mode"], spec["rule"])
        )
        managers = spec["managers"] if spec["mode"] in MODES[:2] else []
        targets = sorted(
            rule.target_id
            for rule in self.service.iam_config.projection_rules
            if rule.provider_id.value == route
            and rule.permission_grant == permission(spec)
        )
        live_projection = any(
            provider.value == route
            and getattr(connector, "group_membership_client", None) is not None
            for provider, connector in self.service.connectors.items()
        )
        review = {
            "id": int(request_id),
            "live_projection": live_projection,
            "proposal": spec,
            "route": route,
            "targets": targets,
            "matches": matches,
            "initial_members": sorted(set(matches).union(managers)),
        }
        review["version"] = hashlib.sha256(
            json.dumps(review, sort_keys=True).encode()
        ).hexdigest()
        return review

    def activate(self, gid, spec):
        require(self.validate_spec(spec) == gid, "Changed proposal.")
        route = self.route(spec)
        require(route, "Activation blocked. Configure a matching provisioning target.")
        if spec["mode"] in MODES[2:]:
            external = self.store.get_group(spec["rule"])
            require(
                not any(
                    r.provider_id == external.provider_id
                    and r.target_id == external.external_id
                    for r in self.service.iam_config.projection_rules
                ),
                "An outbound target cannot control enrollment.",
            )
        now = self.service._utcnow().isoformat()
        self.db.execute(
            """INSERT INTO groups(group_id,name,source,created_at,updated_at)
                           VALUES (?,?,'application',?,?)""",
            (gid, gid, now, now),
        )
        self.db.execute(
            "INSERT INTO enrollment(group_id,mode,rule,destination) VALUES (?,?,?,?)",
            (gid, spec["mode"], spec.get("rule", ""), spec.get("destination", "")),
        )
        grant = permission(spec)
        self.db.execute(
            "INSERT INTO group_bindings VALUES (?,?,?,?,?,?)",
            (
                gid,
                grant.app_id,
                grant.resource_type,
                grant.resource_id,
                grant.permission,
                route,
            ),
        )
        self.audit(
            "directory",
            "APPLICATION_GROUP_ACTIVATED",
            gid,
            managers=spec["managers"],
            binding=grant.to_dict(),
            route=route,
            enrollment=spec["mode"],
        )
        self.assign(gid, set(spec["managers"]))
        self.set_members(gid, "manual", set(spec["members"]))
        self.reconcile(gid)

    def publish(self, gid, spec):
        preview = self.preview(gid, spec["rule"])
        require(
            preview["version"] == spec["version"], "Membership changed. Preview again."
        )
        self.db.execute(
            "UPDATE enrollment SET rule=?,revision=revision+1 WHERE group_id=?",
            (spec["rule"], gid),
        )
        self.reconcile(gid)

    def decide(self, viewer, data):
        req = self.one(
            "SELECT * FROM access_requests WHERE id=? AND status='pending'", data["id"]
        )
        require(req, "Request already decided or missing.")
        gid, kind, uid = req["subject"], req["kind"], req["requester"]
        authorize(self.manages(viewer.user_id, gid) if kind == "join" else viewer.admin)
        status = data["decision"]
        require(status in ("approved", "denied"), "Choose a decision.")
        self.db.execute(
            "UPDATE access_requests SET status=?,decided_by=?,decided_at=? WHERE id=?",
            (status, viewer.actor, self.service._utcnow().isoformat(), req["id"]),
        )
        spec = json.loads(req["data"])
        if status == "approved":
            if kind == "create":
                review = self.creation_review(req["id"], spec)
                require(
                    review["route"],
                    "Activation blocked. Configure a matching provisioning target.",
                )
                require(
                    data.get("version") == review["version"],
                    "Creation review expired or missing. Review the proposal again.",
                )
                self.activate(gid, spec)
            elif kind == "rule":
                require(
                    self.manages(uid, gid), "Requester no longer manages this group."
                )
                self.publish(gid, spec)
            else:
                require(
                    self.active(uid) and self.settings(gid)["mode"] == "manual",
                    "Requester or group is no longer eligible.",
                )
                self.set_members(
                    gid, "manual", self.source_members(gid, "manual") | {uid}
                )
                self.reconcile(gid)
        self.audit(
            viewer.actor, "REQUEST_DECIDED", gid, request_id=req["id"], decision=status
        )
        return {"status": status}

    def command(self, viewer, action, data):
        """Serialize decisions and authorization with the writes they protect."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            authorize(viewer.admin or self.active(viewer.user_id))
            result = self._command(viewer, action, data)
            self.db.commit()
            return result or {"status": "saved"}
        except sqlite3.IntegrityError as exc:
            self.db.rollback()
            raise Invalid("Duplicate request or conflicting record.") from exc
        except Exception:
            self.db.rollback()
            raise

    def _command(self, viewer, action, data):
        if action == "review":
            authorize(viewer.admin)
            req = self.one(
                """SELECT * FROM access_requests
                   WHERE id=? AND kind='create' AND status='pending'""",
                data["id"],
            )
            require(req, "No pending creation proposal.")
            return self.creation_review(req["id"], json.loads(req["data"]))
        if action == "decide":
            return self.decide(viewer, data)
        if action == "retry":
            authorize(viewer.admin)
            job = self.one(
                "SELECT * FROM deliveries WHERE id=? AND status='attention'", data["id"]
            )
            require(job, "No failed delivery.")
            if job["kind"] == "correction":
                # Only unattempted reports can follow a newly configured destination.
                target = (
                    job["target"]
                    if job["attempts"]
                    else self.settings(json.loads(job["data"])["group"])["destination"]
                )
                hook = self.webhooks.get(target)
                require(
                    hook is not None
                    and (
                        not job["attempts"]
                        or (
                            getattr(hook, "deduplicates", False)
                            and json.loads(job["data"]).get("_destination_id")
                            == getattr(hook, "destination_id", target)
                        )
                    ),
                    "Verify the external ticket first.",
                )
            else:
                target = job["target"]
            self.db.execute(
                "UPDATE deliveries SET status='queued',target=?,next_run=0 WHERE id=?",
                (target, job["id"]),
            )
            self.audit(viewer.actor, "DELIVERY_RETRIED", str(job["id"]))
            return
        if action == "route":
            authorize(viewer.admin)
            require(
                data["app"] in self.service.catalog.applications
                and data["app"] != "control_plane",
                "Unknown application.",
            )
            require(
                data["route"] in {"okta", "entra", *self.connectors},
                "Unknown connector.",
            )
            self.db.execute(
                "INSERT OR REPLACE INTO portal_settings VALUES ('route',?,?)",
                (data["app"], data["route"]),
            )
            self.audit(
                viewer.actor,
                "APPLICATION_ROUTE_CHANGED",
                data["app"],
                route=data["route"],
            )
            return
        if action == "create":
            require(
                not data.get("destination") or data["destination"] in self.webhooks,
                "Unknown correction destination.",
            )
            name = self.validate_spec(data)
            keys = (
                "app",
                "resource_type",
                "resource_id",
                "permission",
                "managers",
                "members",
                "mode",
                "rule",
                "destination",
            )
            return self.submit(
                viewer, "create", name, {k: data[k] for k in keys if k in data}
            )
        gid = data["group_id"]
        settings = self.settings(gid)
        if action == "remove":
            authorize(self.manages(viewer.user_id, gid))
            require(settings["mode"] == "manual", "No manual rule exceptions.")
            uid = data["member_id"]
            members = self.source_members(gid, "manual")
            require(uid in members, "No manual membership.")
            self.set_members(gid, "manual", members - {uid})
            self.audit(viewer.actor, "MANUAL_MEMBERSHIP_REMOVED", gid, member=uid)
            self.reconcile(gid)
            return
        if action == "configure":
            return self.configure(viewer, gid, data)
        if action in ("preview", "publish"):
            authorize(
                viewer.admin
                or (settings["policy"] != "admin" and self.manages(viewer.user_id, gid))
            )
            preview = self.preview(gid, data["rule"])
            if action == "preview":
                return preview
            if settings["policy"] == "review" and not viewer.admin:
                require(data["version"] == preview["version"], "Preview again.")
                return self.submit(viewer, "rule", gid, data)
            self.publish(gid, data)
            self.audit(viewer.actor, "RULE_PUBLISHED", gid, **preview)
            return
        authorize(self.active(viewer.user_id))
        if action == "join":
            require(
                settings["mode"] == "manual",
                "Request an eligibility correction instead.",
            )
            require(
                not any(m["user_id"] == viewer.user_id for m in self.members(gid)),
                "Already a member.",
            )
            return self.submit(viewer, "join", gid, {})
        if action == "correct":
            require(
                settings["mode"] != "manual" and data["details"].strip(),
                "Enter the correction.",
            )
            target = settings["destination"]
            delivery = self.enqueue(
                "correction",
                target,
                {
                    "group": gid,
                    "user": viewer.user_id,
                    "details": data["details"][:2000],
                },
            )
            self.audit(viewer.actor, "CORRECTION_SUBMITTED", gid, delivery=delivery)
            return {"delivery_id": delivery}
        raise Invalid("Unknown operation.")

    def enqueue(self, kind, target, payload):
        status = (
            "attention"
            if kind == "correction" and target not in self.webhooks
            else "queued"
        )
        return self.db.execute(
            "INSERT INTO deliveries(kind,target,data,status) VALUES (?,?,?,?)",
            (kind, target, json.dumps(payload), status),
        ).lastrowid

    def provisioning_status(self, gid):
        binding = self.one("SELECT * FROM group_bindings WHERE group_id=?", gid)
        if not binding:
            return ""
        route = binding["route"]
        if route in self.connectors:
            job = self.one(
                "SELECT status FROM deliveries WHERE target=? AND kind='application' ORDER BY id DESC LIMIT 1",
                gid,
            )
            return f"{route.title()} · {job.get('status', 'No changes')}"
        for rule in self.service.iam_config.projection_rules:
            if (
                rule.permission_grant == permission(binding)
                and rule.provider_id.value == route
            ):
                connector = self.service.connectors.get(rule.provider_id)
                mode = (
                    "Live"
                    if getattr(connector, "group_membership_client", None)
                    else "Simulated"
                )
                job = self.store.get_provider_action(
                    provider_id=rule.provider_id,
                    idempotency_key=f"group:{rule.target_id}:membership",
                )
                state = job.status.value if job else "Waiting"
                return f"{mode} {route.title()} group · {rule.target_id} · {state}"
        return "Mapping unavailable"

    def queue_access(self, gid):
        from descartes.domain.iam import ProviderActionType

        binding = self.one("SELECT * FROM group_bindings WHERE group_id=?", gid)
        if not binding:
            return
        grant = permission(binding)
        route = binding["route"]
        if route in self.connectors:
            # Record intent locally. Remote reads belong outside the write transaction.
            subjects = sorted(
                u.user_id
                for u in self.store.list_users()
                if u.status.value == "active"
                and grant in self.service._effective_permission_set(u.user_id)
            )
            previous = self.one(
                """SELECT status,data FROM deliveries WHERE kind='application'
                   AND target=? ORDER BY id DESC LIMIT 1""",
                gid,
            )
            if previous and (
                previous["status"] != "delivered"
                or json.loads(previous["data"]).get("subjects") == subjects
            ):
                return
            self.enqueue("application", gid, {"subjects": subjects})
            return
        for rule in self.service.iam_config.projection_rules:
            if rule.permission_grant == grant and rule.provider_id.value == route:
                target = rule.target_id
                desired = self.service._desired_group_memberships(rule.provider_id).get(
                    target, set()
                )
                payload = {
                    "group_external_id": target,
                    "members": ",".join(sorted(desired)),
                }
                key = f"group:{target}:membership"
                previous = self.store.get_provider_action(
                    provider_id=rule.provider_id, idempotency_key=key
                )
                if previous and dict(previous.payload) == payload:
                    continue
                self.service._enqueue_provider_action(
                    provider_id=rule.provider_id,
                    action_type=ProviderActionType.RECONCILE_GROUP_MEMBERSHIP,
                    idempotency_key=key,
                    subject_id=target,
                    correlation_id=f"directory:{gid}",
                    occurred_at=self.service._utcnow(),
                    payload=payload,
                    actor="directory",
                )

    def refresh(self):
        with self.store.transaction():
            self.refresh_enrollments()

    def refresh_enrollments(self):
        """Recompute eligibility inside the caller's transaction."""
        for row in self.rows("SELECT group_id FROM enrollment"):
            gid = row["group_id"]
            before = self.members(gid)
            self.reconcile(gid)
            if before != self.members(gid):
                self.audit("directory", "ENROLLMENT_UPDATED", gid)

    def deliver(self, job):
        if job["kind"] == "correction":
            hook = self.webhooks.get(job["target"])
            if not hook:
                raise Invalid("Missing ticket destination.")
            report = json.loads(job["data"])
            identity = getattr(hook, "destination_id", job["target"])
            if job["attempts"]:
                require(
                    report.pop("_destination_id", None) == identity
                    and getattr(hook, "deduplicates", False),
                    "Verify the original ticket destination.",
                )
            else:
                self.db.execute(
                    "UPDATE deliveries SET data=? WHERE id=?",
                    (json.dumps({**report, "_destination_id": identity}), job["id"]),
                )
            return hook(report, str(job["id"]))
        binding = self.one(
            "SELECT * FROM group_bindings WHERE group_id=?", job["target"]
        )
        connector = self.connectors[binding["route"]]
        grant = permission(binding)
        for user in self.store.list_users():
            uid = user.user_id
            desired = self.active(
                uid
            ) and grant in self.service._effective_permission_set(uid)
            if connector.read_access(uid, grant) != desired:
                connector.set_access(uid, grant, desired, f"{job['id']}:{uid}")
        return "Simulated" if binding["route"] == "simulated" else "Confirmed"

    def check_drift(self):
        """Probe settled connectors without holding a SQLite write lock."""
        for binding in self.rows("SELECT * FROM group_bindings"):
            connector = self.connectors.get(binding["route"])
            if connector is None:
                continue
            job = self.one(
                """SELECT * FROM deliveries WHERE kind='application' AND target=?
                   ORDER BY id DESC LIMIT 1""",
                binding["group_id"],
            )
            if job.get("status") != "delivered":
                continue
            desired = set(json.loads(job["data"]).get("subjects", []))
            grant = permission(binding)
            try:
                if all(
                    connector.read_access(u.user_id, grant) == (u.user_id in desired)
                    for u in self.store.list_users()
                ):
                    continue
            except (OSError, ValueError, Invalid, KeyError, RuntimeError):
                # Let the normal delivery retry and attention policy handle the failure.
                pass
            self.db.execute(
                """INSERT INTO deliveries(kind,target,data,status)
                   SELECT kind,target,data,'queued' FROM deliveries WHERE id=?
                   AND id=(SELECT max(id) FROM deliveries WHERE kind='application' AND target=?)""",
                (job["id"], binding["group_id"]),
            )

    def work(self):
        self.refresh()
        self.check_drift()
        now = int(time.time())
        self.db.execute(
            """UPDATE deliveries SET status='attention' WHERE status='running'
                        AND next_run < ?""",
            (now,),
        )
        for job in self.rows(
            """SELECT * FROM deliveries WHERE status='queued'
                              AND next_run<=? ORDER BY id LIMIT 25""",
            now,
        ):
            if not self.db.execute(
                """UPDATE deliveries SET status='running',attempts=attempts+1,
                    next_run=? WHERE id=? AND status='queued' AND attempts=?""",
                (now + 300, job["id"], job["attempts"]),
            ).rowcount:
                continue
            try:
                result, status = self.deliver(job), "delivered"
            except (OSError, ValueError, Invalid, KeyError, RuntimeError):
                safe = job["kind"] != "correction" or getattr(
                    self.webhooks.get(job["target"]), "deduplicates", False
                )
                status = "queued" if safe and job["attempts"] == 0 else "attention"
                result = "Delivery unconfirmed"
            with self.store.transaction():
                self.db.execute(
                    "UPDATE deliveries SET status=?,result=?,next_run=? WHERE id=?",
                    (status, result, now + 60, job["id"]),
                )
                self.audit(
                    "worker", "DIRECTORY_DELIVERY", str(job["id"]), status=status
                )
