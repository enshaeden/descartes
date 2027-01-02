"""Employee-facing routes. Operator endpoints keep their original access checks."""

import json

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from descartes.application.directory import Viewer, POLICIES, MODES
from descartes.domain.enrollment import FIELDS, parse_rule
from descartes.domain.exceptions import IdentityLifecycleError

portal = Blueprint("portal", __name__)


def resolve_viewer(directory, principal):
    uid = current_app.config["DIRECTORY_IDENTITIES"].get(principal.principal_id)
    if not ({"employee", "operator"} & set(principal.roles)) or not directory.active(
        uid
    ):
        uid = None
    return Viewer(principal.actor, uid, "operator" in principal.roles)


def directory():
    return current_app.extensions["identity_lifecycle_service"].directory


def render(view, title, **context):
    return render_template(
        "directory.html",
        view=view,
        page_title=title,
        viewer=g.viewer,
        policies=POLICIES,
        modes=MODES,
        fields=FIELDS,
        destinations=directory().webhooks.keys(),
        **context,
    )


@portal.get("/")
def home():
    query = request.args.get("q", "").strip()
    return render(
        "home",
        "Find a person or group",
        query=query,
        results=directory().store.search_directory(query),
    )


@portal.get("/directory/users")
def people():
    return render("people", "Users", users=directory().store.list_users())


@portal.get("/directory/groups")
def groups():
    return render("groups", "Groups", groups=directory().store.list_groups())


@portal.get("/directory/users/<uid>")
def person(uid):
    d = directory()
    profile = d.profile(uid)
    memberships = d.rows(
        """SELECT DISTINCT g.group_id,g.name AS name,'Active' status FROM groups g
        JOIN group_memberships m USING(group_id) JOIN users u ON u.user_id=m.member_id
        WHERE (g.provider_id IS NULL OR m.provider_id=g.provider_id)
        AND u.status='active' AND m.member_id=? AND m.member_type='user'
        UNION SELECT g.group_id,g.name,'Pending' FROM groups g JOIN access_requests r
        ON g.group_id=r.subject WHERE kind='join' AND requester=? AND status='pending'
        ORDER BY name""",
        uid,
        uid,
    )
    owned = d.rows(
        """SELECT g.* FROM groups g JOIN group_managers m USING(group_id)
                      JOIN users u USING(user_id) WHERE u.status='active' AND m.user_id=? ORDER BY g.name""",
        uid,
    )
    return render(
        "person",
        profile["name"],
        profile=profile,
        memberships=memberships,
        owned=owned,
        owners=request.args.get("tab") == "owned",
    )


def active_users():
    return [u for u in directory().store.list_users() if u.status.value == "active"]


@portal.get("/directory/groups/<gid>")
def group(gid):
    d = directory()
    settings = d.settings(gid)
    viewer = g.viewer
    managers = d.managers(gid)
    ids = {u["user_id"] for u in managers}
    members = d.members(gid)
    qualifying = set()
    rule_error = None
    if settings["mode"] == "descartes" and (viewer.admin or viewer.user_id in ids):
        try:
            qualifying = d.match("descartes", settings["rule"], stored=True)
        except IdentityLifecycleError as exc:
            rule_error = str(exc)
    pending = d.rows(
        """SELECT r.id,u.user_id,u.name,u.email FROM access_requests r
        JOIN users u ON r.requester=u.user_id
        WHERE r.kind='join' AND r.status='pending' AND r.subject=?""",
        gid,
    )
    return render(
        "group",
        d.store.get_group(gid).name,
        gid=gid,
        settings=settings,
        managers=managers,
        manager_ids=ids,
        members=members,
        pending=pending,
        manages=viewer.user_id in ids,
        users=active_users() if viewer.admin or viewer.user_id in ids else [],
        can_join=viewer.user_id
        and not any(u["user_id"] == viewer.user_id for u in members + pending),
        provisioning=d.provisioning_status(gid),
        projection=d.projection_review(gid) if viewer.admin else None,
        qualifying=qualifying,
        rule_error=rule_error,
        manual_ids=d.source_members(gid, "manual"),
        binding=d.one("SELECT * FROM group_bindings WHERE group_id=?", gid),
    )


def applications():
    return [
        a
        for a in directory().service.list_applications()
        if a["scoped_resources"] and a["app_id"] != "control_plane"
    ]


@portal.get("/directory/new")
def new():
    if not (g.viewer.user_id or g.viewer.admin):
        abort(403)
    return render(
        "new",
        "Request an application group",
        apps=applications(),
        users=active_users(),
        sources=[x for x in directory().store.list_groups() if x.provider_id],
    )


def requests_for_viewer():
    d = directory()
    viewer = g.viewer
    result = d.rows(
        """SELECT * FROM access_requests WHERE ? OR requester=? OR
        (kind='join' AND subject IN (SELECT group_id FROM group_managers WHERE user_id=?))
        ORDER BY id DESC""",
        viewer.admin,
        viewer.user_id,
        viewer.user_id,
    )
    for row in result:
        row["data"] = json.loads(row["data"])
        row["allowed"] = (
            d.manages(viewer.user_id, row["subject"])
            if row["kind"] == "join"
            else viewer.admin
        )
        if row["kind"] == "create" and row["status"] == "pending":
            try:
                row.update(d.creation_review(row["id"], row["data"]))
            except IdentityLifecycleError:
                row["route"] = None
        if row["kind"] == "rule" and row["status"] == "pending":
            try:
                row["impact"] = d.preview(row["subject"], row["data"]["rule"])
            except IdentityLifecycleError as exc:
                row["preview_error"] = str(exc)
    return result


@portal.get("/directory/requests")
def requests_page():
    if not (g.viewer.user_id or g.viewer.admin):
        abort(403)
    jobs = directory().rows(
        """SELECT * FROM deliveries WHERE kind='correction'
                AND json_extract(data,'$.user')=? ORDER BY id DESC""",
        g.viewer.user_id,
    )
    return render("requests", "Requests", items=requests_for_viewer(), jobs=jobs)


@portal.get("/admin")
def admin():
    if not g.viewer.admin:
        abort(403)
    d = directory()
    alerts = d.rows("""SELECT g.group_id,g.name,count(u.user_id) n FROM groups g
        LEFT JOIN group_managers m USING(group_id)
        LEFT JOIN users u ON u.user_id=m.user_id AND u.status='active'
        GROUP BY g.group_id HAVING count(u.user_id)<2""")
    routes = {
        x["name"]: x["value"]
        for x in d.rows("SELECT * FROM portal_settings WHERE kind='route'")
    }
    page = max(1, request.args.get("page", 1, type=int))
    status = request.args.get("status", "")
    if status not in ("", "attention", "running", "queued", "delivered", "superseded"):
        abort(400, "Invalid delivery status.")
    attention = d.one("SELECT count(*) n FROM deliveries WHERE status='attention'")["n"]
    count = d.one(
        "SELECT count(*) n FROM deliveries WHERE ?='' OR status=?", status, status
    )["n"]
    pages = max(1, (count + 99) // 100)
    page = min(page, pages)
    return render(
        "admin",
        "Administration",
        apps=applications(),
        alerts=alerts,
        routes=routes,
        jobs=d.rows(
            """SELECT id,kind,target,status,result,json_remove(data,'$._destination_id') data
               FROM deliveries WHERE ?='' OR status=?
               ORDER BY status='attention' DESC,id DESC LIMIT 100 OFFSET ?""",
            status,
            status,
            (page - 1) * 100,
        ),
        page=page,
        pages=pages,
        status=status,
        attention=attention,
        count=count,
        items=[r for r in requests_for_viewer() if r["status"] == "pending"],
    )


@portal.get("/api/v1/directory")
def search():
    return {"results": directory().store.search_directory(request.args.get("q", ""))}


@portal.post("/directory/actions/<action>")
def execute(action):
    api = request.path.startswith("/api/")
    if api and not request.is_json:
        abort(400, "JSON required.")
    if not g.viewer.admin and not g.viewer.user_id:
        abort(403)
    if api:
        data = request.get_json()
    else:
        data = request.form.to_dict()
        data.pop("_csrf_token", None)
        for key in ("managers", "members"):
            if action in ("create", "configure"):
                data[key] = request.form.getlist(key)
    if not isinstance(data, dict) or not all(
        (isinstance(value, list) and all(isinstance(x, str) for x in value))
        if key in ("members", "managers")
        else isinstance(value, str)
        or (key == "id" and isinstance(value, int))
        or (key == "keep" and isinstance(value, bool))
        for key, value in data.items()
    ):
        abort(400, "Invalid request fields.")
    try:
        if "id" in data and (
            not str(data["id"]).isdigit() or len(str(data["id"])) > 18
        ):
            abort(400, "Invalid identifier.")
        if action == "create":
            data.setdefault("members", [])
            if data["mode"] == "manual":
                data["rule"] = ""
            elif data["mode"] != "descartes" and "external" in data:
                data["rule"] = data["external"]
        if action == "parse":
            try:
                return {"tree": parse_rule(data["rule"])}
            except IdentityLifecycleError as exc:
                return {"error": str(exc)}, 400
        if action == "matches":
            matches = directory().match("descartes", data["rule"])
            return {"matches": [u.name for u in active_users() if u.user_id in matches]}
        result = directory().command(g.viewer, action, data)
    except PermissionError:
        return {"error": "Forbidden"}, 403
    except KeyError as exc:
        abort(400, f"Missing field {exc}.")
    except IdentityLifecycleError as exc:
        abort(400, str(exc))
    if api:
        return result
    if action == "preview":
        return render(
            "preview",
            "Review membership changes",
            preview=result,
            draft=data,
            review=not g.viewer.admin
            and directory().settings(data["group_id"])["policy"] == "review",
        )
    flash(
        "Request submitted." if "request_id" in result else "Changes saved.", "success"
    )
    if action in ("configure", "publish", "join", "remove", "approve_projection"):
        return redirect(url_for("portal.group", gid=data["group_id"]))
    if action in ("route", "retry"):
        return redirect(url_for("portal.admin"))
    return redirect(url_for("portal.requests_page"))


# Concrete routes let OpenAPI validate each command's body independently.
for action in (
    "join",
    "remove",
    "review",
    "decide",
    "create",
    "configure",
    "preview",
    "publish",
    "parse",
    "matches",
    "correct",
    "route",
    "retry",
):
    portal.add_url_rule(
        f"/api/v1/directory/{action}",
        endpoint=f"api_{action}",
        view_func=execute,
        methods=["POST"],
        defaults={"action": action},
    )
