"""Authorization helpers for RBAC plus relationship-derived access."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from descartes.infrastructure.sqlite_store import SqliteStateStore

from descartes.domain.iam import IamConfig, PrincipalType, RelationshipTuple
from descartes.domain.models import PermissionGrant


class AuthorizationEngine:
    """Evaluate relationship-derived grants on top of the scoped permission model."""

    def __init__(self, *, iam_config: IamConfig, store: SqliteStateStore) -> None:
        self.iam_config = iam_config
        self.store = store

    def relationship_derived_access(self, user_id: str) -> list[dict[str, object]]:
        """Return relationship-derived grants plus their supporting context."""
        memberships = self.store.list_group_memberships(member_id=user_id)
        reachable_group_ids = self._expand_group_memberships({
            membership.group_id for membership in memberships if membership.member_type.value == "user"
        })
        active_subjects = {(PrincipalType.USER.value, user_id)} | {
            (PrincipalType.GROUP.value, group_id) for group_id in reachable_group_ids
        }
        relationships = self.store.list_relationships()
        org_unit_resource_map: dict[str, list[str]] = {
            relationship.object_id: []
            for relationship in relationships
            if relationship.relation == "belongs_to_org_unit"
            and relationship.subject_type == PrincipalType.RESOURCE
            and relationship.object_type == PrincipalType.ORG_UNIT
        }
        for relationship in relationships:
            if relationship.relation != "belongs_to_org_unit":
                continue
            org_unit_resource_map.setdefault(relationship.object_id, []).append(relationship.subject_id)

        derived: list[dict[str, object]] = []
        seen: set[tuple[str, str, str, str]] = set()
        for relationship in relationships:
            if (relationship.subject_type.value, relationship.subject_id) not in active_subjects:
                continue
            via_group_id = (
                relationship.subject_id
                if relationship.subject_type == PrincipalType.GROUP and relationship.subject_id in reachable_group_ids
                else None
            )
            for rule in self.iam_config.relation_grants:
                if relationship.relation != rule.relation:
                    continue
                resource_type = (
                    relationship.object_type.value if rule.resource_type == "object_type" else rule.resource_type
                )
                grant = PermissionGrant(
                    app_id=rule.app_id,
                    resource_type=resource_type,
                    resource_id=relationship.object_id,
                    permission=rule.permission,
                )
                self._append_derived_access(
                    derived=derived,
                    seen=seen,
                    grant=grant,
                    relationship=relationship,
                    via_group_id=via_group_id,
                )
                if not rule.expand_org_unit_resources or relationship.object_type != PrincipalType.ORG_UNIT:
                    continue
                expanded_permission = rule.expanded_permission or rule.permission
                for resource_id in sorted(org_unit_resource_map.get(relationship.object_id, [])):
                    expanded_grant = PermissionGrant(
                        app_id=rule.app_id,
                        resource_type=PrincipalType.RESOURCE.value,
                        resource_id=resource_id,
                        permission=expanded_permission,
                    )
                    self._append_derived_access(
                        derived=derived,
                        seen=seen,
                        grant=expanded_grant,
                        relationship=relationship,
                        via_group_id=via_group_id,
                    )
        user = self.store.get_user(user_id)
        if user and user.status.value == "active" and reachable_group_ids:
            for binding in self.store.connection.execute("SELECT * FROM group_bindings"):
                if binding["group_id"] in reachable_group_ids:
                    derived.append({
                        "app": binding["app"], "resource_type": binding["resource_type"],
                        "resource_id": binding["resource_id"], "permission": binding["permission"],
                        "source": "group", "via_group_id": binding["group_id"],
                        "route": binding["route"], "relationship": {},
                    })
        return derived

    def _expand_group_memberships(self, initial_group_ids: set[str]) -> set[str]:
        all_memberships = self.store.list_group_memberships()
        expanded = set(initial_group_ids)
        changed = True
        while changed:
            changed = False
            for membership in all_memberships:
                if membership.member_type.value != PrincipalType.GROUP.value:
                    continue
                if membership.member_id not in expanded or membership.group_id in expanded:
                    continue
                expanded.add(membership.group_id)
                changed = True
        return expanded

    @staticmethod
    def _append_derived_access(
        *,
        derived: list[dict[str, object]],
        seen: set[tuple[str, str, str, str]],
        grant: PermissionGrant,
        relationship: RelationshipTuple,
        via_group_id: str | None,
    ) -> None:
        key = (
            grant.app_id,
            grant.resource_type or "",
            grant.resource_id or "",
            grant.permission,
        )
        if key in seen:
            return
        seen.add(key)
        payload = grant.to_dict()
        payload["source"] = "relationship"
        payload["relationship"] = relationship.to_dict()
        payload["via_group_id"] = via_group_id
        derived.append(payload)
