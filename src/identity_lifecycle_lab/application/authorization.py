"""Authorization helpers for RBAC plus relationship-derived access."""

from __future__ import annotations

from identity_lifecycle_lab.domain.iam import IamConfig, PrincipalType
from identity_lifecycle_lab.domain.models import PermissionGrant


class AuthorizationEngine:
    """Evaluate relationship-derived grants on top of the scoped permission model."""

    def __init__(self, *, iam_config: IamConfig, store: object) -> None:
        self.iam_config = iam_config
        self.store = store

    def relationship_derived_access(self, user_id: str) -> list[dict[str, object]]:
        """Return relationship-derived grants plus their supporting context."""
        memberships = self.store.list_group_memberships(member_id=user_id)
        reachable_group_ids = self._expand_group_memberships({membership.group_id for membership in memberships})
        active_subjects = {(PrincipalType.USER.value, user_id)} | {
            (PrincipalType.GROUP.value, group_id) for group_id in reachable_group_ids
        }
        relationships = self.store.list_relationships()
        org_unit_resource_map = {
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
        relationship: object,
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
