"""Direct access contract and local simulator. Never calls a live application."""

from typing import Protocol

from descartes.domain.models import PermissionGrant


class ApplicationConnector(Protocol):
    def validate_target(self, grant: PermissionGrant) -> None: ...
    def read_access(self, subject: str, grant: PermissionGrant) -> bool: ...
    def set_access(
        self, subject: str, grant: PermissionGrant, enabled: bool, request_id: str
    ) -> None: ...


class SimulatedConnector:
    def __init__(self, service):
        self.service = service

    def validate_target(self, grant):
        self.service.catalog.validate_permission_grant(grant)

    def read_access(self, subject, grant):
        return (
            self.service.store.connection.execute(
                """SELECT 1 FROM simulated_access WHERE subject=? AND app=?
               AND resource_type=? AND resource_id=? AND permission=?""",
                (
                    subject,
                    grant.app_id,
                    grant.resource_type,
                    grant.resource_id,
                    grant.permission,
                ),
            ).fetchone()
            is not None
        )

    def set_access(self, subject, grant, enabled, request_id):
        self.validate_target(grant)
        sql = (
            "INSERT OR IGNORE INTO simulated_access VALUES (?,?,?,?,?)"
            if enabled
            else """DELETE FROM simulated_access WHERE subject=? AND app=?
                  AND resource_type=? AND resource_id=? AND permission=?"""
        )
        self.service.store.connection.execute(
            sql,
            (
                subject,
                grant.app_id,
                grant.resource_type,
                grant.resource_id,
                grant.permission,
            ),
        )
