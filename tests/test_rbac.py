"""RBAC catalog tests."""

from pathlib import Path

import pytest

from descartes.domain.exceptions import ConfigurationError, DomainValidationError
from descartes.domain.models import PermissionGrant
from descartes.infrastructure.config_loader import load_catalog
from descartes.infrastructure.iam_config_loader import load_iam_config


def test_role_baseline_is_loaded_from_yaml(config_dir):
    catalog = load_catalog(config_dir)

    permissions = catalog.permissions_for_role("iam_analyst")

    assert PermissionGrant(
        app_id="okta",
        resource_type="application",
        resource_id="workforce-identity",
        permission="manage",
    ) in permissions
    assert PermissionGrant(
        app_id="github",
        resource_type="repository",
        resource_id="acme/identity-automation",
        permission="read",
    ) in permissions
    assert len(permissions) == 4


def test_jira_supports_legacy_and_project_scoped_permissions(config_dir):
    catalog = load_catalog(config_dir)

    catalog.validate_app_entitlement("jira", "audit_reader")
    catalog.validate_permission_grant(
        PermissionGrant(
            app_id="jira",
            resource_type="project",
            resource_id="PLATFORM",
            permission="administer",
        )
    )


def test_okta_supports_legacy_and_application_scoped_permissions(config_dir):
    catalog = load_catalog(config_dir)

    catalog.validate_app_entitlement("okta", "app_admin")
    catalog.validate_permission_grant(
        PermissionGrant(
            app_id="okta",
            resource_type="application",
            resource_id="workforce-identity",
            permission="manage",
        )
    )


def test_break_glass_validation_rejects_unsupported_access(config_dir):
    catalog = load_catalog(config_dir)

    try:
        catalog.validate_break_glass("okta", "security_auditor", 2)
    except DomainValidationError as exc:
        assert "not allowed by policy" in str(exc)
    else:
        raise AssertionError("Expected break-glass validation to reject non-approved permissions.")


def test_scoped_validation_rejects_invalid_resource_identifier(config_dir):
    catalog = load_catalog(config_dir)

    try:
        catalog.validate_break_glass(
            app_id="github",
            permission="manage",
            resource_type="repository",
            resource_id="invalid repo id",
            duration_hours=2,
        )
    except DomainValidationError as exc:
        assert "Resource identifier" in str(exc)
    else:
        raise AssertionError("Expected scoped validation to reject an invalid repository identifier.")


def test_jira_project_validation_rejects_invalid_project_key(config_dir):
    catalog = load_catalog(config_dir)

    try:
        catalog.validate_permission_grant(
            PermissionGrant(
                app_id="jira",
                resource_type="project",
                resource_id="platform-team",
                permission="browse",
            )
        )
    except DomainValidationError as exc:
        assert "Resource identifier" in str(exc)
    else:
        raise AssertionError("Expected Jira project validation to reject an invalid project key.")


def test_okta_application_validation_rejects_invalid_application_key(config_dir):
    catalog = load_catalog(config_dir)

    try:
        catalog.validate_permission_grant(
            PermissionGrant(
                app_id="okta",
                resource_type="application",
                resource_id="Privileged Access Console",
                permission="administer",
            )
        )
    except DomainValidationError as exc:
        assert "Resource identifier" in str(exc)
    else:
        raise AssertionError("Expected Okta application validation to reject an invalid application key.")


def test_legacy_yaml_shapes_remain_supported(tmp_path: Path):
    (tmp_path / "apps.yaml").write_text(
        """
config_version: 1
applications:
  okta:
    display_name: Okta
    supported_entitlements:
      - app_admin
      - super_admin
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "roles.yaml").write_text(
        """
config_version: 1
roles:
  iam_analyst:
    description: Legacy flat role.
    baseline_access:
      - app: okta
        entitlement: app_admin
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "policies.yaml").write_text(
        """
config_version: 1
break_glass:
  max_duration_hours: 4
  allowed_entitlements:
    - app: okta
      entitlement: super_admin
""".strip()
        + "\n",
        encoding="utf-8",
    )

    catalog = load_catalog(tmp_path)

    assert PermissionGrant(app_id="okta", permission="app_admin") in catalog.permissions_for_role("iam_analyst")
    catalog.validate_break_glass("okta", "super_admin", 2)


def test_catalog_loader_rejects_missing_config_version(tmp_path: Path) -> None:
    (tmp_path / "apps.yaml").write_text(
        """
applications:
  okta:
    display_name: Okta
    supported_entitlements:
      - app_admin
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "roles.yaml").write_text(
        """
config_version: 1
roles:
  iam_analyst:
    description: Identity analyst.
    baseline_access: []
""".strip()
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "policies.yaml").write_text(
        """
config_version: 1
break_glass:
  max_duration_hours: 4
  allowed_permissions: []
""".strip()
        + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError, match="must define integer config_version 1"):
        load_catalog(tmp_path)


def test_iam_loader_rejects_unsupported_config_version(tmp_path: Path) -> None:
    (tmp_path / "iam.yaml").write_text(
        """
config_version: 99
providers: {}
field_authority: {}
projection_rules: []
inbound_group_mappings: []
relation_grants: []
""".strip()
        + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError, match="unsupported config_version 99"):
        load_iam_config(tmp_path)
