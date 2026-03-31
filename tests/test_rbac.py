"""RBAC catalog tests."""

from pathlib import Path

from identity_lifecycle_lab.domain.exceptions import DomainValidationError
from identity_lifecycle_lab.domain.models import PermissionGrant
from identity_lifecycle_lab.infrastructure.config_loader import load_catalog


def test_role_baseline_is_loaded_from_yaml(config_dir):
    catalog = load_catalog(config_dir)

    permissions = catalog.permissions_for_role("iam_analyst")

    assert PermissionGrant(app_id="okta", permission="app_admin") in permissions
    assert PermissionGrant(
        app_id="github",
        resource_type="repository",
        resource_id="acme/identity-automation",
        permission="read",
    ) in permissions
    assert len(permissions) == 4


def test_break_glass_validation_rejects_unsupported_access(config_dir):
    catalog = load_catalog(config_dir)

    try:
        catalog.validate_break_glass("okta", "security_auditor", 2)
    except DomainValidationError as exc:
        assert "not allowed by policy" in str(exc)
    else:
        raise AssertionError("Expected break-glass validation to reject non-approved entitlements.")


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


def test_legacy_yaml_shapes_remain_supported(tmp_path: Path):
    (tmp_path / "apps.yaml").write_text(
        """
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
