"""Unit tests for RBAC permission matrix (no database required)."""

from tacticfoundry.core.permissions import (
    get_permissions_for_role,
    has_permission,
    list_all_permissions,
    list_roles,
)


def test_has_permission_deny_by_default() -> None:
    """An unknown role has no permissions."""
    assert has_permission("nonexistent_role", "detection:create") is False


def test_platform_admin_has_all_permissions() -> None:
    """platform_admin should have every defined permission."""
    all_perms = set(list_all_permissions().keys())
    admin_perms = get_permissions_for_role("platform_admin")
    assert all_perms.issubset(admin_perms)


def test_read_only_auditor_cannot_write() -> None:
    """read_only_auditor must not have write permissions."""
    auditor_perms = get_permissions_for_role("read_only_auditor")
    assert "detection:create" not in auditor_perms
    assert "user:create" not in auditor_perms
    assert "incident:close" not in auditor_perms
    assert "alert:read" in auditor_perms


def test_soc_l1_analyst_limited() -> None:
    """SOC L1 cannot approve detections or close incidents."""
    l1 = get_permissions_for_role("soc_l1_analyst")
    assert "detection:approve" not in l1
    assert "incident:close" not in l1
    assert "alert:read" in l1


def test_role_list_non_empty() -> None:
    """All expected roles are defined."""
    roles = list_roles()
    for expected in [
        "platform_admin", "security_admin", "detection_engineer",
        "soc_l1_analyst", "soc_l2_analyst", "soc_l3_analyst",
        "threat_hunter", "incident_responder", "read_only_auditor",
    ]:
        assert expected in roles
