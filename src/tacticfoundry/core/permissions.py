"""Role-Based Access Control — permission definitions and role matrix.

Permissions are named as "<resource>:<action>". All access checks are
deny-by-default and enforced on the backend.

The hardcoded ROLE_PERMISSIONS matrix is used only for *seeding* the
database at bootstrap. Runtime authorization reads the authoritative
database role-permission associations via get_db_permissions_for_role().
"""

from __future__ import annotations

# Granular permissions
PERMISSIONS = {
    # User management
    "user:read": "View user accounts",
    "user:create": "Create user accounts",
    "user:update": "Update user accounts",
    "user:delete": "Delete user accounts",
    # Role management
    "role:read": "View roles",
    "role:create": "Create roles",
    "role:update": "Update roles",
    "role:delete": "Delete roles",
    "role:assign": "Assign roles to users",
    "role:unassign": "Unassign roles from users",
    # Detection management
    "detection:read": "View detection rules",
    "detection:create": "Create detection rules",
    "detection:update": "Update detection rules",
    "detection:delete": "Delete detection rules",
    "detection:approve": "Approve detection rules for deployment",
    "detection:deploy": "Deploy detection rules to SIEM",
    # SIEM connection management
    "siem:read": "View SIEM connectors",
    "siem:create": "Create SIEM connectors",
    "siem:update": "Update SIEM connectors",
    "siem:delete": "Delete SIEM connectors",
    # Alert investigation
    "alert:read": "View alerts",
    "alert:update": "Update alert status",
    # Incident management
    "incident:read": "View incidents",
    "incident:create": "Create incidents",
    "incident:update": "Update incidents",
    "incident:assign": "Assign incidents to analysts",
    "incident:escalate": "Escalate incidents",
    "incident:close": "Close incidents",
    # Playbook management
    "playbook:read": "View playbooks",
    "playbook:create": "Create playbooks",
    "playbook:update": "Update playbooks",
    "playbook:delete": "Delete playbooks",
    "playbook:execute": "Execute playbooks",
    # Response
    "response:approve": "Approve response actions",
    # Threat intelligence
    "ti:read": "View threat intelligence",
    "ti:create": "Create threat intelligence",
    # Audit
    "audit:read": "View audit logs",
    # Correlation (Module G)
    "correlation:read": "View correlation rules and results",
    "correlation:create": "Create correlation rules",
    "correlation:update": "Update correlation rules",
    "correlation:delete": "Delete correlation rules",
    # System
    "system:config": "View and modify system configuration",
}

# Role -> set of permission names (SEEDING ONLY; runtime uses database)
ROLE_PERMISSIONS = {
    "platform_admin": set(PERMISSIONS.keys()),
    "security_admin": {
        "user:read", "user:create", "user:update", "user:delete",
        "role:read", "role:create", "role:update", "role:delete",
        "role:assign", "role:unassign",
        "detection:read", "detection:create", "detection:update", "detection:delete",
        "detection:approve", "detection:deploy",
        "siem:read", "siem:create", "siem:update", "siem:delete",
        "alert:read", "alert:update",
        "incident:read", "incident:create", "incident:update",
        "incident:assign", "incident:escalate", "incident:close",
        "playbook:read", "playbook:create", "playbook:update", "playbook:delete",
        "playbook:execute",
        "response:approve",
        "ti:read", "ti:create",
        "audit:read",
        "system:config",
        "correlation:read", "correlation:create", "correlation:update", "correlation:delete",
    },
    "detection_engineer": {
        "detection:read", "detection:create", "detection:update", "detection:delete",
        "detection:approve",
        "siem:read",
        "alert:read",
        "playbook:read",
        "ti:read",
        "correlation:read",
    },
    "soc_l1_analyst": {
        "alert:read", "alert:update",
        "incident:read", "incident:create",
        "playbook:read",
        "ti:read",
    },
    "soc_l2_analyst": {
        "alert:read", "alert:update",
        "incident:read", "incident:create", "incident:update",
        "incident:assign",
        "playbook:read", "playbook:execute",
        "ti:read", "ti:create",
    },
    "soc_l3_analyst": {
        "alert:read", "alert:update",
        "incident:read", "incident:create", "incident:update",
        "incident:assign", "incident:escalate", "incident:close",
        "playbook:read", "playbook:create", "playbook:update", "playbook:execute",
        "ti:read", "ti:create",
        "response:approve",
    },
    "threat_hunter": {
        "alert:read",
        "incident:read", "incident:create",
        "playbook:read",
        "ti:read", "ti:create",
        "detection:read",
        "correlation:read",
    },
    "incident_responder": {
        "alert:read", "alert:update",
        "incident:read", "incident:create", "incident:update",
        "incident:assign", "incident:escalate",
        "playbook:read", "playbook:execute",
        "ti:read", "ti:create",
        "response:approve",
        "correlation:read",
    },
    "read_only_auditor": {
        "alert:read",
        "incident:read",
        "playbook:read",
        "ti:read",
        "audit:read",
        "detection:read",
        "user:read",
        "role:read",
        "siem:read",
        "correlation:read",
    },
}

# Initial roles with descriptions
ROLES = {
    "platform_admin": ("Platform administrator", True),
    "security_admin": ("Security administrator", True),
    "detection_engineer": ("Detection engineer", False),
    "soc_l1_analyst": ("SOC L1 analyst", False),
    "soc_l2_analyst": ("SOC L2 analyst", False),
    "soc_l3_analyst": ("SOC L3 analyst", False),
    "threat_hunter": ("Threat hunter", False),
    "incident_responder": ("Incident responder", False),
    "read_only_auditor": ("Read-only auditor", False),
}


def get_permissions_for_role(role_name: str) -> set[str]:
    """Return the seeding permissions for a role.

    Deprecated for runtime authorization — use get_db_permissions_for_role()
    which reads the authoritative database associations.
    """
    return ROLE_PERMISSIONS.get(role_name, set())


def has_permission(role_name: str, permission: str) -> bool:
    """Check if a role has a permission in the seeding matrix (deny by default).

    Deprecated for runtime authorization — use database-driven checks.
    """
    return permission in ROLE_PERMISSIONS.get(role_name, set())


def list_all_permissions() -> dict[str, str]:
    """Return all defined permissions with descriptions."""
    return dict(PERMISSIONS)


def list_roles() -> dict[str, tuple[str, bool]]:
    """Return all defined roles with (description, is_system)."""
    return dict(ROLES)


def get_seed_permissions_for_role(role_name: str) -> set[str]:
    """Return the set of permission names to seed for a role (bootstrap only)."""
    return ROLE_PERMISSIONS.get(role_name, set())
