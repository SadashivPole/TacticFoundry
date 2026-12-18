"""User management API routes.

Endpoints:
- GET /api/v1/users — list users in the active organization
- POST /api/v1/users — create user + membership transactionally
- GET /api/v1/users/{user_id}/roles — list org-scoped roles
- POST /api/v1/users/{user_id}/roles — assign role (org-scoped, audited)

All sensitive inputs are submitted in validated request bodies.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession, get_db
from tacticfoundry.api.v1.schemas import (
    AssignRoleRequest,
    AssignRoleResponse,
    CreateUserRequest,
    CreateUserResponse,
    PasswordStr,
    UsernameStr,
)
from tacticfoundry.auth.dependencies import (
    CurrentUser,
    get_current_organization,
    get_current_user,
    require_permission,
)
from tacticfoundry.auth.service import hash_password
from tacticfoundry.core.permissions import list_all_permissions, list_roles
from tacticfoundry.db.models import (
    AuditEvent,
    Organization,
    Permission,
    Role,
    RolePermission,
    User,
    UserOrganization,
    UserRole,
)
from tacticfoundry.db.models.base import utc_now

router = APIRouter(prefix="/users", tags=["users"])

# Roles that can only be granted by a platform administrator
PLATFORM_ADMIN_GRANTABLE_ROLES = frozenset({"platform_admin", "security_admin"})

# Roles grantable by platform_admin or security_admin
ADMIN_GRANTABLE_ROLES = frozenset(
    {
        "detection_engineer",
        "soc_l1_analyst",
        "soc_l2_analyst",
        "soc_l3_analyst",
        "threat_hunter",
        "incident_responder",
        "read_only_auditor",
    }
)


def _current_user_has_role(
    db: Session, user_id, role_name: str, org_id
) -> bool:
    """Check if a user has a specific role in the organization."""
    role = db.query(Role).filter(Role.name == role_name).first()
    if role is None:
        return False
    result = (
        db.query(UserRole)
        .filter(
            UserRole.user_id == user_id,
            UserRole.role_id == role.id,
            UserRole.organization_id == org_id,
        )
        .first()
    )
    return result is not None


@router.get("", status_code=status.HTTP_200_OK)
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("user:read")),
):
    """List all users in the active organization (requires user:read)."""
    org = get_current_organization(db)
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Organization not configured",
        )
    # Organization-scoped: only users who are members of the active org
    user_ids = (
        db.query(UserOrganization.user_id)
        .filter(UserOrganization.organization_id == org.id)
        .subquery()
    )
    users = db.query(User).filter(User.id.in_(user_ids)).all()
    return [
        {
            "id": str(u.id),
            "username": u.username,
            "email": u.email,
            "full_name": u.full_name,
            "is_active": u.is_active,
            "is_superuser": u.is_superuser,
        }
        for u in users
    ]


@router.post(
    "", status_code=status.HTTP_201_CREATED, response_model=CreateUserResponse
)
def create_user(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("user:create")),
    payload: CreateUserRequest = None,
):
    """Create a new user and organization membership transactionally.

    Requires user:create permission. No default password is assigned.
    The new user is NOT automatically granted any roles.
    User, membership, and audit event are created in one transaction.
    """
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Request body required",
        )

    org = get_current_organization(db)
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Organization not configured",
        )

    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already exists",
        )

    user = User(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        full_name=payload.full_name,
        is_active=True,
        is_superuser=False,
    )
    db.add(user)
    db.flush()  # Get user.id without committing yet

    # Create organization membership (same transaction)
    membership = UserOrganization(
        user_id=user.id,
        organization_id=org.id,
    )
    db.add(membership)

    # Audit event (same transaction)
    db.add(
        AuditEvent(
            actor_id=str(current_user.id),
            action="user.create",
            target=str(user.id),
            outcome="success",
            details=f"Organization: {org.name}",
            ip_address=None,
            user_agent=None,
            created_at=utc_now(),
        )
    )
    db.commit()
    db.refresh(user)

    return {
        "id": str(user.id),
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "is_active": user.is_active,
    }


@router.get("/{user_id}/roles", status_code=status.HTTP_200_OK)
def list_user_roles(
    user_id: str = Path(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("role:read")),
):
    """List roles assigned to a user in the active organization."""
    org = get_current_organization(db)
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Organization not configured",
        )

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    # Verify target user is in the active organization
    membership = (
        db.query(UserOrganization)
        .filter(
            UserOrganization.user_id == user_id,
            UserOrganization.organization_id == org.id,
        )
        .first()
    )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Target user is not a member of the organization",
        )

    user_roles = (
        db.query(Role)
        .join(UserRole, UserRole.role_id == Role.id)
        .filter(
            UserRole.user_id == user_id,
            UserRole.organization_id == org.id,
        )
        .all()
    )
    return [{"id": str(r.id), "name": r.name} for r in user_roles]


@router.post(
    "/{user_id}/roles",
    status_code=status.HTTP_200_OK,
    response_model=AssignRoleResponse,
)
def assign_role(
    user_id: str = Path(...),
    payload: AssignRoleRequest = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("role:assign")),
):
    """Assign a role to a user in the active organization.

    Requires role:assign permission. Organization-scoped.
    Enforces role-grant policy:
      - platform_admin and security_admin: grantable only by platform_admin
      - All other standard roles: grantable by platform_admin or security_admin
    Prevents self-escalation, indirect escalation, cross-organization
    assignment, and duplicate assignment.
    Transactional with audit event.
    """
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Request body required",
        )

    role_name = payload.role_name

    org = get_current_organization(db)
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Organization not configured",
        )

    # Verify target user exists and is in the active organization
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    target_membership = (
        db.query(UserOrganization)
        .filter(
            UserOrganization.user_id == user_id,
            UserOrganization.organization_id == org.id,
        )
        .first()
    )
    if target_membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Target user is not a member of the organization",
        )

    # Look up role
    role = db.query(Role).filter(Role.name == role_name).first()
    if not role:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Role not found",
        )

    # Prevent self-assignment (self-escalation)
    if str(current_user.id) == str(user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot assign roles to yourself",
        )

    # Role-grant policy enforcement
    current_user_is_platform_admin = _current_user_has_role(
        db, current_user.id, "platform_admin", org.id
    )
    current_user_is_security_admin = _current_user_has_role(
        db, current_user.id, "security_admin", org.id
    )

    if role_name in PLATFORM_ADMIN_GRANTABLE_ROLES:
        # Only platform administrators may grant platform_admin or security_admin
        if not current_user_is_platform_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Only platform administrators may grant {role_name}",
            )
    elif role_name in ADMIN_GRANTABLE_ROLES:
        # Grantable by platform_admin or security_admin
        if not (current_user_is_platform_admin or current_user_is_security_admin):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Only administrators may grant {role_name}",
            )
    else:
        # Unknown or non-standard role — deny by default
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role {role_name} is not assignable",
        )

    # Prevent duplicate assignment (database uniqueness constraint also enforces)
    existing = (
        db.query(UserRole)
        .filter(
            UserRole.user_id == user_id,
            UserRole.role_id == role.id,
            UserRole.organization_id == org.id,
        )
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Role already assigned to user",
        )

    # Capture previous assignments for audit
    previous_roles = [
        str(ur.role_id)
        for ur in db.query(UserRole)
        .filter(
            UserRole.user_id == user_id,
            UserRole.organization_id == org.id,
        )
        .all()
    ]

    # Create role assignment transactionally (same transaction as audit)
    user_role = UserRole(
        user_id=user_id,
        role_id=role.id,
        organization_id=org.id,
    )
    db.add(user_role)

    # Audit record within same transaction
    db.add(
        AuditEvent(
            actor_id=str(current_user.id),
            action="role.assign",
            target=str(user_id),
            outcome="success",
            details=(
                f"Role: {role_name}; "
                f"Organization: {org.name}; "
                f"Previous roles: {','.join(previous_roles) or 'none'}"
            ),
            ip_address=None,
            user_agent=None,
            created_at=utc_now(),
        )
    )
    db.commit()

    return {"status": "ok", "user_id": user_id, "role": role_name}


@router.get("/permissions", status_code=status.HTTP_200_OK)
def list_permissions(
    current_user: User = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
):
    """List all defined permissions (requires audit:read)."""
    return list_all_permissions()


@router.get("/roles", status_code=status.HTTP_200_OK)
def list_roles_endpoint(
    current_user: User = Depends(require_permission("role:read")),
    db: Session = Depends(get_db),
):
    """List all defined roles (requires role:read)."""
    return list_roles()
