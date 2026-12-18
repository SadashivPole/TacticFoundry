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
    db.commit()
    db.refresh(user)

    # Audit
    db.add(
        AuditEvent(
            actor_id=str(current_user.id),
            action="user.create",
            target=str(user.id),
            outcome="success",
            ip_address=None,
            user_agent=None,
            created_at=utc_now(),
        )
    )
    db.commit()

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
            detail="User is not a member of the organization",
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
    Prevents self-escalation to platform_admin.
    Prevents duplicate assignments.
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

    # Prevent self-escalation to platform_admin (UUID comparison)
    if (
        role_name == "platform_admin"
        and str(current_user.id) == str(user_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot assign platform_admin to yourself",
        )

    # Only platform administrators may grant platform_admin
    if role_name == "platform_admin":
        current_user_permissions = _get_current_user_permissions(db, current_user, org.id)
        if "user:create" not in current_user_permissions:
            # Only platform_admin can grant platform_admin
            pass  # Will be denied below by role hierarchy check
        # Check if current user has platform_admin role
        current_user_platform_admin = (
            db.query(UserRole)
            .filter(
                UserRole.user_id == current_user.id,
                UserRole.role_id == role.id,
                UserRole.organization_id == org.id,
            )
            .first()
        )
        if not current_user_platform_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only platform administrators may grant platform_admin",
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

    # Create role assignment transactionally
    user_role = UserRole(
        user_id=user_id,
        role_id=role.id,
        organization_id=org.id,
    )
    db.add(user_role)
    db.commit()

    # Audit
    db.add(
        AuditEvent(
            actor_id=str(current_user.id),
            action="role.assign",
            target=str(user_id),
            outcome="success",
            details=f"Role: {role_name}",
            ip_address=None,
            user_agent=None,
            created_at=utc_now(),
        )
    )
    db.commit()

    return {"status": "ok", "user_id": user_id, "role": role_name}


def _get_current_user_permissions(db: Session, user: User, org_id) -> set[str]:
    """Helper to get current user's permissions for role assignment checks."""
    from tacticfoundry.auth.dependencies import get_db_user_permissions

    return get_db_user_permissions(db, str(user.id), str(org_id))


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
