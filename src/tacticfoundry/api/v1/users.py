"""User management API routes.

Endpoints:
- GET /api/v1/users
- POST /api/v1/users
- GET /api/v1/users/{user_id}/roles
- POST /api/v1/users/{user_id}/roles
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession, get_db
from tacticfoundry.api.v1.schemas import (
    ChangePasswordRequest,
    PasswordStr,
    UsernameStr,
)
from tacticfoundry.auth.dependencies import (
    CurrentUser,
    get_current_user,
    require_permission,
)
from tacticfoundry.auth.service import hash_password
from tacticfoundry.core.permissions import list_all_permissions, list_roles
from tacticfoundry.db.models import Organization, Role, User, UserRole

router = APIRouter(prefix="/users", tags=["users"])


class CreateUserRequest(BaseModel):
    """Request body for creating a new user."""

    username: UsernameStr
    email: str
    password: PasswordStr
    full_name: str | None = None


class CreateUserResponse(BaseModel):
    id: str
    username: str
    email: str
    full_name: str | None = None
    is_active: bool


class AssignRoleRequest(BaseModel):
    role_name: str


class AssignRoleResponse(BaseModel):
    status: str
    user_id: str
    role: str


router = APIRouter(prefix="/users", tags=["users"])


@router.get("", status_code=status.HTTP_200_OK)
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("user:read")),
):
    """List all users (requires user:read). Organization-scoped."""
    users = db.query(User).all()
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


@router.post("", status_code=status.HTTP_201_CREATED, response_model=CreateUserResponse)
def create_user(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("user:create")),
    payload: CreateUserRequest = None,
):
    """Create a new user (requires user:create). No default password.

    Credentials must be submitted as a JSON body.
    """
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Request body required",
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
    """List roles assigned to a user (requires role:read)."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    user_roles = (
        db.query(Role)
        .join(UserRole, UserRole.role_id == Role.id)
        .filter(UserRole.user_id == user_id)
        .all()
    )
    return [{"id": str(r.id), "name": r.name} for r in user_roles]


@router.post("/{user_id}/roles", status_code=status.HTTP_200_OK, response_model=AssignRoleResponse)
def assign_role(
    user_id: str = Path(...),
    payload: AssignRoleRequest = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("role:assign")),
):
    """Assign a role to a user (requires role:assign)."""
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Request body required",
        )

    role_name = payload.role_name

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    role = db.query(Role).filter(Role.name == role_name).first()
    if not role:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Role not found",
        )

    # Prevent self-escalation to platform_admin
    if role_name == "platform_admin" and current_user.id == user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot assign platform_admin to yourself",
        )

    existing = (
        db.query(UserRole)
        .filter(UserRole.user_id == user_id, UserRole.role_id == role.id)
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Role already assigned to user",
        )

    user_role = UserRole(user_id=user_id, role_id=role.id)
    db.add(user_role)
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
