"""Pydantic request/response schemas for authentication API.

All sensitive inputs are submitted in validated request bodies — never
URL query parameters. This prevents credentials from appearing in server
logs, browser history, or proxy logs.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, Field, StringConstraints

# Reusable constrained string types
UsernameStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=100),
]
PasswordStr = Annotated[str, StringConstraints(min_length=8, max_length=128)]


class LoginRequest(BaseModel):
    """Credentials for session-based login."""

    username: UsernameStr = Field(description="User account username")
    password: PasswordStr = Field(description="Account password")


class LoginResponse(BaseModel):
    status: str
    user: dict
    csrf_token: str


class LogoutResponse(BaseModel):
    status: str


class MeResponse(BaseModel):
    id: str
    username: str
    email: str
    full_name: str | None = None
    is_active: bool
    is_superuser: bool


class ChangePasswordRequest(BaseModel):
    current_password: PasswordStr = Field(description="Current account password")
    new_password: PasswordStr = Field(description="New account password")


class ChangePasswordResponse(BaseModel):
    status: str


class CsrfTokenResponse(BaseModel):
    csrf_token: str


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
