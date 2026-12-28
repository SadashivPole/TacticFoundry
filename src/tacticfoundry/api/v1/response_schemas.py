"""Pydantic schemas for Module J: Controlled Response Automation."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

ActionTypeStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
StatusStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]


class ResponseActionBase(BaseModel):
    """Shared response action fields."""

    incident_id: UUID = Field(description="Incident this action responds to")
    action_type: ActionTypeStr = Field(
        description="Action type: 'block_ip', 'isolate_host', 'disable_user', etc."
    )
    parameters: dict[str, Any] = Field(
        default_factory=dict, description="Action parameters (target, duration, etc.)"
    )
    status: StatusStr | None = Field(
        default=None, description="Status: 'pending', 'approved', 'executed', 'failed'"
    )


class ResponseActionCreate(ResponseActionBase):
    """Request to create a new response action."""


class ResponseActionUpdate(BaseModel):
    """Request to update an existing response action."""

    incident_id: UUID | None = Field(default=None, description="Incident this action responds to")
    action_type: ActionTypeStr | None = Field(default=None, description="Action type")
    parameters: dict[str, Any] | None = Field(default=None, description="Action parameters")
    status: StatusStr | None = Field(default=None, description="Status")
    approved_by: UUID | None = Field(default=None, description="User who approved the action")
    approved_at: datetime | None = Field(default=None, description="Approval time")
    executed_at: datetime | None = Field(default=None, description="Execution time")
    result: dict[str, Any] | None = Field(default=None, description="Execution result")
    error_message: str | None = Field(default=None, description="Error message if execution failed")


class ResponseActionResponse(BaseModel):
    """Full response action response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    action_type: str
    parameters: dict[str, Any]
    status: str
    approved_by: UUID | None
    approved_at: datetime | None
    executed_at: datetime | None
    result: dict[str, Any] | None
    error_message: str | None
    created_at: datetime
    updated_at: datetime

    @field_validator("id", "incident_id", mode="before")
    @classmethod
    def _uuid_to_str(cls, v):
        return str(v)


class ResponseActionListResponse(BaseModel):
    """Paginated list of response actions."""

    actions: list[ResponseActionResponse]
    total: int
    limit: int
    offset: int
