"""Pydantic schemas for Module I: Security Response Playbook Engine."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

PlaybookTitleStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]


class PlaybookBase(BaseModel):
    """Shared playbook fields."""

    title: PlaybookTitleStr = Field(description="Human-readable playbook title")
    description: str | None = Field(default=None, description="Playbook description")
    steps: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Ordered list of investigation/response steps",
    )
    enabled: bool = Field(default=True, description="Whether the playbook is enabled")


class PlaybookCreate(PlaybookBase):
    """Request to create a new playbook."""


class PlaybookUpdate(BaseModel):
    """Request to update an existing playbook."""

    title: PlaybookTitleStr | None = Field(default=None, description="Human-readable playbook title")
    description: str | None = Field(default=None, description="Playbook description")
    steps: list[dict[str, Any]] | None = Field(
        default=None, description="Ordered list of investigation/response steps"
    )
    enabled: bool | None = Field(default=None, description="Whether the playbook is enabled")


class PlaybookResponse(BaseModel):
    """Full playbook response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    description: str | None
    steps: list[dict[str, Any]]
    enabled: bool
    created_at: datetime
    updated_at: datetime

    @field_validator("id", mode="before")
    @classmethod
    def _id_to_str(cls, v):
        return str(v)


class PlaybookListResponse(BaseModel):
    """Paginated list of playbooks."""

    playbooks: list[PlaybookResponse]
    total: int
    limit: int
    offset: int
