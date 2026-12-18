"""Session model — server-side revocable sessions.

Security design:
- `selector` is an indexed, unique lookup key (random).
- `secret_digest` is HMAC-SHA256(session_secret, session_pepper).
- Raw session secrets are never stored.
- Argon2 is never used for session tokens (only for passwords).
- `token_version` supports deliberate invalidation when the pepper rotates.
  - When the pepper rotates, increment token_version globally (or per-session
    on next use) to invalidate all existing sessions.
- Sessions are optionally organization-scoped via organization_id.
"""

from __future__ import annotations

from datetime import datetime
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from tacticfoundry.db.models.base import Base, TimestampMixin, UUIDMixin


class Session(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "sessions"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Indexed, unique lookup key — not secret, used to find the row
    selector: Mapped[str] = mapped_column(
        String(128), nullable=False, index=True, unique=True
    )
    # HMAC-SHA256(session_secret, session_pepper) — never the raw secret
    secret_digest: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_revoked: Mapped[bool] = mapped_column(default=False, nullable=False)
    # Incremented on pepper rotation to invalidate all sessions
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    user: Mapped["User"] = relationship(back_populates="sessions")
