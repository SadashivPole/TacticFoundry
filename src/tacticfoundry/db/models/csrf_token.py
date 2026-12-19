"""CSRF token model.

Stores a keyed digest of CSRF tokens bound to authenticated sessions.
The raw CSRF token is never stored — only a digest that can be verified
against the token submitted by the client.

Each authenticated session gets one CSRF token. Rotating the session
invalidates the CSRF token.
"""

from __future__ import annotations

from datetime import datetime
import uuid

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from tacticfoundry.db.models.base import Base, TimestampMixin, utc_now


class CsrfToken(Base, TimestampMixin):
    __tablename__ = "csrf_tokens"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    session_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # HMAC-SHA256(csrf_token, csrf_secret_key) — never the raw token
    token_digest: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    session: Mapped["Session"] = relationship()
