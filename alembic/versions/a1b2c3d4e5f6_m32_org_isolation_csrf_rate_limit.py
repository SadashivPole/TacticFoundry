"""M3.2: Organization isolation, CSRF, rate limiting, session versioning

Adds:
- rate_limit_buckets table (rate limiting by IP and account)
- csrf_tokens table (CSRF token storage)
- Unique constraints on user_organizations, user_roles, role_permissions
- session_token_version column on settings (no DB change)

Revision ID: a1b2c3d4e5f6
Revises: 692a4e3aca8d
Create Date: 2026-12-18 12:00:00.000000
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, Sequence[str], None] = "692a4e3aca8d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # Create rate_limit_buckets table
    op.create_table(
        "rate_limit_buckets",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("bucket_key", sa.String(length=128), nullable=False),
        sa.Column("bucket_type", sa.String(length=32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column(
            "window_start", sa.DateTime(timezone=True), nullable=False
        ),
        sa.Column(
            "blocked_until", sa.DateTime(timezone=True), nullable=True
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_rate_limit_buckets_bucket_key"),
        "rate_limit_buckets",
        ["bucket_key"],
        unique=True,
    )

    # Create csrf_tokens table
    op.create_table(
        "csrf_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "session_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column("token_digest", sa.String(length=128), nullable=False),
        sa.Column(
            "expires_at", sa.DateTime(timezone=True), nullable=False
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["session_id"],
            ["sessions.id"],
            name="fk_csrf_tokens_session_id_sessions",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_csrf_tokens_session_id"),
        "csrf_tokens",
        ["session_id"],
        unique=False,
    )

    # Add unique constraints to existing tables
    op.create_unique_constraint(
        "uq_user_organizations_user_org",
        "user_organizations",
        ["user_id", "organization_id"],
    )
    op.create_unique_constraint(
        "uq_user_roles_user_role_org",
        "user_roles",
        ["user_id", "role_id", "organization_id"],
    )
    op.create_unique_constraint(
        "uq_role_permissions_role_perm",
        "role_permissions",
        ["role_id", "permission_id"],
    )


def downgrade() -> None:
    """Downgrade schema."""
    # Remove unique constraints
    op.drop_constraint(
        "uq_role_permissions_role_perm",
        "role_permissions",
        type_="unique",
    )
    op.drop_constraint(
        "uq_user_roles_user_role_org",
        "user_roles",
        type_="unique",
    )
    op.drop_constraint(
        "uq_user_organizations_user_org",
        "user_organizations",
        type_="unique",
    )

    # Drop tables
    op.drop_index(op.f("ix_csrf_tokens_session_id"), table_name="csrf_tokens")
    op.drop_table("csrf_tokens")
    op.drop_index(
        op.f("ix_rate_limit_buckets_bucket_key"), table_name="rate_limit_buckets"
    )
    op.drop_table("rate_limit_buckets")
