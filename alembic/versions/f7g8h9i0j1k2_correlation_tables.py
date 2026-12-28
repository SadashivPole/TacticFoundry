"""Create correlation_rules and correlation_results tables (Module G).

Revision ID: f7g8h9i0j1k2
Revises: e6f7a8b9c0d1
Create Date: 2026-12-28 12:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "f7g8h9i0j1k2"
down_revision: Union[str, Sequence[str], None] = "e6f7a8b9c0d1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "correlation_rules",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
        sa.Column("rule_id", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(length=50), nullable=False, default="medium"),
        sa.Column("mitre_tactic", sa.String(length=100), nullable=True),
        sa.Column("mitre_technique", sa.String(length=100), nullable=True),
        sa.Column("mitre_technique_sub", sa.String(length=100), nullable=True),
        sa.Column("timeframe_seconds", sa.Integer(), nullable=False, default=300),
        sa.Column("max_events", sa.Integer(), nullable=False, default=10000),
        sa.Column("group_by_fields", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("sequence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("match_any", sa.Boolean(), nullable=False, default=False),
        sa.Column("tags", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("references", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, default=True),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_id"),
    )
    op.create_index("ix_correlation_rules_rule_id", "correlation_rules", ["rule_id"], unique=True)
    op.create_index("ix_correlation_rules_mitre", "correlation_rules", ["mitre_tactic", "mitre_technique"])
    op.create_index("ix_correlation_rules_severity", "correlation_rules", ["severity"])
    op.create_index("ix_correlation_rules_owner", "correlation_rules", ["owner_id"])

    op.create_table(
        "correlation_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), onupdate=sa.text("now()"), nullable=False),
        sa.Column("correlation_rule_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("rule_id", sa.String(length=255), nullable=False),
        sa.Column("matched", sa.Boolean(), nullable=False, default=False),
        sa.Column("matched_events", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("matched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("event_count", sa.Integer(), nullable=False, default=0),
        sa.Column("groups_evaluated", sa.Integer(), nullable=False, default=0),
        sa.Column("severity", sa.String(length=50), nullable=False, default="medium"),
        sa.Column("mitre_tactic", sa.String(length=100), nullable=True),
        sa.Column("mitre_technique", sa.String(length=100), nullable=True),
        sa.ForeignKeyConstraint(["correlation_rule_id"], ["correlation_rules.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_correlation_results_correlation_rule_id", "correlation_results", ["correlation_rule_id"])
    op.create_index("ix_correlation_results_rule_id", "correlation_results", ["rule_id"])
    op.create_index("ix_correlation_results_matched", "correlation_results", ["matched"])
    op.create_index("ix_correlation_results_matched_at", "correlation_results", ["matched_at"])
    op.create_index("ix_correlation_results_severity", "correlation_results", ["severity"])
    op.create_index("ix_correlation_results_mitre", "correlation_results", ["mitre_tactic", "mitre_technique"])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_correlation_results_mitre", table_name="correlation_results")
    op.drop_index("ix_correlation_results_severity", table_name="correlation_results")
    op.drop_index("ix_correlation_results_matched_at", table_name="correlation_results")
    op.drop_index("ix_correlation_results_matched", table_name="correlation_results")
    op.drop_index("ix_correlation_results_rule_id", table_name="correlation_results")
    op.drop_index("ix_correlation_results_correlation_rule_id", table_name="correlation_results")
    op.drop_table("correlation_results")
    op.drop_index("ix_correlation_rules_owner", table_name="correlation_rules")
    op.drop_index("ix_correlation_rules_severity", table_name="correlation_rules")
    op.drop_index("ix_correlation_rules_mitre", table_name="correlation_rules")
    op.drop_index("ix_correlation_rules_rule_id", table_name="correlation_rules")
    op.drop_table("correlation_rules")
