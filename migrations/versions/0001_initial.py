"""initial schema: releases, devices, update_events

Revision ID: 0001
Revises:
Create Date: 2026-12-01
"""
import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "releases",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("product", sa.String(64), nullable=False),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("hw_revisions", sa.JSON, nullable=False),
        sa.Column("min_from_version", sa.String(64)),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.Integer, nullable=False),
        sa.Column("signature", sa.String(128), nullable=False),
        sa.Column("notes", sa.Text, nullable=False, server_default=""),
        sa.Column("status", sa.String(16), nullable=False, server_default="draft"),
        sa.Column("rollout_percent", sa.Integer, nullable=False, server_default="0"),
        sa.Column("status_reason", sa.String(255), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("product", "version", name="uq_release_product_version"),
    )
    op.create_index("ix_releases_product", "releases", ["product"])
    op.create_table(
        "devices",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("device_uid", sa.String(64), nullable=False, unique=True),
        sa.Column("product", sa.String(64), nullable=False),
        sa.Column("hw_revision", sa.String(32), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("current_version", sa.String(64)),
        sa.Column("last_seen", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_table(
        "update_events",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("device_id", sa.Integer,
                  sa.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("release_id", sa.Integer,
                  sa.ForeignKey("releases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("detail", sa.String(255), nullable=False, server_default=""),
        sa.Column("ts", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_events_release_status", "update_events", ["release_id", "status"])


def downgrade() -> None:
    op.drop_index("ix_events_release_status", table_name="update_events")
    op.drop_table("update_events")
    op.drop_table("devices")
    op.drop_index("ix_releases_product", table_name="releases")
    op.drop_table("releases")
