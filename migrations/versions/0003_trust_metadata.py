"""signed trust metadata, and the update protocol each device uses

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-28
"""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "trust_metadata",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("product", sa.String(64), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("body", sa.LargeBinary, nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("product", "role", "version", name="uq_trust_product_role_version"),
    )
    op.add_column("devices", sa.Column("update_protocol", sa.String(8)))


def downgrade() -> None:
    op.drop_column("devices", "update_protocol")
    op.drop_table("trust_metadata")
