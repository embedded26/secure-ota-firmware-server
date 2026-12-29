"""find the events of one device without reading the whole release

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-29
"""
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_events_device_release", "update_events", ["device_id", "release_id"])


def downgrade() -> None:
    op.drop_index("ix_events_device_release", table_name="update_events")
