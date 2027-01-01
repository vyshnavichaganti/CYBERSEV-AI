"""Durable CISA KEV catalog entries and sync state persistence.

Revision ID: 0010_cisa_kev_catalog
Revises: 0009_fm14_remove_epss_server_default
Create Date: 2027-01-01
"""
from typing import Sequence, Union

from alembic import context, op
import sqlalchemy as sa


revision: str = "0010_cisa_kev_catalog"
down_revision: Union[str, Sequence[str], None] = "0009_fm14_remove_epss_server_default"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(inspector, table_name: str) -> bool:
    return table_name in inspector.get_table_names()


def upgrade() -> None:
    bind = op.get_bind()
    offline = context.is_offline_mode()
    inspector = None if offline else sa.inspect(bind)

    if offline or not _has_table(inspector, "kev_catalog_entries"):
        op.create_table(
            "kev_catalog_entries",
            sa.Column("cve_id", sa.String(50), primary_key=True),
            sa.Column("vendor", sa.String(200), nullable=False, server_default="Unknown"),
            sa.Column("product", sa.String(200), nullable=False, server_default="Unknown"),
            sa.Column("vulnerability_name", sa.String(500), nullable=False, server_default=""),
            sa.Column("date_added", sa.String(50), nullable=True),
            sa.Column("due_date", sa.String(50), nullable=True),
            sa.Column(
                "known_ransomware_campaign_use",
                sa.String(64),
                nullable=False,
                server_default="Unknown",
            ),
            sa.Column("required_action", sa.Text(), nullable=True),
            sa.Column("notes", sa.Text(), nullable=True),
            sa.Column("updated_at", sa.Float(precision=53), nullable=False),
        )

    if offline or not _has_table(inspector, "kev_sync_state"):
        op.create_table(
            "kev_sync_state",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("catalog_title", sa.String(255), nullable=True),
            sa.Column("catalog_version", sa.String(64), nullable=True),
            sa.Column("date_released", sa.String(64), nullable=True),
            sa.Column("catalog_released_at", sa.String(64), nullable=True),
            sa.Column("last_synced_at", sa.String(64), nullable=True),
            sa.Column(
                "sync_status",
                sa.String(64),
                nullable=False,
                server_default="UNINITIALIZED",
            ),
            sa.Column("last_sync_error", sa.String(128), nullable=True),
            sa.Column(
                "record_count",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("0"),
            ),
            sa.Column("catalog_sha256", sa.String(64), nullable=True),
            sa.Column("updated_at", sa.Float(precision=53), nullable=False),
        )


def downgrade() -> None:
    bind = op.get_bind()
    offline = context.is_offline_mode()
    inspector = None if offline else sa.inspect(bind)

    if offline or _has_table(inspector, "kev_sync_state"):
        op.drop_table("kev_sync_state")
    if offline or _has_table(inspector, "kev_catalog_entries"):
        op.drop_table("kev_catalog_entries")
