"""FM-14: Remove synthetic SQL server_default (0.01) on threat_intel.epss_score.

Revision ID: 0009_fm14_remove_epss_server_default
Revises: 0008_fm08b_canonicalization_version
Create Date: 2026-12-19
"""
from typing import Sequence, Union

from alembic import context, op
import sqlalchemy as sa


revision: str = "0009_fm14_remove_epss_server_default"
down_revision: Union[str, Sequence[str], None] = "0008_fm08b_canonicalization_version"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_column(inspector, table_name: str, column_name: str) -> bool:
    return any(col["name"] == column_name for col in inspector.get_columns(table_name))


def upgrade() -> None:
    bind = op.get_bind()
    if not context.is_offline_mode():
        inspector = sa.inspect(bind)
        if "threat_intel" not in inspector.get_table_names() or not _has_column(
            inspector, "threat_intel", "epss_score"
        ):
            return

    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("threat_intel", recreate="always") as batch_op:
            batch_op.alter_column(
                "epss_score",
                existing_type=sa.Float(),
                nullable=True,
                server_default=None,
            )
    else:
        op.alter_column(
            "threat_intel",
            "epss_score",
            existing_type=sa.Float(),
            nullable=True,
            server_default=None,
        )


def downgrade() -> None:
    bind = op.get_bind()
    if not context.is_offline_mode():
        inspector = sa.inspect(bind)
        if "threat_intel" not in inspector.get_table_names() or not _has_column(
            inspector, "threat_intel", "epss_score"
        ):
            return

    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("threat_intel", recreate="always") as batch_op:
            batch_op.alter_column(
                "epss_score",
                existing_type=sa.Float(),
                nullable=True,
                server_default=sa.text("0.01"),
            )
    else:
        op.alter_column(
            "threat_intel",
            "epss_score",
            existing_type=sa.Float(),
            nullable=True,
            server_default=sa.text("0.01"),
        )
