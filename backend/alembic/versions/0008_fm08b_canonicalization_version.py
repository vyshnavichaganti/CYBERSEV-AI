"""FM-08B: Add explicit canonicalization_version column to audit_certificates.

Revision ID: 0008_fm08b_canonicalization_version
Revises: 0007_fm16_tenant_asset_uniqueness
Create Date: 2026-12-10
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0008_fm08b_canonicalization_version"
down_revision: Union[str, Sequence[str], None] = "0007_fm16_tenant_asset_uniqueness"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_column(inspector, table_name: str, column_name: str) -> bool:
    return any(col["name"] == column_name for col in inspector.get_columns(table_name))


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "audit_certificates" in inspector.get_table_names() and not _has_column(
        inspector, "audit_certificates", "canonicalization_version"
    ):
        # Existing rows issued before FM-08B are explicitly labeled legacy-json-v1
        # so historical certificates are never silently reclassified as RFC 8785 JCS.
        op.add_column(
            "audit_certificates",
            sa.Column(
                "canonicalization_version",
                sa.String(32),
                nullable=False,
                server_default="legacy-json-v1",
            ),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "audit_certificates" in inspector.get_table_names() and _has_column(
        inspector, "audit_certificates", "canonicalization_version"
    ):
        if bind.dialect.name == "sqlite":
            with op.batch_alter_table("audit_certificates", recreate="always") as batch_op:
                batch_op.drop_column("canonicalization_version")
        else:
            op.drop_column("audit_certificates", "canonicalization_version")
