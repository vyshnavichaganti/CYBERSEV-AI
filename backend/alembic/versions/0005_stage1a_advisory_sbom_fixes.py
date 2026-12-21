"""Stage 1A: advisory_id on findings and SBOM deduplication metadata columns.

Revision ID: 0005_stage1a_advisory_sbom_fixes
Revises: 0004_phase5_reporting
Create Date: 2026-12-10
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = "0005_stage1a_advisory_sbom_fixes"
down_revision: Union[str, Sequence[str], None] = "0004_phase5_reporting"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(inspector, name: str) -> bool:
    return name in inspector.get_table_names()


def _has_column(inspector, table: str, col: str) -> bool:
    return any(c["name"] == col for c in inspector.get_columns(table))


def _has_index(inspector, table: str, idx: str) -> bool:
    return any(i["name"] == idx for i in inspector.get_indexes(table))


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if _has_table(inspector, "findings"):
        if not _has_column(inspector, "findings", "advisory_id"):
            with op.batch_alter_table("findings") as batch_op:
                batch_op.add_column(sa.Column("advisory_id", sa.String(128), nullable=True))
        inspector = sa.inspect(bind)
        if not _has_index(inspector, "findings", "ix_findings_advisory_id"):
            op.create_index("ix_findings_advisory_id", "findings", ["advisory_id"])
        if not _has_index(inspector, "findings", "idx_findings_org_advisory"):
            op.create_index("idx_findings_org_advisory", "findings", ["org_id", "advisory_id"])

    inspector = sa.inspect(bind)
    if _has_table(inspector, "sbom_documents"):
        with op.batch_alter_table("sbom_documents") as batch_op:
            if not _has_column(inspector, "sbom_documents", "file_hash"):
                batch_op.add_column(sa.Column("file_hash", sa.String(64), nullable=True))
            if not _has_column(inspector, "sbom_documents", "content_fingerprint"):
                batch_op.add_column(sa.Column("content_fingerprint", sa.String(64), nullable=True))
        inspector = sa.inspect(bind)
        if not _has_index(inspector, "sbom_documents", "ix_sbom_documents_file_hash"):
            op.create_index("ix_sbom_documents_file_hash", "sbom_documents", ["file_hash"])
        if not _has_index(inspector, "sbom_documents", "ix_sbom_documents_content_fingerprint"):
            op.create_index("ix_sbom_documents_content_fingerprint", "sbom_documents", ["content_fingerprint"])

    inspector = sa.inspect(bind)
    if _has_table(inspector, "sbom_components"):
        if not _has_column(inspector, "sbom_components", "component_key"):
            with op.batch_alter_table("sbom_components") as batch_op:
                batch_op.add_column(sa.Column("component_key", sa.String(128), nullable=True))
        inspector = sa.inspect(bind)
        if not _has_index(inspector, "sbom_components", "ix_sbom_components_component_key"):
            op.create_index("ix_sbom_components_component_key", "sbom_components", ["component_key"])
        if not _has_index(inspector, "sbom_components", "idx_sbom_comp_sbom_key"):
            op.create_index("idx_sbom_comp_sbom_key", "sbom_components", ["sbom_id", "component_key"])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if _has_table(inspector, "sbom_components"):
        for idx in ("idx_sbom_comp_sbom_key", "ix_sbom_components_component_key"):
            if _has_index(inspector, "sbom_components", idx):
                op.drop_index(idx, table_name="sbom_components")
        if _has_column(inspector, "sbom_components", "component_key"):
            with op.batch_alter_table("sbom_components") as batch_op:
                batch_op.drop_column("component_key")

    inspector = sa.inspect(bind)
    if _has_table(inspector, "sbom_documents"):
        for idx in ("ix_sbom_documents_content_fingerprint", "ix_sbom_documents_file_hash"):
            if _has_index(inspector, "sbom_documents", idx):
                op.drop_index(idx, table_name="sbom_documents")
        with op.batch_alter_table("sbom_documents") as batch_op:
            if _has_column(inspector, "sbom_documents", "content_fingerprint"):
                batch_op.drop_column("content_fingerprint")
            if _has_column(inspector, "sbom_documents", "file_hash"):
                batch_op.drop_column("file_hash")

    inspector = sa.inspect(bind)
    if _has_table(inspector, "findings"):
        for idx in ("idx_findings_org_advisory", "ix_findings_advisory_id"):
            if _has_index(inspector, "findings", idx):
                op.drop_index(idx, table_name="findings")
        if _has_column(inspector, "findings", "advisory_id"):
            with op.batch_alter_table("findings") as batch_op:
                batch_op.drop_column("advisory_id")
