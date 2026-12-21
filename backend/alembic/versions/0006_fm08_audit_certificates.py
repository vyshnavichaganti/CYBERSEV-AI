"""FM-08: persisted org-scoped HMAC-SHA512 audit_certificates table.

Revision ID: 0006_fm08_audit_certificates
Revises: 0005_stage1a_advisory_sbom_fixes
Create Date: 2026-12-10
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = "0006_fm08_audit_certificates"
down_revision: Union[str, Sequence[str], None] = "0005_stage1a_advisory_sbom_fixes"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(inspector, name: str) -> bool:
    return name in inspector.get_table_names()


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if not _has_table(inspector, "audit_certificates"):
        op.create_table(
            "audit_certificates",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("evaluation_id", sa.Integer(), sa.ForeignKey("risk_evaluations.id", ondelete="CASCADE"), nullable=True),
            sa.Column("cve_id", sa.String(50), nullable=False),
            sa.Column("asset_id", sa.String(100), nullable=True),
            sa.Column("evaluation_fingerprint", sa.String(64), nullable=True),
            sa.Column("canonical_report_hash", sa.String(64), nullable=False),
            sa.Column("digital_signature", sa.String(256), nullable=False),
            sa.Column("key_id", sa.String(64), nullable=False),
            sa.Column("algorithm", sa.String(128), nullable=False),
            sa.Column("signed_at_timestamp", sa.Float(), nullable=False),
            sa.Column("is_post_quantum_signature", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("status", sa.String(32), nullable=False, server_default="VALID_AUDIT_CERTIFICATE"),
            sa.Column("created_at", sa.Float(), nullable=False),
            sa.UniqueConstraint("org_id", "canonical_report_hash", "evaluation_id", name="uq_audit_cert_org_hash_eval"),
        )
        op.create_index("ix_audit_certificates_org_id", "audit_certificates", ["org_id"])
        op.create_index("ix_audit_certificates_evaluation_id", "audit_certificates", ["evaluation_id"])
        op.create_index("ix_audit_certificates_cve_id", "audit_certificates", ["cve_id"])
        op.create_index("ix_audit_certificates_canonical_report_hash", "audit_certificates", ["canonical_report_hash"])
        op.create_index("idx_audit_cert_org_hash", "audit_certificates", ["org_id", "canonical_report_hash"])
        op.create_index("idx_audit_cert_org_cve", "audit_certificates", ["org_id", "cve_id"])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if _has_table(inspector, "audit_certificates"):
        for idx in (
            "idx_audit_cert_org_cve",
            "idx_audit_cert_org_hash",
            "ix_audit_certificates_canonical_report_hash",
            "ix_audit_certificates_cve_id",
            "ix_audit_certificates_evaluation_id",
            "ix_audit_certificates_org_id",
        ):
            try:
                op.drop_index(idx, table_name="audit_certificates")
            except Exception:
                pass
        op.drop_table("audit_certificates")
