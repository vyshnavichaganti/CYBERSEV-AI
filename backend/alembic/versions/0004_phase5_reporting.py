"""Phase 5: report scheduling, generated report metadata, and analytics indexes.

Revision ID: 0004_phase5_reporting
Revises: 0003_phase4_remediation
Create Date: 2026-12-09
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = "0004_phase5_reporting"
down_revision: Union[str, Sequence[str], None] = "0003_phase4_remediation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(inspector, name: str) -> bool:
    return name in inspector.get_table_names()


def _has_index(inspector, table: str, idx: str) -> bool:
    return any(i["name"] == idx for i in inspector.get_indexes(table))


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if _has_table(inspector, "findings"):
        if not _has_index(inspector, "findings", "idx_findings_org_first_seen"):
            op.create_index("idx_findings_org_first_seen", "findings", ["org_id", "first_seen_at"])

    inspector = sa.inspect(bind)
    if not _has_table(inspector, "report_schedules"):
        op.create_table(
            "report_schedules",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("created_by_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("name", sa.String(200), nullable=False),
            sa.Column("report_type", sa.String(64), nullable=False),
            sa.Column("export_format", sa.String(16), nullable=False, server_default="PDF"),
            sa.Column("frequency", sa.String(32), nullable=False),
            sa.Column("filters_json", sa.Text(), nullable=True),
            sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("delivery_status", sa.String(64), nullable=False, server_default="DOWNLOAD_ONLY_NO_EMAIL_PROVIDER"),
            sa.Column("next_run_at", sa.Float(), nullable=True),
            sa.Column("last_run_at", sa.Float(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
            sa.Column("updated_at", sa.Float(), nullable=False),
        )
        op.create_index("ix_report_schedules_org_id", "report_schedules", ["org_id"])
        op.create_index("idx_sched_org_enabled", "report_schedules", ["org_id", "is_enabled"])

    inspector = sa.inspect(bind)
    if not _has_table(inspector, "generated_reports"):
        op.create_table(
            "generated_reports",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("schedule_id", sa.String(64), sa.ForeignKey("report_schedules.id", ondelete="SET NULL"), nullable=True),
            sa.Column("generated_by_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("report_type", sa.String(64), nullable=False),
            sa.Column("export_format", sa.String(16), nullable=False),
            sa.Column("title", sa.String(255), nullable=False),
            sa.Column("filename", sa.String(255), nullable=False),
            sa.Column("file_hash", sa.String(64), nullable=False),
            sa.Column("file_size_bytes", sa.Integer(), nullable=False),
            sa.Column("stored_path", sa.String(512), nullable=False),
            sa.Column("filters_json", sa.Text(), nullable=True),
            sa.Column("summary_json", sa.Text(), nullable=True),
            sa.Column("data_freshness_json", sa.Text(), nullable=True),
            sa.Column("delivery_note", sa.Text(), nullable=True),
            sa.Column("status", sa.String(32), nullable=False, server_default="COMPLETED"),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("ix_generated_reports_org_id", "generated_reports", ["org_id"])
        op.create_index("ix_generated_reports_schedule_id", "generated_reports", ["schedule_id"])
        op.create_index("idx_gen_reports_org_created", "generated_reports", ["org_id", "created_at"])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    for tbl in ["generated_reports", "report_schedules"]:
        if _has_table(inspector, tbl):
            op.drop_table(tbl)

    if _has_table(inspector, "findings") and _has_index(inspector, "findings", "idx_findings_org_first_seen"):
        op.drop_index("idx_findings_org_first_seen", table_name="findings")
