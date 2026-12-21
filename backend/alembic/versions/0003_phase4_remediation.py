"""Phase 4: remediation lifecycle, assignments, SLA engine, evidence, verification, risk acceptance, and notifications.

Revision ID: 0003_phase4_remediation
Revises: 0002_phase3_assets_ingestion
Create Date: 2026-12-09
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = "0003_phase4_remediation"
down_revision: Union[str, Sequence[str], None] = "0002_phase3_assets_ingestion"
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

    # 1. Expand findings table cleanly without losing existing rows
    if _has_table(inspector, "findings"):
        new_cols = [
            ("assigned_to_user_id", sa.String(64), True, None),
            ("owner_team", sa.String(100), True, None),
            ("remediation_priority_level", sa.String(32), True, None),
            ("remediation_instructions", sa.Text(), True, None),
            ("sla_due_at", sa.Float(), True, None),
            ("sla_paused_at", sa.Float(), True, None),
            ("sla_accumulated_pause_seconds", sa.Float(), False, sa.text("0.0")),
            ("sla_breached", sa.Boolean(), False, sa.false()),
            ("verified_at", sa.Float(), True, None),
            ("closed_at", sa.Float(), True, None),
            ("version", sa.Integer(), False, sa.text("1")),
        ]
        with op.batch_alter_table("findings") as batch_op:
            for col_name, col_type, nullable, default_val in new_cols:
                if not _has_column(inspector, "findings", col_name):
                    kwargs = {"nullable": nullable}
                    if default_val is not None:
                        kwargs["server_default"] = default_val
                    batch_op.add_column(sa.Column(col_name, col_type, **kwargs))

        bind.execute(
            sa.text(
                "UPDATE findings SET status = 'DISCOVERED' WHERE status = 'OPEN'"
            )
        )
        inspector = sa.inspect(bind)
        for idx_name, cols in [
            ("ix_findings_assigned_to_user_id", ["assigned_to_user_id"]),
            ("ix_findings_sla_due_at", ["sla_due_at"]),
            ("ix_findings_sla_breached", ["sla_breached"]),
        ]:
            if not _has_index(inspector, "findings", idx_name):
                op.create_index(idx_name, "findings", cols)

    # 2. remediation_assignments
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "remediation_assignments"):
        op.create_table(
            "remediation_assignments",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
            sa.Column("assignee_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("assigned_by_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("owner_team", sa.String(100), nullable=True),
            sa.Column("priority_level", sa.String(32), nullable=True),
            sa.Column("instructions", sa.Text(), nullable=True),
            sa.Column("due_at", sa.Float(), nullable=True),
            sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_at", sa.Float(), nullable=False),
            sa.Column("ended_at", sa.Float(), nullable=True),
        )
        op.create_index("idx_remed_asg_org_finding", "remediation_assignments", ["org_id", "finding_id"])
        op.create_index("ix_remediation_assignments_assignee_user_id", "remediation_assignments", ["assignee_user_id"])

    # 3. remediation_activities
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "remediation_activities"):
        op.create_table(
            "remediation_activities",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
            sa.Column("actor_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("activity_type", sa.String(64), nullable=False),
            sa.Column("from_status", sa.String(32), nullable=True),
            sa.Column("to_status", sa.String(32), nullable=True),
            sa.Column("summary", sa.Text(), nullable=False),
            sa.Column("metadata_json", sa.Text(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("idx_remed_act_org_finding_ts", "remediation_activities", ["org_id", "finding_id", "created_at"])

    # 4. remediation_comments
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "remediation_comments"):
        op.create_table(
            "remediation_comments",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
            sa.Column("author_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("body", sa.Text(), nullable=False),
            sa.Column("is_internal", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("ix_remediation_comments_finding_id", "remediation_comments", ["finding_id"])

    # 5. remediation_evidence
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "remediation_evidence"):
        op.create_table(
            "remediation_evidence",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
            sa.Column("submitted_by_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("version_number", sa.Integer(), nullable=False, server_default=sa.text("1")),
            sa.Column("previous_evidence_id", sa.String(64), sa.ForeignKey("remediation_evidence.id", ondelete="SET NULL"), nullable=True),
            sa.Column("explanation", sa.Text(), nullable=False),
            sa.Column("remediation_notes", sa.Text(), nullable=True),
            sa.Column("fixed_version", sa.String(128), nullable=True),
            sa.Column("reference_urls_json", sa.Text(), nullable=True),
            sa.Column("attachment_filename", sa.String(255), nullable=True),
            sa.Column("attachment_mime", sa.String(128), nullable=True),
            sa.Column("attachment_size_bytes", sa.Integer(), nullable=True),
            sa.Column("attachment_sha256", sa.String(64), nullable=True),
            sa.Column("attachment_stored_path", sa.String(512), nullable=True),
            sa.Column("is_immutable", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("idx_remed_evd_org_finding", "remediation_evidence", ["org_id", "finding_id"])

    # 6. verification_records
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "verification_records"):
        op.create_table(
            "verification_records",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
            sa.Column("verified_by_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("method", sa.String(32), nullable=False),
            sa.Column("outcome", sa.String(64), nullable=False),
            sa.Column("scan_id", sa.String(64), sa.ForeignKey("ingestion_jobs.id", ondelete="SET NULL"), nullable=True),
            sa.Column("evidence_ids_json", sa.Text(), nullable=True),
            sa.Column("note", sa.Text(), nullable=False),
            sa.Column("automated_details_json", sa.Text(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("idx_verif_org_finding", "verification_records", ["org_id", "finding_id"])

    # 7. risk_acceptance_requests
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "risk_acceptance_requests"):
        op.create_table(
            "risk_acceptance_requests",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
            sa.Column("requested_by_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("risk_owner", sa.String(200), nullable=False),
            sa.Column("business_justification", sa.Text(), nullable=False),
            sa.Column("compensating_controls", sa.Text(), nullable=False),
            sa.Column("supporting_evidence", sa.Text(), nullable=True),
            sa.Column("review_date", sa.Float(), nullable=True),
            sa.Column("expires_at", sa.Float(), nullable=False),
            sa.Column("status", sa.String(32), nullable=False, server_default="PENDING"),
            sa.Column("approver_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("approval_note", sa.Text(), nullable=True),
            sa.Column("decided_at", sa.Float(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("idx_risk_acc_org_finding", "risk_acceptance_requests", ["org_id", "finding_id"])
        op.create_index("ix_risk_acceptance_requests_expires_at", "risk_acceptance_requests", ["expires_at"])

    # 8. sla_policies & sla_history
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "sla_policies"):
        op.create_table(
            "sla_policies",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("severity_tier", sa.String(32), nullable=False),
            sa.Column("target_seconds", sa.Integer(), nullable=False),
            sa.Column("escalate_before_seconds", sa.Integer(), nullable=False, server_default=sa.text("86400")),
            sa.Column("updated_by_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
            sa.Column("updated_at", sa.Float(), nullable=False),
            sa.UniqueConstraint("org_id", "severity_tier", name="uq_sla_policy_org_sev"),
        )
        op.create_index("ix_sla_policies_org_id", "sla_policies", ["org_id"])

    inspector = sa.inspect(bind)
    if not _has_table(inspector, "sla_history"):
        op.create_table(
            "sla_history",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
            sa.Column("event_type", sa.String(64), nullable=False),
            sa.Column("old_due_at", sa.Float(), nullable=True),
            sa.Column("new_due_at", sa.Float(), nullable=True),
            sa.Column("reason", sa.Text(), nullable=True),
            sa.Column("actor_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("ix_sla_history_org_id", "sla_history", ["org_id"])
        op.create_index("ix_sla_history_finding_id", "sla_history", ["finding_id"])

    # 9. notifications
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "notifications"):
        op.create_table(
            "notifications",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("recipient_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=True),
            sa.Column("notification_type", sa.String(64), nullable=False),
            sa.Column("dedupe_key", sa.String(160), nullable=True),
            sa.Column("title", sa.String(255), nullable=False),
            sa.Column("message", sa.Text(), nullable=False),
            sa.Column("is_read", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("read_at", sa.Float(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
            sa.UniqueConstraint("org_id", "recipient_user_id", "dedupe_key", name="uq_notif_org_user_dedupe"),
        )
        op.create_index("idx_notif_org_user_read", "notifications", ["org_id", "recipient_user_id", "is_read"])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    for tbl in [
        "notifications",
        "sla_history",
        "sla_policies",
        "risk_acceptance_requests",
        "verification_records",
        "remediation_evidence",
        "remediation_comments",
        "remediation_activities",
        "remediation_assignments",
    ]:
        if _has_table(inspector, tbl):
            op.drop_table(tbl)

    if _has_table(inspector, "findings"):
        drop_cols = [
            "version",
            "closed_at",
            "verified_at",
            "sla_breached",
            "sla_accumulated_pause_seconds",
            "sla_paused_at",
            "sla_due_at",
            "remediation_instructions",
            "remediation_priority_level",
            "owner_team",
            "assigned_to_user_id",
        ]
        for idx_name in [
            "ix_findings_sla_breached",
            "ix_findings_sla_due_at",
            "ix_findings_assigned_to_user_id",
        ]:
            if _has_index(inspector, "findings", idx_name):
                op.drop_index(idx_name, table_name="findings")
        with op.batch_alter_table("findings") as batch_op:
            for col in drop_cols:
                if _has_column(inspector, "findings", col):
                    batch_op.drop_column(col)
