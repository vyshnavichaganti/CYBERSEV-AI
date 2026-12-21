"""Phase 2 foundation: organizations, users, org_id scoping, NVD/EPSS metadata, audit log fields.

Revision ID: 0001_phase2_foundation
Revises:
Create Date: 2026-12-09
"""
from typing import Sequence, Union
import time
from alembic import op
import sqlalchemy as sa


revision: str = "0001_phase2_foundation"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


DEFAULT_ORG_ID = "org-default"


def _has_table(inspector, name: str) -> bool:
    return name in inspector.get_table_names()


def _has_column(inspector, table: str, col: str) -> bool:
    return any(c["name"] == col for c in inspector.get_columns(table))


def _has_index(inspector, table: str, idx: str) -> bool:
    return any(i["name"] == idx for i in inspector.get_indexes(table))


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    now_ts = time.time()

    # 1. Organizations table
    if not _has_table(inspector, "organizations"):
        op.create_table(
            "organizations",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("name", sa.String(200), nullable=False),
            sa.Column("slug", sa.String(120), nullable=False, unique=True),
            sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("ix_organizations_slug", "organizations", ["slug"], unique=True)

    # Ensure default organization exists so existing records keep valid FK references
    bind.execute(
        sa.text(
            "INSERT OR IGNORE INTO organizations (id, name, slug, is_active, created_at) "
            "VALUES (:id, :name, :slug, :active, :ts)"
        )
        if bind.dialect.name == "sqlite"
        else sa.text(
            "INSERT INTO organizations (id, name, slug, is_active, created_at) "
            "VALUES (:id, :name, :slug, :active, :ts) ON CONFLICT (id) DO NOTHING"
        ),
        {
            "id": DEFAULT_ORG_ID,
            "name": "CYBERSEV Default Organization",
            "slug": "default",
            "active": True,
            "ts": now_ts,
        },
    )

    # 2. Users table
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "users"):
        op.create_table(
            "users",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("email", sa.String(255), nullable=False, unique=True),
            sa.Column("full_name", sa.String(200), nullable=False),
            sa.Column("password_hash", sa.String(255), nullable=False),
            sa.Column("role", sa.String(32), nullable=False, server_default="VIEWER"),
            sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("ix_users_org_id", "users", ["org_id"])
        op.create_index("ix_users_email", "users", ["email"], unique=True)

    # 3. Vulnerabilities table (create if fresh DB, else alter)
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "vulnerabilities"):
        op.create_table(
            "vulnerabilities",
            sa.Column("cve_id", sa.String(50), primary_key=True),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("vendor", sa.String(100)),
            sa.Column("product", sa.String(100)),
            sa.Column("cvss_score", sa.Float(), nullable=True),
            sa.Column("cvss_severity", sa.String(20), nullable=True),
            sa.Column("cwe_id", sa.String(50), nullable=True),
            sa.Column("cwe_ids_json", sa.Text(), nullable=True),
            sa.Column("affected_cpes_json", sa.Text(), nullable=True),
            sa.Column("published_date", sa.String(50), nullable=True),
            sa.Column("nvd_modified_date", sa.String(50), nullable=True),
            sa.Column("source", sa.String(50), server_default="SEED"),
            sa.Column("status", sa.String(32), server_default="FETCHED"),
            sa.Column("last_updated_at", sa.Float(), nullable=True),
            sa.Column("cache_expires_at", sa.Float(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=True),
        )
    else:
        with op.batch_alter_table("vulnerabilities") as batch_op:
            for col_name, col_type in [
                ("cwe_ids_json", sa.Text()),
                ("affected_cpes_json", sa.Text()),
                ("nvd_modified_date", sa.String(50)),
                ("source", sa.String(50)),
                ("status", sa.String(32)),
                ("last_updated_at", sa.Float()),
                ("cache_expires_at", sa.Float()),
            ]:
                if not _has_column(inspector, "vulnerabilities", col_name):
                    batch_op.add_column(sa.Column(col_name, col_type, nullable=True))
        bind.execute(sa.text("UPDATE vulnerabilities SET source = COALESCE(source, 'SEED'), status = COALESCE(status, 'FETCHED')"))

    # 4. Threat Intel table
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "threat_intel"):
        op.create_table(
            "threat_intel",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("cve_id", sa.String(50), sa.ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"), nullable=False, unique=True),
            sa.Column("epss_score", sa.Float(), server_default=sa.text("0.01")),
            sa.Column("epss_percentile", sa.Float(), nullable=True),
            sa.Column("is_kev", sa.Boolean(), server_default=sa.false()),
            sa.Column("kev_date_added", sa.String(50), nullable=True),
            sa.Column("kev_due_date", sa.String(50), nullable=True),
            sa.Column("ransomware_use", sa.String(50), server_default="Unknown"),
            sa.Column("source", sa.String(50), server_default="FIRST_EPSS_LIVE"),
            sa.Column("status", sa.String(32), server_default="SUCCESS"),
            sa.Column("fetched_at", sa.String(50), nullable=True),
            sa.Column("last_checked_at", sa.Float(), nullable=True),
            sa.Column("stale_after_ts", sa.Float(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=True),
        )
        op.create_index("ix_threat_intel_cve_id", "threat_intel", ["cve_id"], unique=True)
    else:
        # Remove any duplicate threat_intel rows keeping the latest id before adding unique index
        bind.execute(
            sa.text(
                "DELETE FROM threat_intel WHERE id NOT IN (SELECT MAX(id) FROM threat_intel GROUP BY cve_id)"
            )
        )
        with op.batch_alter_table("threat_intel") as batch_op:
            for col_name, col_type in [
                ("status", sa.String(32)),
                ("last_checked_at", sa.Float()),
                ("stale_after_ts", sa.Float()),
            ]:
                if not _has_column(inspector, "threat_intel", col_name):
                    batch_op.add_column(sa.Column(col_name, col_type, nullable=True))
        if not _has_index(inspector, "threat_intel", "uq_threat_intel_cve_id"):
            op.create_index("uq_threat_intel_cve_id", "threat_intel", ["cve_id"], unique=True)

    # 5. Assets table
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "assets"):
        op.create_table(
            "assets",
            sa.Column("asset_id", sa.String(100), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, server_default=DEFAULT_ORG_ID),
            sa.Column("asset_name", sa.String(200), nullable=False),
            sa.Column("asset_type", sa.String(50)),
            sa.Column("environment", sa.String(50)),
            sa.Column("criticality", sa.Float()),
            sa.Column("internet_facing", sa.Boolean()),
            sa.Column("contains_sensitive_data", sa.Boolean()),
            sa.Column("business_criticality", sa.String(20)),
            sa.Column("affected_software", sa.String(255)),
            sa.Column("owner_team", sa.String(100)),
            sa.Column("patch_available", sa.Boolean()),
            sa.Column("operating_environment", sa.String(150)),
            sa.Column("is_demo", sa.Boolean()),
            sa.Column("created_at", sa.Float()),
        )
        op.create_index("ix_assets_org_id", "assets", ["org_id"])
    else:
        if not _has_column(inspector, "assets", "org_id"):
            with op.batch_alter_table("assets") as batch_op:
                batch_op.add_column(sa.Column("org_id", sa.String(64), nullable=False, server_default=DEFAULT_ORG_ID))
            bind.execute(sa.text("UPDATE assets SET org_id = :org_id WHERE org_id IS NULL OR org_id = ''"), {"org_id": DEFAULT_ORG_ID})
            if not _has_index(inspector, "assets", "ix_assets_org_id"):
                op.create_index("ix_assets_org_id", "assets", ["org_id"])

    # 6. VulnerabilityAssetMapping table
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "vulnerability_asset_mapping"):
        op.create_table(
            "vulnerability_asset_mapping",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, server_default=DEFAULT_ORG_ID),
            sa.Column("cve_id", sa.String(50), sa.ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"), nullable=False),
            sa.Column("asset_id", sa.String(100), sa.ForeignKey("assets.asset_id", ondelete="CASCADE"), nullable=False),
            sa.Column("status", sa.String(50), server_default="OPEN"),
            sa.Column("assigned_to_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("due_date", sa.String(50), nullable=True),
            sa.Column("risk_accepted_reason", sa.Text(), nullable=True),
            sa.Column("updated_at", sa.Float(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=True),
            sa.UniqueConstraint("org_id", "cve_id", "asset_id", name="uq_org_cve_asset"),
        )
        op.create_index("ix_vam_org_id", "vulnerability_asset_mapping", ["org_id"])
        op.create_index("idx_org_status", "vulnerability_asset_mapping", ["org_id", "status"])
    else:
        with op.batch_alter_table("vulnerability_asset_mapping") as batch_op:
            if not _has_column(inspector, "vulnerability_asset_mapping", "org_id"):
                batch_op.add_column(sa.Column("org_id", sa.String(64), nullable=False, server_default=DEFAULT_ORG_ID))
            if not _has_column(inspector, "vulnerability_asset_mapping", "assigned_to_user_id"):
                batch_op.add_column(sa.Column("assigned_to_user_id", sa.String(64), nullable=True))
            if not _has_column(inspector, "vulnerability_asset_mapping", "due_date"):
                batch_op.add_column(sa.Column("due_date", sa.String(50), nullable=True))
            if not _has_column(inspector, "vulnerability_asset_mapping", "risk_accepted_reason"):
                batch_op.add_column(sa.Column("risk_accepted_reason", sa.Text(), nullable=True))
            if not _has_column(inspector, "vulnerability_asset_mapping", "updated_at"):
                batch_op.add_column(sa.Column("updated_at", sa.Float(), nullable=True))
        bind.execute(sa.text("UPDATE vulnerability_asset_mapping SET org_id = :org_id WHERE org_id IS NULL OR org_id = ''"), {"org_id": DEFAULT_ORG_ID})
        if not _has_index(inspector, "vulnerability_asset_mapping", "ix_vam_org_id"):
            op.create_index("ix_vam_org_id", "vulnerability_asset_mapping", ["org_id"])
        if not _has_index(inspector, "vulnerability_asset_mapping", "idx_org_status"):
            op.create_index("idx_org_status", "vulnerability_asset_mapping", ["org_id", "status"])

    # 7. RiskEvaluationRecord table
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "risk_evaluations"):
        op.create_table(
            "risk_evaluations",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, server_default=DEFAULT_ORG_ID),
            sa.Column("cve_id", sa.String(50), nullable=False),
            sa.Column("asset_id", sa.String(100), nullable=True),
            sa.Column("predicted_severity", sa.String(20), nullable=False),
            sa.Column("confidence", sa.Float(), nullable=False),
            sa.Column("risk_score", sa.Float(), nullable=False),
            sa.Column("risk_band", sa.String(20), nullable=False),
            sa.Column("priority", sa.String(20), nullable=False),
            sa.Column("urgency", sa.String(20), server_default="Medium"),
            sa.Column("sla_days", sa.Integer(), server_default=sa.text("30")),
            sa.Column("composite_priority_score", sa.Float(), server_default=sa.text("0.0")),
            sa.Column("delayed_impact_statement", sa.Text(), nullable=True),
            sa.Column("recommendations_json", sa.Text(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=True),
        )
        op.create_index("idx_risk_org_cve", "risk_evaluations", ["org_id", "cve_id"])
    else:
        if not _has_column(inspector, "risk_evaluations", "org_id"):
            with op.batch_alter_table("risk_evaluations") as batch_op:
                batch_op.add_column(sa.Column("org_id", sa.String(64), nullable=False, server_default=DEFAULT_ORG_ID))
            bind.execute(sa.text("UPDATE risk_evaluations SET org_id = :org_id WHERE org_id IS NULL OR org_id = ''"), {"org_id": DEFAULT_ORG_ID})
        if not _has_index(inspector, "risk_evaluations", "idx_risk_org_cve"):
            op.create_index("idx_risk_org_cve", "risk_evaluations", ["org_id", "cve_id"])

    # 8. AuditLogRecord table
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "audit_logs"):
        op.create_table(
            "audit_logs",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True),
            sa.Column("user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("action", sa.String(80), nullable=True),
            sa.Column("resource_type", sa.String(64), nullable=True),
            sa.Column("resource_id", sa.String(128), nullable=True),
            sa.Column("metadata_json", sa.Text(), nullable=True),
            sa.Column("ip_address", sa.String(64), nullable=True),
            sa.Column("event_type", sa.String(50), nullable=False),
            sa.Column("cve_id", sa.String(50), nullable=True),
            sa.Column("asset_id", sa.String(100), nullable=True),
            sa.Column("details_json", sa.Text(), nullable=True),
            sa.Column("timestamp", sa.Float(), nullable=True),
        )
        op.create_index("ix_audit_logs_org_id", "audit_logs", ["org_id"])
        op.create_index("ix_audit_logs_action", "audit_logs", ["action"])
        op.create_index("ix_audit_logs_timestamp", "audit_logs", ["timestamp"])
    else:
        with op.batch_alter_table("audit_logs") as batch_op:
            for col_name, col_type in [
                ("org_id", sa.String(64)),
                ("user_id", sa.String(64)),
                ("action", sa.String(80)),
                ("resource_type", sa.String(64)),
                ("resource_id", sa.String(128)),
                ("metadata_json", sa.Text()),
                ("ip_address", sa.String(64)),
            ]:
                if not _has_column(inspector, "audit_logs", col_name):
                    batch_op.add_column(sa.Column(col_name, col_type, nullable=True))
        if not _has_index(inspector, "audit_logs", "ix_audit_logs_org_id"):
            op.create_index("ix_audit_logs_org_id", "audit_logs", ["org_id"])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if _has_table(inspector, "audit_logs"):
        for idx in ["ix_audit_logs_org_id", "ix_audit_logs_action"]:
            if _has_index(inspector, "audit_logs", idx):
                op.drop_index(idx, table_name="audit_logs")
        with op.batch_alter_table("audit_logs") as batch_op:
            for col in ["org_id", "user_id", "action", "resource_type", "resource_id", "metadata_json", "ip_address"]:
                if _has_column(inspector, "audit_logs", col):
                    batch_op.drop_column(col)

    if _has_table(inspector, "risk_evaluations"):
        if _has_index(inspector, "risk_evaluations", "idx_risk_org_cve"):
            op.drop_index("idx_risk_org_cve", table_name="risk_evaluations")
        if _has_column(inspector, "risk_evaluations", "org_id"):
            with op.batch_alter_table("risk_evaluations") as batch_op:
                batch_op.drop_column("org_id")

    if _has_table(inspector, "vulnerability_asset_mapping"):
        for idx in ["idx_org_status", "ix_vam_org_id"]:
            if _has_index(inspector, "vulnerability_asset_mapping", idx):
                op.drop_index(idx, table_name="vulnerability_asset_mapping")
        with op.batch_alter_table("vulnerability_asset_mapping") as batch_op:
            for col in ["org_id", "assigned_to_user_id", "due_date", "risk_accepted_reason", "updated_at"]:
                if _has_column(inspector, "vulnerability_asset_mapping", col):
                    batch_op.drop_column(col)

    if _has_table(inspector, "assets"):
        if _has_index(inspector, "assets", "ix_assets_org_id"):
            op.drop_index("ix_assets_org_id", table_name="assets")
        if _has_column(inspector, "assets", "org_id"):
            with op.batch_alter_table("assets") as batch_op:
                batch_op.drop_column("org_id")

    if _has_table(inspector, "threat_intel"):
        if _has_index(inspector, "threat_intel", "uq_threat_intel_cve_id"):
            op.drop_index("uq_threat_intel_cve_id", table_name="threat_intel")
        with op.batch_alter_table("threat_intel") as batch_op:
            for col in ["status", "last_checked_at", "stale_after_ts"]:
                if _has_column(inspector, "threat_intel", col):
                    batch_op.drop_column(col)

    if _has_table(inspector, "vulnerabilities"):
        with op.batch_alter_table("vulnerabilities") as batch_op:
            for col in ["cwe_ids_json", "affected_cpes_json", "nvd_modified_date", "source", "status", "last_updated_at", "cache_expires_at"]:
                if _has_column(inspector, "vulnerabilities", col):
                    batch_op.drop_column(col)

    if _has_table(inspector, "users"):
        op.drop_table("users")
    if _has_table(inspector, "organizations"):
        op.drop_table("organizations")
