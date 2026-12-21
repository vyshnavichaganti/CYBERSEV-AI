"""Phase 3: enterprise asset attributes, ingestion jobs, SBOMs, SBOM components, and normalized findings.

Revision ID: 0002_phase3_assets_ingestion
Revises: 0001_phase2_foundation
Create Date: 2026-12-09
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = "0002_phase3_assets_ingestion"
down_revision: Union[str, Sequence[str], None] = "0001_phase2_foundation"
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

    # 1. Expand assets table non-destructively
    if _has_table(inspector, "assets"):
        new_cols = [
            ("hostname", sa.String(255), True, None),
            ("ip_address", sa.String(64), True, None),
            ("operating_system", sa.String(150), True, None),
            ("owner", sa.String(150), True, None),
            ("business_unit", sa.String(150), True, None),
            ("location", sa.String(150), True, None),
            ("description", sa.Text(), True, None),
            ("tags_json", sa.Text(), True, None),
            ("status", sa.String(32), False, "ACTIVE"),
            ("updated_at", sa.Float(), True, None),
            ("last_discovered_at", sa.Float(), True, None),
        ]
        with op.batch_alter_table("assets") as batch_op:
            for col_name, col_type, nullable, default_val in new_cols:
                if not _has_column(inspector, "assets", col_name):
                    kwargs = {"nullable": nullable}
                    if default_val is not None:
                        kwargs["server_default"] = default_val
                    batch_op.add_column(sa.Column(col_name, col_type, **kwargs))

        bind.execute(
            sa.text(
                "UPDATE assets SET status = COALESCE(status, 'ACTIVE'), "
                "updated_at = COALESCE(updated_at, created_at), "
                "operating_system = COALESCE(operating_system, operating_environment)"
            )
        )
        inspector = sa.inspect(bind)
        for idx_name, cols in [
            ("ix_assets_hostname", ["hostname"]),
            ("ix_assets_environment", ["environment"]),
            ("ix_assets_business_criticality", ["business_criticality"]),
            ("ix_assets_status", ["status"]),
            ("idx_assets_org_status", ["org_id", "status"]),
        ]:
            if not _has_index(inspector, "assets", idx_name):
                op.create_index(idx_name, "assets", cols)

    # 2. Create ingestion_jobs table
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "ingestion_jobs"):
        op.create_table(
            "ingestion_jobs",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("asset_id", sa.String(100), sa.ForeignKey("assets.asset_id", ondelete="SET NULL"), nullable=True),
            sa.Column("uploaded_by_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("ingestion_type", sa.String(32), nullable=False),
            sa.Column("source_name", sa.String(64), nullable=False),
            sa.Column("filename", sa.String(255), nullable=False),
            sa.Column("file_hash", sa.String(64), nullable=False),
            sa.Column("file_size_bytes", sa.Integer(), nullable=False),
            sa.Column("stored_path", sa.String(512), nullable=True),
            sa.Column("scan_timestamp", sa.String(64), nullable=True),
            sa.Column("upload_timestamp", sa.Float(), nullable=False),
            sa.Column("processing_status", sa.String(32), nullable=False, server_default="Uploaded"),
            sa.Column("total_records", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("accepted_records", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("rejected_records", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("duplicate_records", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("unresolved_records", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("error_summary", sa.Text(), nullable=True),
            sa.Column("errors_json", sa.Text(), nullable=True),
            sa.Column("metadata_json", sa.Text(), nullable=True),
            sa.Column("processing_duration_ms", sa.Float(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
            sa.Column("updated_at", sa.Float(), nullable=False),
        )
        op.create_index("ix_ingestion_jobs_org_id", "ingestion_jobs", ["org_id"])
        op.create_index("ix_ingestion_jobs_asset_id", "ingestion_jobs", ["asset_id"])
        op.create_index("ix_ingestion_jobs_file_hash", "ingestion_jobs", ["file_hash"])
        op.create_index("idx_ingestion_org_status", "ingestion_jobs", ["org_id", "processing_status"])

    # 3. Create sbom_documents and sbom_components
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "sbom_documents"):
        op.create_table(
            "sbom_documents",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("asset_id", sa.String(100), sa.ForeignKey("assets.asset_id", ondelete="SET NULL"), nullable=True),
            sa.Column("ingestion_job_id", sa.String(64), sa.ForeignKey("ingestion_jobs.id", ondelete="CASCADE"), nullable=False),
            sa.Column("sbom_format", sa.String(32), nullable=False),
            sa.Column("spec_version", sa.String(32), nullable=True),
            sa.Column("document_name", sa.String(255), nullable=True),
            sa.Column("component_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("vulnerable_component_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("unresolved_component_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("metadata_json", sa.Text(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("ix_sbom_documents_org_id", "sbom_documents", ["org_id"])
        op.create_index("ix_sbom_documents_asset_id", "sbom_documents", ["asset_id"])
        op.create_index("ix_sbom_documents_ingestion_job_id", "sbom_documents", ["ingestion_job_id"])

    inspector = sa.inspect(bind)
    if not _has_table(inspector, "sbom_components"):
        op.create_table(
            "sbom_components",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("sbom_id", sa.String(64), sa.ForeignKey("sbom_documents.id", ondelete="CASCADE"), nullable=False),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("asset_id", sa.String(100), sa.ForeignKey("assets.asset_id", ondelete="SET NULL"), nullable=True),
            sa.Column("name", sa.String(255), nullable=False),
            sa.Column("version", sa.String(128), nullable=True),
            sa.Column("purl", sa.String(512), nullable=True),
            sa.Column("cpe", sa.String(512), nullable=True),
            sa.Column("ecosystem", sa.String(64), nullable=True),
            sa.Column("supplier", sa.String(255), nullable=True),
            sa.Column("license", sa.String(255), nullable=True),
            sa.Column("dependencies_json", sa.Text(), nullable=True),
            sa.Column("match_status", sa.String(32), nullable=False, server_default="UNRESOLVED"),
            sa.Column("match_method", sa.String(64), nullable=True),
            sa.Column("match_confidence", sa.Float(), nullable=True, server_default=sa.text("0.0")),
            sa.Column("resolution_reason", sa.Text(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
        )
        op.create_index("ix_sbom_components_sbom_id", "sbom_components", ["sbom_id"])
        op.create_index("ix_sbom_components_org_id", "sbom_components", ["org_id"])
        op.create_index("ix_sbom_components_name", "sbom_components", ["name"])
        op.create_index("ix_sbom_components_match_status", "sbom_components", ["match_status"])

    # 4. Create normalized findings table
    inspector = sa.inspect(bind)
    if not _has_table(inspector, "findings"):
        op.create_table(
            "findings",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("asset_id", sa.String(100), sa.ForeignKey("assets.asset_id", ondelete="SET NULL"), nullable=True),
            sa.Column("cve_id", sa.String(50), nullable=True),
            sa.Column("package_name", sa.String(255), nullable=False),
            sa.Column("package_ecosystem", sa.String(64), nullable=True),
            sa.Column("installed_version", sa.String(128), nullable=True),
            sa.Column("fixed_version", sa.String(128), nullable=True),
            sa.Column("purl", sa.String(512), nullable=True),
            sa.Column("cpe", sa.String(512), nullable=True),
            sa.Column("scanner_source", sa.String(64), nullable=False),
            sa.Column("sources_json", sa.Text(), nullable=True),
            sa.Column("scanner_severity", sa.String(32), nullable=True),
            sa.Column("title", sa.String(512), nullable=True),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("cvss_score", sa.Float(), nullable=True),
            sa.Column("cvss_severity", sa.String(32), nullable=True),
            sa.Column("cvss_vector", sa.String(128), nullable=True),
            sa.Column("cwe_ids_json", sa.Text(), nullable=True),
            sa.Column("epss_score", sa.Float(), nullable=True),
            sa.Column("epss_percentile", sa.Float(), nullable=True),
            sa.Column("is_kev", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("ml_predicted_severity", sa.String(32), nullable=True),
            sa.Column("ml_confidence", sa.Float(), nullable=True),
            sa.Column("ml_eligibility", sa.String(64), nullable=True),
            sa.Column("contextual_risk_score", sa.Float(), nullable=True),
            sa.Column("contextual_risk_band", sa.String(32), nullable=True),
            sa.Column("remediation_priority", sa.String(32), nullable=True),
            sa.Column("remediation_urgency", sa.String(32), nullable=True),
            sa.Column("sla_days", sa.Integer(), nullable=True),
            sa.Column("explanation_json", sa.Text(), nullable=True),
            sa.Column("recommendation_json", sa.Text(), nullable=True),
            sa.Column("provenance_json", sa.Text(), nullable=True),
            sa.Column("source_references_json", sa.Text(), nullable=True),
            sa.Column("correlation_key", sa.String(128), nullable=False),
            sa.Column("correlation_confidence", sa.Float(), nullable=True, server_default=sa.text("1.0")),
            sa.Column("correlation_method", sa.String(64), nullable=True),
            sa.Column("status", sa.String(32), nullable=False, server_default="OPEN"),
            sa.Column("scan_id", sa.String(64), sa.ForeignKey("ingestion_jobs.id", ondelete="SET NULL"), nullable=True),
            sa.Column("first_seen_at", sa.Float(), nullable=False),
            sa.Column("last_seen_at", sa.Float(), nullable=False),
            sa.Column("created_at", sa.Float(), nullable=False),
            sa.Column("updated_at", sa.Float(), nullable=False),
            sa.UniqueConstraint("org_id", "correlation_key", name="uq_findings_org_corr_key"),
        )
        op.create_index("ix_findings_org_id", "findings", ["org_id"])
        op.create_index("ix_findings_asset_id", "findings", ["asset_id"])
        op.create_index("ix_findings_cve_id", "findings", ["cve_id"])
        op.create_index("ix_findings_package_name", "findings", ["package_name"])
        op.create_index("ix_findings_correlation_key", "findings", ["correlation_key"])
        op.create_index("idx_findings_org_cve", "findings", ["org_id", "cve_id"])
        op.create_index("idx_findings_org_asset_status", "findings", ["org_id", "asset_id", "status"])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if _has_table(inspector, "findings"):
        op.drop_table("findings")
    if _has_table(inspector, "sbom_components"):
        op.drop_table("sbom_components")
    if _has_table(inspector, "sbom_documents"):
        op.drop_table("sbom_documents")
    if _has_table(inspector, "ingestion_jobs"):
        op.drop_table("ingestion_jobs")

    if _has_table(inspector, "assets"):
        for idx in [
            "ix_assets_hostname",
            "ix_assets_environment",
            "ix_assets_business_criticality",
            "ix_assets_status",
            "idx_assets_org_status",
        ]:
            if _has_index(inspector, "assets", idx):
                op.drop_index(idx, table_name="assets")
        with op.batch_alter_table("assets") as batch_op:
            for col in [
                "hostname",
                "ip_address",
                "operating_system",
                "owner",
                "business_unit",
                "location",
                "description",
                "tags_json",
                "status",
                "updated_at",
                "last_discovered_at",
            ]:
                if _has_column(inspector, "assets", col):
                    batch_op.drop_column(col)
