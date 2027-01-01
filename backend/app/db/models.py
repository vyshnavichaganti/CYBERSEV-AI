import time
import uuid
from typing import Optional
from sqlalchemy import (
    Column,
    String,
    Float,
    Boolean,
    Integer,
    Text,
    ForeignKey,
    ForeignKeyConstraint,
    PrimaryKeyConstraint,
    Index,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import relationship
from backend.app.db.session import Base


class OrganizationRecord(Base):
    __tablename__ = "organizations"

    id = Column(String(64), primary_key=True, default=lambda: f"org-{uuid.uuid4().hex[:12]}")
    name = Column(String(200), nullable=False)
    slug = Column(String(120), unique=True, nullable=False, index=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(Float, default=time.time, nullable=False)

    users = relationship("UserRecord", back_populates="organization", cascade="all, delete-orphan")
    assets = relationship("AssetRecord", back_populates="organization", overlaps="findings,ingestion_jobs,sbom_documents,vulnerability_mappings")
    findings_mappings = relationship("VulnerabilityAssetMapping", back_populates="organization", overlaps="vulnerability_mappings")
    findings = relationship("FindingRecord", back_populates="organization", overlaps="findings")
    ingestion_jobs = relationship("IngestionJobRecord", back_populates="organization", overlaps="ingestion_jobs")
    sbom_documents = relationship("SBOMDocumentRecord", back_populates="organization", overlaps="sbom_documents")
    risk_evaluations = relationship("RiskEvaluationRecord", back_populates="organization")
    audit_logs = relationship("AuditLogRecord", back_populates="organization")


class UserRecord(Base):
    __tablename__ = "users"

    id = Column(String(64), primary_key=True, default=lambda: f"usr-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    full_name = Column(String(200), nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="VIEWER")  # ADMIN, SECURITY_ANALYST, VIEWER
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(Float, default=time.time, nullable=False)

    organization = relationship("OrganizationRecord", back_populates="users")
    assigned_findings = relationship(
        "VulnerabilityAssetMapping",
        back_populates="assignee",
        foreign_keys="VulnerabilityAssetMapping.assigned_to_user_id",
    )


class VulnerabilityRecord(Base):
    __tablename__ = "vulnerabilities"

    cve_id = Column(String(50), primary_key=True, index=True)
    description = Column(Text, nullable=False)
    vendor = Column(String(100), default="unknown")
    product = Column(String(100), default="unknown")
    cvss_score = Column(Float, nullable=True)
    cvss_severity = Column(String(20), nullable=True)
    cwe_id = Column(String(50), nullable=True)
    cwe_ids_json = Column(Text, nullable=True)
    affected_cpes_json = Column(Text, nullable=True)
    published_date = Column(String(50), nullable=True)
    nvd_modified_date = Column(String(50), nullable=True)
    source = Column(String(50), default="SEED")
    status = Column(String(32), default="FETCHED")  # FETCHED, NOT_FOUND, UNAVAILABLE
    last_updated_at = Column(Float, nullable=True)
    cache_expires_at = Column(Float, nullable=True)
    created_at = Column(Float, default=time.time)

    threat_intel = relationship("ThreatIntelRecord", back_populates="vulnerability", uselist=False)
    asset_mappings = relationship("VulnerabilityAssetMapping", back_populates="vulnerability")

    @property
    def authoritative_cvss_severity(self) -> Optional[str]:
        """Returns published NVD CVSS severity when available without aliasing it as ML output."""
        return self.cvss_severity


class ThreatIntelRecord(Base):
    __tablename__ = "threat_intel"

    id = Column(Integer, primary_key=True, autoincrement=True)
    cve_id = Column(String(50), ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"), unique=True, index=True, nullable=False)
    epss_score = Column(Float, nullable=True, default=None)
    epss_percentile = Column(Float, nullable=True)
    is_kev = Column(Boolean, default=False)
    kev_date_added = Column(String(50), nullable=True)
    kev_due_date = Column(String(50), nullable=True)
    ransomware_use = Column(String(50), default="Unknown")
    source = Column(String(50), default="FIRST_EPSS_LIVE")
    status = Column(String(32), default="SUCCESS")
    fetched_at = Column(String(50), nullable=True)
    last_checked_at = Column(Float, nullable=True)
    stale_after_ts = Column(Float, nullable=True)
    created_at = Column(Float, default=time.time)

    vulnerability = relationship("VulnerabilityRecord", back_populates="threat_intel")


class AssetRecord(Base):
    __tablename__ = "assets"

    asset_id = Column(String(100), nullable=False, index=True)
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, default="org-default", index=True)
    asset_name = Column(String(200), nullable=False)
    asset_type = Column(String(50), default="Server")
    hostname = Column(String(255), nullable=True, index=True)
    ip_address = Column(String(64), nullable=True)
    operating_system = Column(String(150), nullable=True)
    environment = Column(String(50), default="Production", index=True)
    criticality = Column(Float, default=0.50)
    internet_facing = Column(Boolean, default=False)
    contains_sensitive_data = Column(Boolean, default=False)
    business_criticality = Column(String(20), default="Medium", index=True)
    affected_software = Column(String(500), default="unknown")
    owner = Column(String(150), nullable=True)
    owner_team = Column(String(100), default="SecOps")
    business_unit = Column(String(150), nullable=True)
    location = Column(String(150), nullable=True)
    description = Column(Text, nullable=True)
    tags_json = Column(Text, nullable=True)
    patch_available = Column(Boolean, default=True)
    operating_environment = Column(String(150), default="Linux")
    status = Column(String(32), default="ACTIVE", nullable=False, index=True)  # ACTIVE, ARCHIVED
    is_demo = Column(Boolean, default=False)
    created_at = Column(Float, default=time.time)
    updated_at = Column(Float, default=time.time, onupdate=time.time)
    last_discovered_at = Column(Float, nullable=True)

    organization = relationship("OrganizationRecord", back_populates="assets", overlaps="findings,ingestion_jobs,sbom_documents,vulnerability_mappings")
    vulnerability_mappings = relationship(
        "VulnerabilityAssetMapping",
        back_populates="asset",
        overlaps="findings_mappings,organization",
    )
    findings = relationship(
        "FindingRecord",
        back_populates="asset",
        overlaps="findings,organization",
    )
    ingestion_jobs = relationship(
        "IngestionJobRecord",
        back_populates="asset",
        overlaps="ingestion_jobs,organization",
    )
    sbom_documents = relationship(
        "SBOMDocumentRecord",
        back_populates="asset",
        overlaps="organization,sbom_documents",
    )

    __table_args__ = (
        PrimaryKeyConstraint("org_id", "asset_id", name="pk_assets_org_asset"),
        Index("idx_assets_org_status", "org_id", "status"),
        Index(
            "uq_assets_org_active_name",
            "org_id",
            "asset_name",
            unique=True,
            sqlite_where=text("status != 'ARCHIVED'"),
            postgresql_where=text("status != 'ARCHIVED'"),
        ),
        Index(
            "uq_assets_org_active_hostname",
            "org_id",
            "hostname",
            unique=True,
            sqlite_where=text("status != 'ARCHIVED' AND hostname IS NOT NULL"),
            postgresql_where=text("status != 'ARCHIVED' AND hostname IS NOT NULL"),
        ),
    )

    @property
    def is_simulated_demo_data(self) -> bool:
        return bool(self.is_demo)

    @is_simulated_demo_data.setter
    def is_simulated_demo_data(self, val: bool):
        self.is_demo = bool(val)


class VulnerabilityAssetMapping(Base):
    __tablename__ = "vulnerability_asset_mapping"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, default="org-default", index=True)
    cve_id = Column(String(50), ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"), index=True, nullable=False)
    asset_id = Column(String(100), index=True, nullable=False)
    status = Column(String(50), default="OPEN")  # OPEN, ASSIGNED, IN_PROGRESS, REMEDIATED, MITIGATED, RISK_ACCEPTED
    assigned_to_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    due_date = Column(String(50), nullable=True)
    risk_accepted_reason = Column(Text, nullable=True)
    updated_at = Column(Float, default=time.time, onupdate=time.time)
    created_at = Column(Float, default=time.time)

    organization = relationship(
        "OrganizationRecord",
        back_populates="findings_mappings",
        overlaps="asset,vulnerability_mappings",
    )
    vulnerability = relationship("VulnerabilityRecord", back_populates="asset_mappings")
    asset = relationship(
        "AssetRecord",
        back_populates="vulnerability_mappings",
        overlaps="findings_mappings,organization",
    )
    assignee = relationship("UserRecord", back_populates="assigned_findings", foreign_keys=[assigned_to_user_id])

    __table_args__ = (
        ForeignKeyConstraint(
            ["org_id", "asset_id"],
            ["assets.org_id", "assets.asset_id"],
            ondelete="CASCADE",
            name="fk_vam_org_asset",
        ),
        UniqueConstraint("org_id", "cve_id", "asset_id", name="uq_org_cve_asset"),
        Index("idx_org_status", "org_id", "status"),
    )


class IngestionJobRecord(Base):
    __tablename__ = "ingestion_jobs"

    id = Column(String(64), primary_key=True, default=lambda: f"ing-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String(100), nullable=True, index=True)
    uploaded_by_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    ingestion_type = Column(String(32), nullable=False, index=True)  # SCAN_TRIVY, SCAN_GRYPE, SBOM_CYCLONEDX, SBOM_SPDX
    source_name = Column(String(64), nullable=False)
    filename = Column(String(255), nullable=False)
    file_hash = Column(String(64), nullable=False, index=True)
    file_size_bytes = Column(Integer, nullable=False)
    stored_path = Column(String(512), nullable=True)
    scan_timestamp = Column(String(64), nullable=True)
    upload_timestamp = Column(Float, default=time.time, nullable=False)
    processing_status = Column(String(32), default="Uploaded", nullable=False, index=True)
    total_records = Column(Integer, default=0, nullable=False)
    accepted_records = Column(Integer, default=0, nullable=False)
    rejected_records = Column(Integer, default=0, nullable=False)
    duplicate_records = Column(Integer, default=0, nullable=False)
    unresolved_records = Column(Integer, default=0, nullable=False)
    error_summary = Column(Text, nullable=True)
    errors_json = Column(Text, nullable=True)
    metadata_json = Column(Text, nullable=True)
    processing_duration_ms = Column(Float, nullable=True)
    created_at = Column(Float, default=time.time, nullable=False)
    updated_at = Column(Float, default=time.time, onupdate=time.time, nullable=False)

    organization = relationship(
        "OrganizationRecord",
        back_populates="ingestion_jobs",
        overlaps="asset,ingestion_jobs",
    )
    asset = relationship(
        "AssetRecord",
        back_populates="ingestion_jobs",
        overlaps="ingestion_jobs,organization",
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["org_id", "asset_id"],
            ["assets.org_id", "assets.asset_id"],
            ondelete="NO ACTION",
            deferrable=True,
            initially="DEFERRED",
            name="fk_ing_jobs_org_asset",
        ),
        Index("idx_ingestion_org_status", "org_id", "processing_status"),
    )


class SBOMDocumentRecord(Base):
    __tablename__ = "sbom_documents"

    id = Column(String(64), primary_key=True, default=lambda: f"sbom-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String(100), nullable=True, index=True)
    ingestion_job_id = Column(String(64), ForeignKey("ingestion_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    sbom_format = Column(String(32), nullable=False)  # CycloneDX, SPDX
    spec_version = Column(String(32), nullable=True)
    document_name = Column(String(255), nullable=True)
    file_hash = Column(String(64), nullable=True, index=True)
    content_fingerprint = Column(String(64), nullable=True, index=True)
    component_count = Column(Integer, default=0, nullable=False)
    vulnerable_component_count = Column(Integer, default=0, nullable=False)
    unresolved_component_count = Column(Integer, default=0, nullable=False)
    metadata_json = Column(Text, nullable=True)
    created_at = Column(Float, default=time.time, nullable=False)

    organization = relationship(
        "OrganizationRecord",
        back_populates="sbom_documents",
        overlaps="asset,sbom_documents",
    )
    asset = relationship(
        "AssetRecord",
        back_populates="sbom_documents",
        overlaps="organization,sbom_documents",
    )
    components = relationship("SBOMComponentRecord", back_populates="sbom_document", cascade="all, delete-orphan")

    __table_args__ = (
        ForeignKeyConstraint(
            ["org_id", "asset_id"],
            ["assets.org_id", "assets.asset_id"],
            ondelete="NO ACTION",
            deferrable=True,
            initially="DEFERRED",
            name="fk_sbom_docs_org_asset",
        ),
    )


class SBOMComponentRecord(Base):
    __tablename__ = "sbom_components"

    id = Column(String(64), primary_key=True, default=lambda: f"comp-{uuid.uuid4().hex[:12]}")
    sbom_id = Column(String(64), ForeignKey("sbom_documents.id", ondelete="CASCADE"), nullable=False, index=True)
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String(100), nullable=True, index=True)
    name = Column(String(255), nullable=False, index=True)
    version = Column(String(128), nullable=True)
    purl = Column(String(512), nullable=True, index=True)
    cpe = Column(String(512), nullable=True, index=True)
    ecosystem = Column(String(64), nullable=True)
    supplier = Column(String(255), nullable=True)
    license = Column(String(255), nullable=True)
    dependencies_json = Column(Text, nullable=True)
    match_status = Column(String(32), default="UNRESOLVED", nullable=False, index=True)  # MATCHED_VULNERABLE, MATCHED_CLEAN, UNRESOLVED
    match_method = Column(String(64), nullable=True)
    match_confidence = Column(Float, default=0.0)
    resolution_reason = Column(Text, nullable=True)
    component_key = Column(String(128), nullable=True, index=True)
    created_at = Column(Float, default=time.time, nullable=False)

    sbom_document = relationship("SBOMDocumentRecord", back_populates="components")

    __table_args__ = (
        ForeignKeyConstraint(
            ["org_id", "asset_id"],
            ["assets.org_id", "assets.asset_id"],
            ondelete="NO ACTION",
            deferrable=True,
            initially="DEFERRED",
            name="fk_sbom_comps_org_asset",
        ),
        Index("idx_sbom_comp_sbom_key", "sbom_id", "component_key"),
    )


class FindingRecord(Base):
    __tablename__ = "findings"

    id = Column(String(64), primary_key=True, default=lambda: f"fnd-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String(100), nullable=True, index=True)
    cve_id = Column(String(50), nullable=True, index=True)
    advisory_id = Column(String(128), nullable=True, index=True)
    package_name = Column(String(255), nullable=False, index=True)
    package_ecosystem = Column(String(64), nullable=True)
    installed_version = Column(String(128), nullable=True)
    fixed_version = Column(String(128), nullable=True)
    purl = Column(String(512), nullable=True)
    cpe = Column(String(512), nullable=True)
    scanner_source = Column(String(64), nullable=False, index=True)
    sources_json = Column(Text, nullable=True)
    scanner_severity = Column(String(32), nullable=True)
    title = Column(String(512), nullable=True)
    description = Column(Text, nullable=True)
    cvss_score = Column(Float, nullable=True)
    cvss_severity = Column(String(32), nullable=True)
    cvss_vector = Column(String(128), nullable=True)
    cwe_ids_json = Column(Text, nullable=True)
    epss_score = Column(Float, nullable=True)
    epss_percentile = Column(Float, nullable=True)
    is_kev = Column(Boolean, default=False, nullable=False, index=True)
    ml_predicted_severity = Column(String(32), nullable=True)
    ml_confidence = Column(Float, nullable=True)
    ml_eligibility = Column(String(64), nullable=True)
    contextual_risk_score = Column(Float, nullable=True, index=True)
    contextual_risk_band = Column(String(32), nullable=True)
    remediation_priority = Column(String(32), nullable=True, index=True)
    remediation_urgency = Column(String(32), nullable=True)
    sla_days = Column(Integer, nullable=True)
    explanation_json = Column(Text, nullable=True)
    recommendation_json = Column(Text, nullable=True)
    provenance_json = Column(Text, nullable=True)
    source_references_json = Column(Text, nullable=True)
    correlation_key = Column(String(128), nullable=False, index=True)
    correlation_confidence = Column(Float, default=1.0)
    correlation_method = Column(String(64), nullable=True)
    status = Column(String(32), default="DISCOVERED", nullable=False, index=True)
    scan_id = Column(String(64), ForeignKey("ingestion_jobs.id", ondelete="SET NULL"), nullable=True, index=True)
    assigned_to_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    owner_team = Column(String(100), nullable=True)
    remediation_priority_level = Column(String(32), nullable=True)  # CRITICAL, HIGH, MEDIUM, LOW
    remediation_instructions = Column(Text, nullable=True)
    sla_due_at = Column(Float, nullable=True, index=True)
    sla_paused_at = Column(Float, nullable=True)
    sla_accumulated_pause_seconds = Column(Float, default=0.0, nullable=False)
    sla_breached = Column(Boolean, default=False, nullable=False, index=True)
    verified_at = Column(Float, nullable=True)
    closed_at = Column(Float, nullable=True)
    version = Column(Integer, default=1, nullable=False)
    first_seen_at = Column(Float, default=time.time, nullable=False)
    last_seen_at = Column(Float, default=time.time, nullable=False)
    created_at = Column(Float, default=time.time, nullable=False)
    updated_at = Column(Float, default=time.time, onupdate=time.time, nullable=False)

    organization = relationship(
        "OrganizationRecord",
        back_populates="findings",
        overlaps="asset,findings",
    )
    asset = relationship(
        "AssetRecord",
        back_populates="findings",
        overlaps="findings,organization",
    )
    assignee = relationship("UserRecord", foreign_keys=[assigned_to_user_id])

    __table_args__ = (
        ForeignKeyConstraint(
            ["org_id", "asset_id"],
            ["assets.org_id", "assets.asset_id"],
            ondelete="NO ACTION",
            deferrable=True,
            initially="DEFERRED",
            name="fk_findings_org_asset",
        ),
        UniqueConstraint("org_id", "correlation_key", name="uq_findings_org_corr_key"),
        Index("idx_findings_org_cve", "org_id", "cve_id"),
        Index("idx_findings_org_advisory", "org_id", "advisory_id"),
        Index("idx_findings_org_asset_status", "org_id", "asset_id", "status"),
        Index("idx_findings_org_first_seen", "org_id", "first_seen_at"),
    )


class RiskEvaluationRecord(Base):
    __tablename__ = "risk_evaluations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, default="org-default", index=True)
    cve_id = Column(String(50), index=True, nullable=False)
    asset_id = Column(String(100), index=True, nullable=True)
    predicted_severity = Column(String(20), nullable=False)
    confidence = Column(Float, nullable=False)
    risk_score = Column(Float, nullable=False)
    risk_band = Column(String(20), nullable=False)
    priority = Column(String(20), nullable=False)
    urgency = Column(String(20), default="Medium")
    sla_days = Column(Integer, default=30)
    composite_priority_score = Column(Float, default=0.0)
    delayed_impact_statement = Column(Text, nullable=True)
    recommendations_json = Column(Text, nullable=True)
    created_at = Column(Float, default=time.time)

    organization = relationship("OrganizationRecord", back_populates="risk_evaluations")

    __table_args__ = (
        Index("idx_risk_org_cve", "org_id", "cve_id"),
    )


class AuditCertificateRecord(Base):
    __tablename__ = "audit_certificates"

    id = Column(String(64), primary_key=True, default=lambda: f"cert-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    evaluation_id = Column(Integer, ForeignKey("risk_evaluations.id", ondelete="CASCADE"), nullable=True, index=True)
    cve_id = Column(String(50), nullable=False, index=True)
    asset_id = Column(String(100), nullable=True)
    evaluation_fingerprint = Column(String(64), nullable=True)
    canonical_report_hash = Column(String(64), nullable=False, index=True)
    digital_signature = Column(String(256), nullable=False)
    key_id = Column(String(64), nullable=False)
    algorithm = Column(String(128), nullable=False)
    canonicalization_version = Column(String(32), nullable=False, default="rfc8785-jcs-v1")
    signed_at_timestamp = Column(Float(precision=53), nullable=False)
    is_post_quantum_signature = Column(Boolean, default=False, nullable=False)
    status = Column(String(32), default="VALID_AUDIT_CERTIFICATE", nullable=False)
    created_at = Column(Float(precision=53), default=time.time, nullable=False)

    __table_args__ = (
        UniqueConstraint("org_id", "canonical_report_hash", "evaluation_id", name="uq_audit_cert_org_hash_eval"),
        Index("idx_audit_cert_org_hash", "org_id", "canonical_report_hash"),
        Index("idx_audit_cert_org_cve", "org_id", "cve_id"),
    )


class AuditLogRecord(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = Column(String(80), nullable=True, index=True)
    resource_type = Column(String(64), nullable=True, index=True)
    resource_id = Column(String(128), nullable=True)
    metadata_json = Column(Text, nullable=True)
    ip_address = Column(String(64), nullable=True)
    event_type = Column(String(50), nullable=False)
    cve_id = Column(String(50), nullable=True)
    asset_id = Column(String(100), nullable=True)
    details_json = Column(Text, nullable=True)
    timestamp = Column(Float(precision=53), default=time.time, index=True)

    organization = relationship("OrganizationRecord", back_populates="audit_logs")


class RemediationAssignmentRecord(Base):
    __tablename__ = "remediation_assignments"

    id = Column(String(64), primary_key=True, default=lambda: f"asg-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    assignee_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    assigned_by_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    owner_team = Column(String(100), nullable=True)
    priority_level = Column(String(32), nullable=True)
    instructions = Column(Text, nullable=True)
    due_at = Column(Float, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    created_at = Column(Float, default=time.time, nullable=False)
    ended_at = Column(Float, nullable=True)

    __table_args__ = (
        Index("idx_remed_asg_org_finding", "org_id", "finding_id"),
    )


class RemediationActivityRecord(Base):
    __tablename__ = "remediation_activities"

    id = Column(String(64), primary_key=True, default=lambda: f"act-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    activity_type = Column(String(64), nullable=False, index=True)
    from_status = Column(String(32), nullable=True)
    to_status = Column(String(32), nullable=True)
    summary = Column(Text, nullable=False)
    metadata_json = Column(Text, nullable=True)
    created_at = Column(Float, default=time.time, nullable=False, index=True)

    __table_args__ = (
        Index("idx_remed_act_org_finding_ts", "org_id", "finding_id", "created_at"),
    )


class RemediationCommentRecord(Base):
    __tablename__ = "remediation_comments"

    id = Column(String(64), primary_key=True, default=lambda: f"cmt-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    author_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    body = Column(Text, nullable=False)
    is_internal = Column(Boolean, default=True, nullable=False)
    created_at = Column(Float, default=time.time, nullable=False)


class RemediationEvidenceRecord(Base):
    __tablename__ = "remediation_evidence"

    id = Column(String(64), primary_key=True, default=lambda: f"evd-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    submitted_by_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    version_number = Column(Integer, default=1, nullable=False)
    previous_evidence_id = Column(String(64), ForeignKey("remediation_evidence.id", ondelete="SET NULL"), nullable=True)
    explanation = Column(Text, nullable=False)
    remediation_notes = Column(Text, nullable=True)
    fixed_version = Column(String(128), nullable=True)
    reference_urls_json = Column(Text, nullable=True)
    attachment_filename = Column(String(255), nullable=True)
    attachment_mime = Column(String(128), nullable=True)
    attachment_size_bytes = Column(Integer, nullable=True)
    attachment_sha256 = Column(String(64), nullable=True)
    attachment_stored_path = Column(String(512), nullable=True)
    is_immutable = Column(Boolean, default=True, nullable=False)
    created_at = Column(Float, default=time.time, nullable=False)

    __table_args__ = (
        Index("idx_remed_evd_org_finding", "org_id", "finding_id"),
    )


class VerificationRecord(Base):
    __tablename__ = "verification_records"

    id = Column(String(64), primary_key=True, default=lambda: f"ver-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    verified_by_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    method = Column(String(32), nullable=False)  # SCANNER, MANUAL
    outcome = Column(String(64), nullable=False)  # VERIFIED_FIXED, STILL_VULNERABLE, INSUFFICIENT_EVIDENCE, FALSE_POSITIVE_CONFIRMED
    scan_id = Column(String(64), ForeignKey("ingestion_jobs.id", ondelete="SET NULL"), nullable=True)
    evidence_ids_json = Column(Text, nullable=True)
    note = Column(Text, nullable=False)
    automated_details_json = Column(Text, nullable=True)
    created_at = Column(Float, default=time.time, nullable=False)

    __table_args__ = (
        Index("idx_verif_org_finding", "org_id", "finding_id"),
    )


class RiskAcceptanceRequestRecord(Base):
    __tablename__ = "risk_acceptance_requests"

    id = Column(String(64), primary_key=True, default=lambda: f"rskacc-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    requested_by_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    risk_owner = Column(String(200), nullable=False)
    business_justification = Column(Text, nullable=False)
    compensating_controls = Column(Text, nullable=False)
    supporting_evidence = Column(Text, nullable=True)
    review_date = Column(Float, nullable=True)
    expires_at = Column(Float, nullable=False, index=True)
    status = Column(String(32), default="PENDING", nullable=False, index=True)  # PENDING, APPROVED, REJECTED, EXPIRED
    approver_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approval_note = Column(Text, nullable=True)
    decided_at = Column(Float, nullable=True)
    created_at = Column(Float, default=time.time, nullable=False)

    __table_args__ = (
        Index("idx_risk_acc_org_finding", "org_id", "finding_id"),
    )


class SLAPolicyRecord(Base):
    __tablename__ = "sla_policies"

    id = Column(String(64), primary_key=True, default=lambda: f"slapol-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    severity_tier = Column(String(32), nullable=False)  # CRITICAL, HIGH, MEDIUM, LOW
    target_seconds = Column(Integer, nullable=False)
    escalate_before_seconds = Column(Integer, nullable=False, default=86400)
    updated_by_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(Float, default=time.time, nullable=False)
    updated_at = Column(Float, default=time.time, onupdate=time.time, nullable=False)

    __table_args__ = (
        UniqueConstraint("org_id", "severity_tier", name="uq_sla_policy_org_sev"),
    )


class SLAHistoryRecord(Base):
    __tablename__ = "sla_history"

    id = Column(String(64), primary_key=True, default=lambda: f"slah-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type = Column(String(64), nullable=False)
    old_due_at = Column(Float, nullable=True)
    new_due_at = Column(Float, nullable=True)
    reason = Column(Text, nullable=True)
    actor_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(Float, default=time.time, nullable=False)


class NotificationRecord(Base):
    __tablename__ = "notifications"

    id = Column(String(64), primary_key=True, default=lambda: f"ntf-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    recipient_user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True)
    notification_type = Column(String(64), nullable=False, index=True)
    dedupe_key = Column(String(160), nullable=True)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    is_read = Column(Boolean, default=False, nullable=False, index=True)
    read_at = Column(Float, nullable=True)
    created_at = Column(Float, default=time.time, nullable=False, index=True)

    __table_args__ = (
        UniqueConstraint("org_id", "recipient_user_id", "dedupe_key", name="uq_notif_org_user_dedupe"),
        Index("idx_notif_org_user_read", "org_id", "recipient_user_id", "is_read"),
    )


class ReportScheduleRecord(Base):
    __tablename__ = "report_schedules"

    id = Column(String(64), primary_key=True, default=lambda: f"sched-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    name = Column(String(200), nullable=False)
    report_type = Column(String(64), nullable=False)
    export_format = Column(String(16), nullable=False, default="PDF")  # PDF, CSV, JSON
    frequency = Column(String(32), nullable=False)  # WEEKLY, MONTHLY, ON_DEMAND
    filters_json = Column(Text, nullable=True)
    is_enabled = Column(Boolean, default=True, nullable=False)
    delivery_status = Column(String(64), default="DOWNLOAD_ONLY_NO_EMAIL_PROVIDER", nullable=False)
    next_run_at = Column(Float, nullable=True)
    last_run_at = Column(Float, nullable=True)
    created_at = Column(Float, default=time.time, nullable=False)
    updated_at = Column(Float, default=time.time, onupdate=time.time, nullable=False)

    __table_args__ = (
        Index("idx_sched_org_enabled", "org_id", "is_enabled"),
    )


class GeneratedReportRecord(Base):
    __tablename__ = "generated_reports"

    id = Column(String(64), primary_key=True, default=lambda: f"rpt-{uuid.uuid4().hex[:12]}")
    org_id = Column(String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    schedule_id = Column(String(64), ForeignKey("report_schedules.id", ondelete="SET NULL"), nullable=True, index=True)
    generated_by_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    report_type = Column(String(64), nullable=False)
    export_format = Column(String(16), nullable=False)
    title = Column(String(255), nullable=False)
    filename = Column(String(255), nullable=False)
    file_hash = Column(String(64), nullable=False)
    file_size_bytes = Column(Integer, nullable=False)
    stored_path = Column(String(512), nullable=False)
    filters_json = Column(Text, nullable=True)
    summary_json = Column(Text, nullable=True)
    data_freshness_json = Column(Text, nullable=True)
    delivery_note = Column(Text, nullable=True)
    status = Column(String(32), default="COMPLETED", nullable=False)
    error_message = Column(Text, nullable=True)
    created_at = Column(Float, default=time.time, nullable=False)

    __table_args__ = (
        Index("idx_gen_reports_org_created", "org_id", "created_at"),
    )


class KEVCatalogEntryRecord(Base):
    __tablename__ = "kev_catalog_entries"

    cve_id = Column(String(50), primary_key=True)
    vendor = Column(String(200), nullable=False, default="Unknown")
    product = Column(String(200), nullable=False, default="Unknown")
    vulnerability_name = Column(String(500), nullable=False, default="")
    date_added = Column(String(50), nullable=True)
    due_date = Column(String(50), nullable=True)
    known_ransomware_campaign_use = Column(String(64), nullable=False, default="Unknown")
    required_action = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)
    updated_at = Column(Float(precision=53), default=time.time, nullable=False)


class KEVSyncStateRecord(Base):
    __tablename__ = "kev_sync_state"

    id = Column(String(64), primary_key=True, default="cisa_kev")
    catalog_title = Column(String(255), nullable=True)
    catalog_version = Column(String(64), nullable=True)
    date_released = Column(String(64), nullable=True)
    catalog_released_at = Column(String(64), nullable=True)
    last_synced_at = Column(String(64), nullable=True)
    sync_status = Column(String(64), nullable=False, default="UNINITIALIZED")
    last_sync_error = Column(String(128), nullable=True)
    record_count = Column(Integer, nullable=False, default=0)
    catalog_sha256 = Column(String(64), nullable=True)
    updated_at = Column(Float(precision=53), default=time.time, nullable=False)
