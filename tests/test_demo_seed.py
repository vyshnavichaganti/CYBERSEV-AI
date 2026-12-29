"""Isolated unit & integration tests for CYBERSEV Demo Organization seeding, idempotency, and cleanup."""
import json
import os
import tempfile
import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.core.auth import ROLE_ADMIN, hash_password
from backend.app.db.models import (
    AssetRecord,
    AuditCertificateRecord,
    AuditLogRecord,
    FindingRecord,
    GeneratedReportRecord,
    IngestionJobRecord,
    NotificationRecord,
    OrganizationRecord,
    ReportScheduleRecord,
    RiskAcceptanceRequestRecord,
    RiskEvaluationRecord,
    SBOMComponentRecord,
    SBOMDocumentRecord,
    UserRecord,
    VulnerabilityRecord,
)
from backend.app.db.session import Base
from backend.app.services import analytics_service, reporting_service, upload_security
from backend.app.services.audit_service import verify_org_audit_log_chain
from backend.app.services.demo_seed_service import (
    DEMO_ASSETS,
    DEMO_ORG_ID,
    cleanup_demo_data,
    ensure_demo_organization,
    ensure_demo_user,
    get_demo_summary,
    seed_demo_data,
)
from backend.app.services.pqc_service import PQCSubsystem


class _StubNVDClient:
    """Offline deterministic NVD lookup using real verified metadata without network calls."""

    _DATA = {
        "CVE-2023-25690": ("apache", "http_server", 9.8, "CRITICAL", "CWE-444"),
        "CVE-2023-44487": ("nghttp2", "nghttp2", 7.5, "HIGH", "CWE-400"),
        "CVE-2021-44228": ("apache", "log4j2", 10.0, "CRITICAL", "CWE-502"),
        "CVE-2023-34362": ("progress", "moveit_transfer", 9.8, "CRITICAL", "CWE-89"),
        "CVE-2024-3400": ("paloaltonetworks", "pan-os", 10.0, "CRITICAL", "CWE-77"),
        "CVE-2024-21626": ("opencontainers", "runc", 8.6, "HIGH", "CWE-403"),
        "CVE-2024-1086": ("linux", "linux_kernel", 7.8, "HIGH", "CWE-416"),
        "CVE-2024-3094": ("tukaani", "xz", 10.0, "CRITICAL", "CWE-506"),
        "CVE-2024-11846": ("unknown_vendor", "unknown_product", 6.1, "MEDIUM", "CWE-79"),
        "CVE-2024-11357": ("unknown_vendor", "unknown_product", 5.9, "MEDIUM", "CWE-79"),
        "CVE-2022-21247": ("oracle", "database_server", 2.2, "LOW", None),
        "CVE-2024-20910": ("oracle", "audit_vault_and_database_firewall", 3.0, "LOW", "CWE-200"),
    }

    def get_cve(self, cve_id: str, db=None, commit_cache=None, force_refresh=False):
        cid = cve_id.strip().upper()
        v, p, sc, sev, cwe = self._DATA.get(cid, ("unknown", "unknown", None, None, None))
        return {
            "cve_id": cid,
            "description": None,
            "vendor": v,
            "product": p,
            "cpe_vendor": v,
            "cpe_product": p,
            "cvss_score": sc,
            "cvss_severity": sev,
            "cwe_id": cwe,
            "cwe_ids": [cwe] if cwe else [],
            "availability_status": "AVAILABLE",
            "source": "TEST_VERIFIED_STUB",
        }


class _StubEPSSClient:
    _SCORES = {
        "CVE-2023-25690": (0.83968, 0.997),
        "CVE-2023-44487": (0.99999, 0.99998),
        "CVE-2021-44228": (0.99999, 1.0),
        "CVE-2023-34362": (0.99934, 0.99972),
        "CVE-2024-3400": (0.99999, 1.0),
        "CVE-2024-21626": (0.19076, 0.97471),
        "CVE-2024-1086": (0.28455, 0.98226),
        "CVE-2024-3094": (0.909, 0.99809),
        "CVE-2024-11846": (0.00396, 0.35347),
        "CVE-2024-11357": (0.0035, 0.30036),
        "CVE-2022-21247": (0.0012, 0.15),
        "CVE-2024-20910": (0.0033, 0.27488),
    }

    def get_score(self, cve_id: str, force_refresh=False):
        cid = cve_id.strip().upper()
        sc, pct = self._SCORES.get(cid, (None, None))
        return {
            "cve_id": cid,
            "epss_score": sc,
            "epss_percentile": pct,
            "status": "SUCCESS" if sc is not None else "NOT_FOUND",
            "availability_status": "AVAILABLE" if sc is not None else "NOT_FOUND",
            "source": "TEST_EPSS_STUB",
            "is_live_data": False,
        }

    def get_batch_epss(self, cve_ids):
        return {cid.strip().upper(): self.get_score(cid) for cid in cve_ids}


def test_demo_seed_idempotent_and_reversible_without_touching_real_orgs(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "demo_test.db")
        upload_dir = os.path.join(tmpdir, "uploads")
        os.makedirs(upload_dir, exist_ok=True)
        monkeypatch.setattr(upload_security, "UPLOAD_BASE_DIR", upload_dir)

        engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
        TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
        Base.metadata.create_all(bind=engine)

        db = TestingSessionLocal()
        try:
            # Create an unrelated real organization that must never be modified or deleted
            real_org = OrganizationRecord(id="org-real-customer", name="Real Customer Org", slug="real-customer", is_active=True)
            real_user = UserRecord(
                id="usr-real-1",
                org_id=real_org.id,
                email="real.admin@customer.example",
                full_name="Real Customer Admin",
                password_hash=hash_password(f"Tmp-{uuid.uuid4().hex}"),
                role=ROLE_ADMIN,
                is_active=True,
            )
            real_asset = AssetRecord(
                asset_id="REAL-ASSET-01",
                org_id=real_org.id,
                asset_name="Real Production Server",
                asset_type="Server",
                environment="Production",
                is_demo=False,
            )
            shared_vuln = VulnerabilityRecord(
                cve_id="CVE-2021-44228",
                description="Shared CVE reference",
                vendor="apache",
                product="log4j2",
                cvss_score=10.0,
                cvss_severity="CRITICAL",
            )
            db.add_all([real_org, real_user, real_asset, shared_vuln])
            db.commit()

            # Create runtime-supplied demo admin (ephemeral password generated at test time)
            demo_user = ensure_demo_user(
                db,
                email="demo.admin@example.invalid",
                password=f"DemoRuntime-{uuid.uuid4().hex}",
            )

            nvd_stub = _StubNVDClient()
            epss_stub = _StubEPSSClient()

            # First seed run
            res1 = seed_demo_data(
                db,
                TestingSessionLocal,
                actor_user=demo_user,
                nvd_client=nvd_stub,
                epss_client=epss_stub,
            )
            assert res1["assets_created"] == len(DEMO_ASSETS)
            assert res1["scan_jobs_executed"] == 11
            assert res1["sbom_jobs_executed"] == 2
            assert res1["remediation_actions"] == 7
            assert res1["evaluations_created"] == 4
            assert res1["reports_created"] == 3
            assert res1["schedules_created"] == 1

            summary1 = get_demo_summary(db)
            assert summary1["assets"] == 8
            assert summary1["findings"] == 12
            assert summary1["sbom_documents"] == 2
            assert summary1["sbom_components"] == 7
            assert summary1["risk_evaluations"] == 4
            assert summary1["audit_certificates"] == 4
            assert summary1["generated_reports"] == 3
            assert summary1["report_schedules"] == 1

            # Verify ML severity classes include LOW, MEDIUM, HIGH, CRITICAL
            evals = db.query(RiskEvaluationRecord).filter(RiskEvaluationRecord.org_id == DEMO_ORG_ID).all()
            ml_tiers = {e.predicted_severity for e in evals}
            assert ml_tiers == {"LOW", "MEDIUM", "HIGH", "CRITICAL"}, ml_tiers

            # Verify remediation lifecycle states diversity
            findings = db.query(FindingRecord).filter(FindingRecord.org_id == DEMO_ORG_ID).all()
            statuses = {f.status for f in findings}
            assert {
                "DISCOVERED",
                "ASSIGNED",
                "IN_PROGRESS",
                "DEFERRED",
                "ACCEPTED_RISK",
                "VERIFICATION_PENDING",
                "VERIFIED",
                "CLOSED",
            }.issubset(statuses), statuses

            # Verify cross-scanner deduplication on CVE-2023-25690 (PROD-WEB-01)
            f25690 = [f for f in findings if f.cve_id == "CVE-2023-25690" and f.asset_id == "PROD-WEB-01"]
            assert len(f25690) == 1
            sources = [s.get("scanner_source") for s in json.loads(f25690[0].sources_json or "[]")]
            assert "Trivy" in sources and "Grype" in sources

            # Verify analytics KPIs strictly match persisted demo findings & assets
            kpis = analytics_service.get_overview_kpis(db, DEMO_ORG_ID)
            assert kpis["total_assets"] == 8
            assert kpis["total_findings"] == 12
            assert kpis["closed_findings"] == 1

            # Verify notifications, risk acceptance, audit log integrity chain, and schedule run
            assert db.query(NotificationRecord).filter(NotificationRecord.org_id == DEMO_ORG_ID).count() >= 5
            rsk_acc = db.query(RiskAcceptanceRequestRecord).filter(RiskAcceptanceRequestRecord.org_id == DEMO_ORG_ID).first()
            assert rsk_acc is not None and rsk_acc.status == "APPROVED"

            chain_check = verify_org_audit_log_chain(db, DEMO_ORG_ID)
            assert chain_check["verified"] is True, chain_check

            sched = db.query(ReportScheduleRecord).filter(ReportScheduleRecord.org_id == DEMO_ORG_ID).first()
            assert sched is not None
            sched_rpt = reporting_service.generate_organization_report(
                db,
                org_id=DEMO_ORG_ID,
                actor=demo_user,
                report_type=sched.report_type,
                export_format=sched.export_format,
                schedule_id=sched.id,
            )
            assert sched_rpt.schedule_id == sched.id
            assert sched_rpt.file_size_bytes > 0
            assert os.path.exists(sched_rpt.stored_path)

            # Verify every stored scan & SBOM artifact carries explicit in-file [DEMO DATA] provenance
            for job in db.query(IngestionJobRecord).filter(IngestionJobRecord.org_id == DEMO_ORG_ID).all():
                raw_txt = open(job.stored_path, "r", encoding="utf-8").read()
                assert "[DEMO DATA]" in raw_txt, f"Missing demo marker in {job.filename}"

            # Verify HMAC-SHA512 audit certificate verification passes on real persisted certificate
            cert = db.query(AuditCertificateRecord).filter(AuditCertificateRecord.org_id == DEMO_ORG_ID).first()
            assert cert is not None
            v_res = PQCSubsystem().verify_audit_certificate(
                canonical_report_hash=cert.canonical_report_hash,
                digital_signature=cert.digital_signature,
                db=db,
                org_id=DEMO_ORG_ID,
                expected_cve_id=cert.cve_id,
                expected_evaluation_id=cert.evaluation_id,
                require_persisted_record=True,
            )
            assert v_res["verified"] is True

            # Second seed run must be 100% idempotent
            summary_before_res2 = get_demo_summary(db)
            assert summary_before_res2["generated_reports"] == 4
            res2 = seed_demo_data(
                db,
                TestingSessionLocal,
                actor_user=demo_user,
                nvd_client=nvd_stub,
                epss_client=epss_stub,
            )
            assert res2["assets_created"] == 0
            assert res2["scan_jobs_executed"] == 0
            assert res2["sbom_jobs_executed"] == 0
            assert res2["remediation_actions"] == 0
            assert res2["evaluations_created"] == 0
            assert res2["reports_created"] == 0
            assert res2["schedules_created"] == 0
            assert get_demo_summary(db) == summary_before_res2

            # Cleanup must delete ONLY CYBERSEV Demo Organization data
            clean_res = cleanup_demo_data(db, remove_org_and_users=True)
            assert clean_res["cleaned"] is True
            assert get_demo_summary(db)["exists"] is False

            # Confirm real customer org, user, asset, and shared reference CVE remain intact
            assert db.query(OrganizationRecord).filter(OrganizationRecord.id == "org-real-customer").count() == 1
            assert db.query(UserRecord).filter(UserRecord.id == "usr-real-1").count() == 1
            assert db.query(AssetRecord).filter(AssetRecord.asset_id == "REAL-ASSET-01").count() == 1
            assert db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == "CVE-2021-44228").count() == 1
        finally:
            db.close()
            engine.dispose()
