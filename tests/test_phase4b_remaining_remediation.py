"""Phase 4B Verification Suite: FM-18 SAVEPOINT, FM-20 SLA/Naming, FM-21 Analytics, FM-22 Parity, FM-23 CSV/Metrics."""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy.exc import IntegrityError

from backend.app.db.models import (
    AssetRecord,
    AuditLogRecord,
    FindingRecord,
    IngestionJobRecord,
    RiskEvaluationRecord,
    SLAPolicyRecord,
    ThreatIntelRecord,
    VulnerabilityAssetMapping,
    VulnerabilityRecord,
)
from backend.app.dependencies.model import get_inference_pipeline
from backend.app.main import app
from backend.app.services import analytics_service, ingestion_service, reporting_service
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _mock_nvd(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "description": "Remote heap buffer overflow allows arbitrary code execution.",
        "cvss_score": 9.8 if "44228" in cve_id else 7.5,
        "cvss_severity": "CRITICAL" if "44228" in cve_id else "HIGH",
        "cpe_vendor": "apache",
        "cpe_product": "log4j",
        "cwe_id": "CWE-502",
        "source": "PHASE4B_TEST_NVD",
        "availability_status": "AVAILABLE",
    }


def _mock_epss(self, cve_ids):
    return {
        str(c).upper(): {
            "epss_score": 0.85,
            "epss_percentile": 0.96,
            "source": "PHASE4B_TEST_EPSS",
            "status": "CACHED",
            "is_live_data": False,
        }
        for c in cve_ids
    }


class TestPhase4BRemediation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_uploads = tempfile.mkdtemp(prefix="cybersev_phase4b_uploads_")
        cls._upload_patch = patch("backend.app.services.upload_security.UPLOAD_BASE_DIR", cls.tmp_uploads)
        cls._upload_patch.start()
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()
        cls._upload_patch.stop()
        shutil.rmtree(cls.tmp_uploads, ignore_errors=True)

    def test_01_fm18_scan_savepoint_isolates_mid_batch_db_failure(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM18 Scan Org", role="ADMIN")
        payload = {
            "SchemaVersion": 2,
            "ArtifactName": "fm18-host",
            "Results": [
                {
                    "Target": "pom.xml",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-44228",
                            "PkgName": "log4j-core",
                            "InstalledVersion": "2.14.1",
                            "Severity": "CRITICAL",
                            "Description": "First valid log4j finding.",
                        },
                        {
                            "VulnerabilityID": "CVE-2023-25690",
                            "PkgName": "broken-pkg-poison",
                            "InstalledVersion": "1.0.0",
                            "Severity": "HIGH",
                            "Description": "Simulated mid-batch DB constraint failure.",
                        },
                        {
                            "VulnerabilityID": "CVE-2024-21626",
                            "PkgName": "runc",
                            "InstalledVersion": "1.1.0",
                            "Severity": "HIGH",
                            "Description": "Third valid finding after failed savepoint.",
                        },
                    ],
                }
            ],
        }
        raw_bytes = json.dumps(payload).encode("utf-8")
        scan_path = os.path.join(self.tmp_uploads, "fm18_scan.json")
        with open(scan_path, "wb") as f:
            f.write(raw_bytes)

        db = self.test_db.SessionLocal()
        try:
            job = IngestionJobRecord(
                id="ing-fm18-scan-01",
                org_id=user["org_id"],
                uploaded_by_user_id=user["id"],
                ingestion_type="SCAN_TRIVY",
                source_name="Trivy",
                filename="fm18_scan.json",
                file_hash=hashlib.sha256(raw_bytes).hexdigest(),
                file_size_bytes=len(raw_bytes),
                stored_path=scan_path,
                upload_timestamp=time.time(),
                processing_status="Queued",
                created_at=time.time(),
                updated_at=time.time(),
            )
            db.add(job)
            db.commit()
        finally:
            db.close()

        real_enrich = ingestion_service.enrich_and_upsert_finding

        def _poison_second_record(*args, **kwargs):
            raw_rec = kwargs.get("raw_rec") or {}
            if raw_rec.get("package_name") == "broken-pkg-poison":
                # Simulate mid-flush SQLAlchemy session IntegrityError on record #2
                kwargs["db"].flush()
                raise IntegrityError("INSERT INTO findings ...", {}, Exception("simulated_constraint_fail"))
            return real_enrich(*args, **kwargs)

        with patch("backend.app.services.ingestion_service.NVDClient.get_cve", _mock_nvd), patch(
            "backend.app.services.ingestion_service.EPSSClient.get_batch_epss", _mock_epss
        ), patch("backend.app.services.ingestion_service.enrich_and_upsert_finding", side_effect=_poison_second_record):
            ingestion_service.execute_scan_ingestion_job("ing-fm18-scan-01", self.test_db.SessionLocal)

        db_check = self.test_db.SessionLocal()
        try:
            j = db_check.query(IngestionJobRecord).filter(IngestionJobRecord.id == "ing-fm18-scan-01").one()
            self.assertEqual(j.processing_status, "Partially Completed")
            self.assertEqual(j.accepted_records, 2)
            self.assertEqual(j.rejected_records, 1)
            findings = (
                db_check.query(FindingRecord)
                .filter(FindingRecord.org_id == user["org_id"])
                .order_by(FindingRecord.cve_id)
                .all()
            )
            self.assertEqual([f.cve_id for f in findings], ["CVE-2021-44228", "CVE-2024-21626"])
            audit_done = (
                db_check.query(AuditLogRecord)
                .filter(
                    AuditLogRecord.org_id == user["org_id"],
                    AuditLogRecord.action == "SCAN_INGESTION_COMPLETE",
                    AuditLogRecord.resource_id == "ing-fm18-scan-01",
                )
                .first()
            )
            self.assertIsNotNone(audit_done)
        finally:
            db_check.close()

    def test_02_fm18_sbom_savepoint_isolates_component_failure(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM18 SBOM Org", role="ADMIN")
        sbom_payload = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm18-app"}},
            "components": [
                {"name": "bad-comp-poison", "version": "1.0.0", "purl": "pkg:pypi/bad-comp-poison@1.0.0"},
                {"name": "good-comp-safe", "version": "2.0.0", "purl": "pkg:pypi/good-comp-safe@2.0.0"},
            ],
        }
        raw_bytes = json.dumps(sbom_payload).encode("utf-8")
        sbom_path = os.path.join(self.tmp_uploads, "fm18_sbom.json")
        with open(sbom_path, "wb") as f:
            f.write(raw_bytes)

        db = self.test_db.SessionLocal()
        try:
            job = IngestionJobRecord(
                id="ing-fm18-sbom-01",
                org_id=user["org_id"],
                uploaded_by_user_id=user["id"],
                ingestion_type="SBOM_CYCLONEDX",
                source_name="CycloneDX",
                filename="fm18_sbom.json",
                file_hash=hashlib.sha256(raw_bytes).hexdigest(),
                file_size_bytes=len(raw_bytes),
                stored_path=sbom_path,
                upload_timestamp=time.time(),
                processing_status="Queued",
                created_at=time.time(),
                updated_at=time.time(),
            )
            db.add(job)
            db.commit()
        finally:
            db.close()

        orig_flush = self.test_db.SessionLocal

        def _poison_bad_comp(db_s, comp, kev, vuln_index=None):
            return {
                "match_status": "UNRESOLVED",
                "match_method": "NONE",
                "match_confidence": 0.0,
                "resolution_reason": "no_cves",
                "matched_cves": [],
            }

        orig_comp_key = ingestion_service._sbom_component_key

        def _fail_bad_comp_key(comp):
            if comp.get("name") == "bad-comp-poison":
                raise IntegrityError("INSERT INTO sbom_components ...", {}, Exception("simulated_comp_fail"))
            return orig_comp_key(comp)

        with patch("backend.app.services.ingestion_service.match_sbom_component_to_vulnerabilities", _poison_bad_comp):
            # Trigger failure inside the per-component SAVEPOINT loop using existing_comp_map path / add failure
            real_add = db.__class__.add

            def _raise_on_bad(sess, obj):
                if getattr(obj, "name", None) == "bad-comp-poison":
                    raise IntegrityError("INSERT INTO sbom_components ...", {}, Exception("simulated_comp_fail"))
                return real_add(sess, obj)

            with patch.object(db.__class__, "add", _raise_on_bad):
                ingestion_service.execute_sbom_ingestion_job("ing-fm18-sbom-01", self.test_db.SessionLocal)

        db_check = self.test_db.SessionLocal()
        try:
            j = db_check.query(IngestionJobRecord).filter(IngestionJobRecord.id == "ing-fm18-sbom-01").one()
            self.assertEqual(j.processing_status, "Partially Completed")
            self.assertEqual(j.rejected_records, 1)
            self.assertEqual(j.accepted_records, 1)
            comps = db_check.query(FindingRecord.__mro__[0])
            from backend.app.db.models import SBOMComponentRecord
            kept = db_check.query(SBOMComponentRecord).filter(SBOMComponentRecord.org_id == user["org_id"]).all()
            self.assertEqual([c.name for c in kept], ["good-comp-safe"])
        finally:
            db_check.close()

    def test_03_fm20_sla_days_matches_policy_due_at_and_predicted_severity_unaliased(self):
        # 1. VulnerabilityRecord must not alias predicted_severity to cvss_severity
        self.assertFalse(hasattr(VulnerabilityRecord, "predicted_severity"))

        hdrs, user = create_authenticated_headers(self.client, org_name="FM20 Policy Org", role="ADMIN")
        # Customize org HIGH SLA to 5 days (432000s) and verify BOTH sla_days and sla_due_at honor it
        put_pol = self.client.put(
            "/api/v1/sla/policies",
            headers=hdrs,
            json={"policies": [{"severity_tier": "HIGH", "target_seconds": 432000, "escalate_before_seconds": 86400}]},
        )
        self.assertEqual(put_pol.status_code, 200, put_pol.text)

        trivy_payload = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "app",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-44228",
                            "PkgName": "log4j-core",
                            "InstalledVersion": "2.14.1",
                            "Severity": "CRITICAL",
                            "Description": "Log4j RCE critical.",
                        },
                        {
                            "VulnerabilityID": "CVE-2024-21626",
                            "PkgName": "runc",
                            "InstalledVersion": "1.1.0",
                            "Severity": "HIGH",
                            "Description": "Container breakout high.",
                        },
                    ],
                }
            ],
        }
        with patch("backend.app.services.ingestion_service.NVDClient.get_cve", _mock_nvd), patch(
            "backend.app.services.ingestion_service.EPSSClient.get_batch_epss", _mock_epss
        ):
            r = self.client.post(
                "/api/v1/scans/trivy",
                headers=hdrs,
                files={"file": ("fm20.json", json.dumps(trivy_payload), "application/json")},
            )
            self.assertEqual(r.status_code, 202, r.text)

        db = self.test_db.SessionLocal()
        try:
            f_crit = db.query(FindingRecord).filter(FindingRecord.org_id == user["org_id"], FindingRecord.cve_id == "CVE-2021-44228").one()
            f_high = db.query(FindingRecord).filter(FindingRecord.org_id == user["org_id"], FindingRecord.cve_id == "CVE-2024-21626").one()
            self.assertEqual(f_crit.sla_days, 1)
            self.assertAlmostEqual(f_crit.sla_due_at - f_crit.first_seen_at, 86400.0, delta=5.0)
            self.assertEqual(f_high.sla_days, 5)
            self.assertAlmostEqual(f_high.sla_due_at - f_high.first_seen_at, 432000.0, delta=5.0)

            # Seed un-evaluated VulnerabilityAssetMapping -> verify /queue, /recommendations, /threat-intelligence/overview work cleanly
            a_rec = AssetRecord(
                asset_id="AST-FM20-01",
                org_id=user["org_id"],
                asset_name="fm20-host",
                asset_type="Server",
                environment="Production",
                criticality=0.8,
                internet_facing=True,
                contains_sensitive_data=True,
                business_criticality="High",
                affected_software="openssl",
                owner_team="SecOps",
                patch_available=True,
                operating_environment="Linux",
                is_demo=False,
            )
            v_rec = VulnerabilityRecord(
                cve_id="CVE-2026-20201",
                description="Buffer overflow in TLS parser allows remote code execution.",
                vendor="openssl",
                product="openssl",
                cvss_score=None,
                cvss_severity=None,
                source="NVD_LIVE",
                status="FETCHED",
                last_updated_at=time.time(),
            )
            t_rec = ThreatIntelRecord(
                cve_id="CVE-2026-20201",
                epss_score=0.45,
                epss_percentile=0.8,
                is_kev=False,
                source="TEST",
                status="SUCCESS",
                last_checked_at=time.time(),
            )
            db.add_all([a_rec, v_rec, t_rec])
            db.flush()
            db.add(VulnerabilityAssetMapping(org_id=user["org_id"], cve_id="CVE-2026-20201", asset_id="AST-FM20-01", status="OPEN"))
            db.commit()
        finally:
            db.close()

        q_res = self.client.get("/api/v1/queue", headers=hdrs)
        self.assertEqual(q_res.status_code, 200, q_res.text)
        rec_res = self.client.get("/api/v1/recommendations/CVE-2026-20201", headers=hdrs)
        self.assertEqual(rec_res.status_code, 200, rec_res.text)
        ti_res = self.client.get("/api/v1/threat-intelligence/overview", headers=hdrs)
        self.assertEqual(ti_res.status_code, 200, ti_res.text)
        rows_by_cve = {r["cve_id"]: r for r in ti_res.json()["records"]}
        self.assertIn("CVE-2026-20201", rows_by_cve)
        self.assertIsNone(rows_by_cve["CVE-2026-20201"]["cvss_severity"])
        # Because no RiskEvaluationRecord exists for CVE-2026-20201, predicted_severity must be None (not aliased CVSS)
        self.assertIsNone(rows_by_cve["CVE-2026-20201"]["predicted_severity"])

    def test_04_fm21_analytics_load_only_preserves_full_kpis(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM21 Scale Org", role="ADMIN")
        with patch("backend.app.services.ingestion_service.NVDClient.get_cve", _mock_nvd), patch(
            "backend.app.services.ingestion_service.EPSSClient.get_batch_epss", _mock_epss
        ):
            self.client.post(
                "/api/v1/scans/trivy",
                headers=hdrs,
                files={"file": ("fm21.json", json.dumps({
                    "SchemaVersion": 2,
                    "Results": [{"Target": "pkg", "Vulnerabilities": [{
                        "VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j", "InstalledVersion": "2.14.1",
                        "FixedVersion": "2.17.1", "Severity": "CRITICAL", "Description": "RCE",
                    }]}],
                }), "application/json")},
            )
        db = self.test_db.SessionLocal()
        try:
            ov = analytics_service.get_overview_kpis(db, user["org_id"])
            sev = analytics_service.get_severity_analytics(db, user["org_id"])
            tr = analytics_service.get_risk_trends(db, user["org_id"])
            ae = analytics_service.get_asset_exposure_analytics(db, user["org_id"])
            sb = analytics_service.get_sbom_analytics(db, user["org_id"])
            ti = analytics_service.get_threat_intelligence_analytics(db, user["org_id"])
            rem = analytics_service.get_advanced_remediation_analytics(db, user["org_id"])
            pr = analytics_service.get_prioritization_analytics(db, user["org_id"])
            self.assertEqual(ov["total_findings"], 1)
            self.assertEqual(sev["total_findings"], 1)
            self.assertEqual(len(tr["series"]), 1)
            self.assertEqual(ae["unmapped_open_findings"], 1)
            self.assertEqual(sb["total_components"], 0)
            self.assertEqual(ti["total_findings"], 1)
            self.assertEqual(rem["total_findings"], 1)
            self.assertEqual(pr["total_open_evaluated"], 1)
            self.assertIn("prioritization_explanation", pr["ranked_findings"][0])
        finally:
            db.close()

    def test_05_fm22_documentation_and_sentinel_parity(self):
        with open("docs/low_class_analysis.md", "r", encoding="utf-8") as f:
            doc_txt = f.read()
        self.assertNotIn("0 cases", doc_txt)
        self.assertIn("7 cases", doc_txt)

        pipeline = get_inference_pipeline()
        sig = inspect.signature(pipeline.predict_advisory)
        self.assertEqual(sig.parameters["cpe_vendor"].default, "unknown_vendor")
        self.assertEqual(sig.parameters["cpe_product"].default, "unknown_product")

        res_default = pipeline.predict_advisory("Buffer overflow in parser.")
        res_legacy = pipeline.predict_advisory("Buffer overflow in parser.", cpe_vendor="unknown", cpe_product="unknown")
        self.assertEqual(res_default["ml_severity_prediction"], res_legacy["ml_severity_prediction"])

    def test_06_fm23_csv_formula_injection_and_route_normalized_metrics(self):
        dangerous_cells = [
            "=cmd|'/C calc'!A0",
            " =1+1",
            "  \t+SUM(1,2)",
            "\t=cmd",
            "\n=1+1",
            "\r-2+3",
            "\x0b@cmd",
            "\x0c=cmd",
            "\u00a0=IMPORTXML()",
            "-1+1",
        ]
        for cell in dangerous_cells:
            with self.subTest(cell=repr(cell)):
                out = reporting_service._neutralize_csv_cell(cell)
                self.assertTrue(out.startswith("'"), f"Expected leading quote for {cell!r}, got {out!r}")

        # Legitimate numeric values and normal text preserved safely
        self.assertEqual(reporting_service._neutralize_csv_cell(-5), "-5")
        self.assertEqual(reporting_service._neutralize_csv_cell(0.875), "0.875")
        self.assertEqual(reporting_service._neutralize_csv_cell("urllib3"), "urllib3")
        self.assertEqual(reporting_service._neutralize_csv_cell(None), "")

        # Verify /metrics/json uses route templates and buckets 404 probes under UNMATCHED_ROUTE
        probe = self.client.get("/api/v1/nonexistent-secret-probe-xyz-999")
        self.assertEqual(probe.status_code, 404)
        m_res = self.client.get("/api/v1/metrics/json")
        self.assertEqual(m_res.status_code, 200)
        ep_dist = m_res.json()["endpoint_distribution"]
        self.assertNotIn("/api/v1/nonexistent-secret-probe-xyz-999", ep_dist)
        self.assertIn("UNMATCHED_ROUTE", ep_dist)


if __name__ == "__main__":
    unittest.main()
