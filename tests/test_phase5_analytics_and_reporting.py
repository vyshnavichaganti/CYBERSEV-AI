import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db.models import (
    AssetRecord,
    FindingRecord,
    IngestionJobRecord,
    RemediationActivityRecord,
    RemediationAssignmentRecord,
    SBOMComponentRecord,
    SBOMDocumentRecord,
    VerificationRecord,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _fake_nvd_get_cve(self, cve_id: str, db=None):
    if cve_id == "CVE-2021-44228":
        return {
            "cve_id": "CVE-2021-44228",
            "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints.",
            "cvss_score": 10.0,
            "cvss_severity": "CRITICAL",
            "cpe_vendor": "apache",
            "cpe_product": "log4j",
            "cwe_id": "CWE-502",
            "source": "TEST_FIXTURE_NVD",
            "availability_status": "AVAILABLE",
            "last_updated_at": "2026-01-01T00:00:00Z",
        }
    return {
        "cve_id": cve_id,
        "description": "Remote buffer handling issue allowing crafted input manipulation.",
        "cvss_score": 7.5,
        "cvss_severity": "HIGH",
        "cpe_vendor": "vendor",
        "cpe_product": "pkg",
        "source": "TEST_FIXTURE_NVD",
        "availability_status": "AVAILABLE",
        "last_updated_at": "2026-01-01T00:00:00Z",
    }


def _fake_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.9756 if cid == "CVE-2021-44228" else 0.22,
            "epss_percentile": 0.9999 if cid == "CVE-2021-44228" else 0.70,
            "source": "TEST_FIXTURE_EPSS",
            "status": "AVAILABLE_CACHED",
            "is_live_data": False,
            "fetched_at": "2026-01-01T00:00:00Z",
        }
        for cid in cve_ids
    }


def _create_same_org_user(client, admin_headers, email: str, full_name: str, role: str):
    res = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "email": email,
            "full_name": full_name,
            "password": "StrongTestPassword!123",
            "role": role,
        },
    )
    assert res.status_code == 201, res.text
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongTestPassword!123"},
    )
    assert login_res.status_code == 200, login_res.text
    data = login_res.json()
    return {"Authorization": f"Bearer {data['access_token']}"}, data["user"]


class TestPhase5AnalyticsAndReporting(unittest.TestCase):
    """
    Isolated Phase 5 test suite covering:
    - Alembic 0004 upgrade & downgrade reversibility
    - Empty database metric safety (zero divide-by-zero, null MTTR/SLA rates)
    - CSV formula injection mitigation & RBAC enforcement
    - Report scheduling CRUD, validation & execution history
    - Cross-organization isolation across dashboard analytics & report downloads
    - Complete 12-step Phase 5 Final Acceptance Scenario
    """

    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_p5_uploads_")
        cls._upload_patch = patch("backend.app.services.upload_security.UPLOAD_BASE_DIR", cls.upload_tmp)
        cls._upload_patch.start()
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()
        cls._upload_patch.stop()
        if os.path.exists(cls.upload_tmp):
            shutil.rmtree(cls.upload_tmp, ignore_errors=True)

    def test_01_alembic_phase5_upgrade_and_downgrade_reversible(self):
        fd, mig_db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            cfg = Config(os.path.abspath("alembic.ini"))
            cfg.set_main_option("sqlalchemy.url", f"sqlite:///{mig_db_path}")

            command.upgrade(cfg, "0003_phase4_remediation")
            command.upgrade(cfg, "0004_phase5_reporting")

            conn = sqlite3.connect(mig_db_path)
            try:
                tables = {
                    row[0]
                    for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                self.assertTrue({"report_schedules", "generated_reports"}.issubset(tables))
            finally:
                conn.close()

            command.downgrade(cfg, "0003_phase4_remediation")
            command.upgrade(cfg, "0004_phase5_reporting")
        finally:
            if os.path.exists(mig_db_path):
                os.remove(mig_db_path)

    def test_02_empty_database_safe_metrics_and_validation(self):
        hdrs, _ = create_authenticated_headers(self.client, org_name="Empty Analytics Org", role="ADMIN")

        ov = self.client.get("/api/v1/analytics/overview", headers=hdrs)
        self.assertEqual(ov.status_code, 200)
        ov_data = ov.json()
        self.assertEqual(ov_data["total_assets"], 0)
        self.assertEqual(ov_data["total_findings"], 0)

        rem = self.client.get("/api/v1/analytics/remediation", headers=hdrs).json()
        self.assertIsNone(rem["mttr_hours"])
        self.assertIsNone(rem["median_time_to_remediate_hours"])
        self.assertIsNone(rem["sla_compliance_percentage"])
        self.assertIsNone(rem["reopened_finding_rate_percentage"])
        self.assertIsNone(rem["verification_success_rate_percentage"])

        for ep in [
            "/api/v1/analytics/security-posture",
            "/api/v1/analytics/severity",
            "/api/v1/analytics/risk-trends",
            "/api/v1/analytics/assets",
            "/api/v1/analytics/threat-intelligence",
            "/api/v1/analytics/prioritization",
            "/api/v1/analytics/sbom",
        ]:
            res = self.client.get(ep, headers=hdrs)
            self.assertEqual(res.status_code, 200, ep)

        # Invalid date window rejected 422
        bad_range = self.client.get("/api/v1/analytics/overview?start_ts=2000&end_ts=1000", headers=hdrs)
        self.assertEqual(bad_range.status_code, 422)

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_fake_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_fake_epss_batch)
    def test_03_csv_formula_injection_mitigation_and_report_rbac(self):
        admin_hdrs, admin_user = create_authenticated_headers(self.client, org_name="P5 Sec Org", role="ADMIN")
        analyst_hdrs, _ = _create_same_org_user(
            self.client, admin_hdrs, f"an-{admin_user['id'][:6]}@example.com", "Ana Analyst", "SECURITY_ANALYST"
        )
        viewer_hdrs, _ = _create_same_org_user(
            self.client, admin_hdrs, f"vw-{admin_user['id'][:6]}@example.com", "Vic Viewer", "VIEWER"
        )

        # Inject a finding whose package name starts with '=' (CSV formula injection vector)
        trivy_payload = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "app",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-77777",
                            "PkgName": "=cmd|'/C calc'!A0",
                            "InstalledVersion": "1.0.0",
                            "Severity": "HIGH",
                            "Description": "Crafting package name starting with equals sign to test CSV escaping.",
                        }
                    ],
                }
            ],
        }
        self.client.post(
            "/api/v1/scans/trivy",
            headers=admin_hdrs,
            files={"file": ("inj.json", json.dumps(trivy_payload), "application/json")},
        )

        # Viewer forbidden from generating or scheduling reports
        self.assertEqual(
            self.client.post(
                "/api/v1/reports/generate",
                headers=viewer_hdrs,
                json={"report_type": "VULNERABILITY_ASSESSMENT", "export_format": "CSV"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/reports/schedules",
                headers=viewer_hdrs,
                json={"name": "v-sched", "report_type": "EXECUTIVE_SECURITY_POSTURE", "export_format": "PDF", "frequency": "WEEKLY"},
            ).status_code,
            403,
        )

        # Security Analyst forbidden from generating ADMIN-only AUDIT_COMPLIANCE_ACTIVITY report
        self.assertEqual(
            self.client.post(
                "/api/v1/reports/generate",
                headers=analyst_hdrs,
                json={"report_type": "AUDIT_COMPLIANCE_ACTIVITY", "export_format": "JSON"},
            ).status_code,
            403,
        )

        # Admin exports CSV and verifies formula injection neutralization
        gen_csv = self.client.post(
            "/api/v1/reports/generate",
            headers=admin_hdrs,
            json={"report_type": "VULNERABILITY_ASSESSMENT", "export_format": "CSV"},
        )
        self.assertEqual(gen_csv.status_code, 201, gen_csv.text)
        dl_csv = self.client.get(f"/api/v1/reports/{gen_csv.json()['id']}/download", headers=admin_hdrs)
        self.assertEqual(dl_csv.status_code, 200)
        csv_text = dl_csv.content.decode("utf-8")
        self.assertIn("'=cmd", csv_text)

        # Security Analyst cannot download ADMIN audit report generated by Admin
        gen_audit = self.client.post(
            "/api/v1/reports/generate",
            headers=admin_hdrs,
            json={"report_type": "AUDIT_COMPLIANCE_ACTIVITY", "export_format": "JSON"},
        )
        self.assertEqual(gen_audit.status_code, 201)
        self.assertEqual(
            self.client.get(f"/api/v1/reports/{gen_audit.json()['id']}/download", headers=analyst_hdrs).status_code,
            403,
        )

        # Invalid format / frequency validation
        self.assertEqual(
            self.client.post(
                "/api/v1/reports/generate",
                headers=admin_hdrs,
                json={"report_type": "EXECUTIVE_SECURITY_POSTURE", "export_format": "XLSX"},
            ).status_code,
            422,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/reports/schedules",
                headers=admin_hdrs,
                json={"name": "Bad Freq", "report_type": "EXECUTIVE_SECURITY_POSTURE", "export_format": "PDF", "frequency": "HOURLY"},
            ).status_code,
            422,
        )

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_fake_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_fake_epss_batch)
    def test_04_full_end_to_end_final_acceptance_scenario(self):
        # 1. Create Organization A with multiple assets + Rival Organization B
        org_a_hdrs, admin_a = create_authenticated_headers(self.client, org_name="Accept Corp A", role="ADMIN")
        analyst_a_hdrs, analyst_a = _create_same_org_user(
            self.client, org_a_hdrs, f"sec-{admin_a['id'][:6]}@example.com", "Sam SecOps", "SECURITY_ANALYST"
        )
        org_b_hdrs, _ = create_authenticated_headers(self.client, org_name="Accept Corp B", role="ADMIN")

        ast_prod = self.client.post(
            "/api/v1/assets",
            headers=org_a_hdrs,
            json={
                "asset_name": "prod-payments-api",
                "asset_type": "Container",
                "environment": "Production",
                "business_criticality": "Critical",
                "internet_facing": True,
                "contains_sensitive_data": True,
            },
        ).json()["asset_id"]

        ast_stg = self.client.post(
            "/api/v1/assets",
            headers=org_a_hdrs,
            json={
                "asset_name": "staging-worker-01",
                "asset_type": "Server",
                "environment": "Staging",
                "business_criticality": "Medium",
                "internet_facing": False,
            },
        ).json()["asset_id"]

        # 2 & 3. Import Trivy + Grype (overlapping CVE-2021-44228 on prod + second CVE on staging) + CycloneDX SBOM
        trivy_prod = {
            "SchemaVersion": 2,
            "ArtifactName": "prod-payments-api:1.0",
            "Results": [
                {
                    "Target": "pom.xml",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-44228",
                            "PkgName": "log4j-core",
                            "InstalledVersion": "2.14.1",
                            "FixedVersion": "2.17.1",
                            "Severity": "CRITICAL",
                            "Description": "Apache Log4j2 JNDI features do not protect against LDAP injection.",
                            "CVSS": {"nvd": {"V3Score": 10.0}},
                        }
                    ],
                }
            ],
        }
        grype_prod_dup = {
            "descriptor": {"name": "grype"},
            "source": {"type": "image", "target": {"userInput": "prod-payments-api:1.0"}},
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2021-44228",
                        "severity": "Critical",
                        "description": "Apache Log4j2 JNDI features do not protect against LDAP injection.",
                    },
                    "artifact": {"name": "log4j-core", "version": "2.14.1", "type": "java-archive"},
                }
            ],
        }
        trivy_stg = {
            "SchemaVersion": 2,
            "ArtifactName": "staging-worker-01",
            "Results": [
                {
                    "Target": "req.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-50001",
                            "PkgName": "urllib3",
                            "InstalledVersion": "1.26.0",
                            "FixedVersion": "2.0.7",
                            "Severity": "HIGH",
                            "Description": "Crafted HTTP proxy redirect leakage in legacy urllib3 library.",
                        }
                    ],
                }
            ],
        }
        self.client.post(
            "/api/v1/scans/trivy",
            headers=org_a_hdrs,
            data={"asset_id": ast_prod},
            files={"file": ("t1.json", json.dumps(trivy_prod), "application/json")},
        )
        # Re-ingest same finding with Grype -> must deduplicate, NOT double count!
        self.client.post(
            "/api/v1/scans/grype",
            headers=org_a_hdrs,
            data={"asset_id": ast_prod},
            files={"file": ("g1.json", json.dumps(grype_prod_dup), "application/json")},
        )
        self.client.post(
            "/api/v1/scans/trivy",
            headers=org_a_hdrs,
            data={"asset_id": ast_stg},
            files={"file": ("t2.json", json.dumps(trivy_stg), "application/json")},
        )

        # Upload SBOM with 1 unresolved custom library
        cdx_sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "prod-payments-api"}},
            "components": [
                {"type": "library", "name": "internal-crypto-helper", "version": "0.9.0"}
            ],
        }
        self.client.post(
            "/api/v1/sbom/upload",
            headers=org_a_hdrs,
            data={"asset_id": ast_prod},
            files={"file": ("cdx.json", json.dumps(cdx_sbom), "application/json")},
        )

        # 4 & 5. Remediate & close the staging finding, keep prod Log4j finding OPEN
        findings = self.client.get("/api/v1/findings", headers=org_a_hdrs).json()["items"]
        self.assertEqual(len(findings), 2)  # Deduplicated!
        f_prod = next(f for f in findings if f["cve_id"] == "CVE-2021-44228")
        f_stg = next(f for f in findings if f["cve_id"] == "CVE-2024-50001")

        # Assign both, close f_stg after evidence + manual verify
        self.client.post(
            f"/api/v1/findings/{f_prod['id']}/assign",
            headers=analyst_a_hdrs,
            json={"assignee_user_id": analyst_a["id"], "owner_team": "Payments"},
        )
        self.client.post(
            f"/api/v1/findings/{f_stg['id']}/assign",
            headers=analyst_a_hdrs,
            json={"assignee_user_id": analyst_a["id"], "owner_team": "Infra"},
        )
        ev_stg = self.client.post(
            f"/api/v1/findings/{f_stg['id']}/evidence",
            headers=analyst_a_hdrs,
            data={"explanation": "Upgraded urllib3 to 2.0.7 across staging worker.", "fixed_version": "2.0.7"},
        ).json()
        self.client.post(
            f"/api/v1/findings/{f_stg['id']}/verify",
            headers=org_a_hdrs,
            json={
                "method": "MANUAL",
                "outcome": "VERIFIED_FIXED",
                "evidence_ids": [ev_stg["id"]],
                "note": "Verified urllib3==2.0.7 live in staging image.",
            },
        )
        self.client.post(
            f"/api/v1/findings/{f_stg['id']}/transition",
            headers=org_a_hdrs,
            json={"target_status": "CLOSED", "reason": "Confirmed closed."},
        )

        # 6 & 7. Generate analytics & verify exact KPI counts against DB
        ov = self.client.get("/api/v1/analytics/overview", headers=org_a_hdrs).json()
        self.assertEqual(ov["total_assets"], 2)
        self.assertEqual(ov["active_assets"], 2)
        self.assertEqual(ov["total_findings"], 2)
        self.assertEqual(ov["open_findings"], 1)
        self.assertEqual(ov["kev_listed_findings"], 1)
        self.assertEqual(ov["verified_fixes"], 1)
        self.assertEqual(ov["unresolved_sbom_components"], 1)

        rem = self.client.get("/api/v1/analytics/remediation", headers=org_a_hdrs).json()
        self.assertEqual(rem["total_findings"], 2)
        self.assertEqual(rem["total_open_findings"], 1)
        self.assertEqual(rem["verified_fixes_count"], 1)
        self.assertIsNotNone(rem["mttr_hours"])
        self.assertIsNotNone(rem["median_time_to_remediate_hours"])
        self.assertEqual(rem["verification_success_rate_percentage"], 100.0)

        sbom_ana = self.client.get("/api/v1/analytics/sbom", headers=org_a_hdrs).json()
        self.assertEqual(sbom_ana["total_sbom_documents"], 1)
        self.assertEqual(sbom_ana["unresolved_components"], 1)

        # Prioritization ranks open KEV critical finding at #1 with explanation
        prio = self.client.get("/api/v1/analytics/prioritization", headers=org_a_hdrs).json()
        self.assertEqual(prio["total_open_evaluated"], 1)
        self.assertEqual(prio["ranked_findings"][0]["cve_id"], "CVE-2021-44228")

        # 8, 9, 10. Generate PDF, CSV & JSON reports and download each
        pdf_rpt = self.client.post(
            "/api/v1/reports/generate",
            headers=org_a_hdrs,
            json={"report_type": "EXECUTIVE_SECURITY_POSTURE", "export_format": "PDF"},
        )
        self.assertEqual(pdf_rpt.status_code, 201, pdf_rpt.text)
        pdf_dl = self.client.get(f"/api/v1/reports/{pdf_rpt.json()['id']}/download", headers=org_a_hdrs)
        self.assertEqual(pdf_dl.status_code, 200)
        self.assertTrue(pdf_dl.content.startswith(b"%PDF"))

        csv_rpt = self.client.post(
            "/api/v1/reports/generate",
            headers=org_a_hdrs,
            json={"report_type": "VULNERABILITY_ASSESSMENT", "export_format": "CSV"},
        )
        self.assertEqual(csv_rpt.status_code, 201)
        csv_dl = self.client.get(f"/api/v1/reports/{csv_rpt.json()['id']}/download", headers=org_a_hdrs)
        self.assertIn("CVE-2021-44228", csv_dl.content.decode("utf-8"))

        json_rpt = self.client.post(
            "/api/v1/reports/generate",
            headers=org_a_hdrs,
            json={"report_type": "THREAT_INTELLIGENCE", "export_format": "JSON"},
        )
        self.assertEqual(json_rpt.status_code, 201)
        json_dl = self.client.get(f"/api/v1/reports/{json_rpt.json()['id']}/download", headers=org_a_hdrs)
        parsed_json = json.loads(json_dl.content.decode("utf-8"))
        self.assertEqual(parsed_json["executive_summary"]["kev_exposure_count"], 1)
        self.assertIn("Download-only report artifact", parsed_json["metadata"]["delivery_note"])

        # 11. Weekly report schedule lifecycle: create, toggle, run, history, delete
        sched = self.client.post(
            "/api/v1/reports/schedules",
            headers=analyst_a_hdrs,
            json={
                "name": "Weekly CISO Posture",
                "report_type": "EXECUTIVE_SECURITY_POSTURE",
                "export_format": "PDF",
                "frequency": "WEEKLY",
            },
        )
        self.assertEqual(sched.status_code, 201, sched.text)
        sched_id = sched.json()["id"]
        self.assertEqual(sched.json()["delivery_status"], "DOWNLOAD_ONLY_NO_EMAIL_PROVIDER")

        run_res = self.client.post(f"/api/v1/reports/schedules/{sched_id}/run", headers=analyst_a_hdrs)
        self.assertEqual(run_res.status_code, 201)
        sched_hist = self.client.get(f"/api/v1/reports/schedules/{sched_id}/history", headers=org_a_hdrs).json()
        self.assertEqual(len(sched_hist), 1)

        tog_res = self.client.patch(
            f"/api/v1/reports/schedules/{sched_id}",
            headers=org_a_hdrs,
            json={"is_enabled": False},
        )
        self.assertFalse(tog_res.json()["is_enabled"])
        self.assertEqual(
            self.client.delete(f"/api/v1/reports/schedules/{sched_id}", headers=org_a_hdrs).status_code,
            200,
        )

        # 12. Verify Org B cross-organization isolation across dashboard & report downloads
        self.assertEqual(self.client.get("/api/v1/analytics/overview", headers=org_b_hdrs).json()["total_findings"], 0)
        self.assertEqual(self.client.get("/api/v1/reports/history", headers=org_b_hdrs).json()["total"], 0)
        self.assertEqual(self.client.get(f"/api/v1/reports/{pdf_rpt.json()['id']}", headers=org_b_hdrs).status_code, 404)
        self.assertEqual(self.client.get(f"/api/v1/reports/{pdf_rpt.json()['id']}/download", headers=org_b_hdrs).status_code, 404)

    def test_05_verify_exact_analytics_formulas_against_db(self):
        org_hdrs, admin_info = create_authenticated_headers(
            self.client,
            org_name="Metrics Formula Corp",
            role="ADMIN",
        )
        org_id = admin_info["org_id"]
        admin_id = admin_info["id"]

        # Anchor timestamps relative to midnight two days ago in UTC so day-bucketing assertions are deterministic
        now = time.time()
        base_day_ts = int(now // 86400) * 86400 - 2 * 86400 + 3600  # 01:00 UTC two days ago
        resolved_day_ts = base_day_ts + 86400  # 01:00 UTC yesterday (distinct UTC day)
        age_40d = now - 40 * 86400
        age_15d = now - 15 * 86400
        age_3d = now - 3 * 86400

        with self.test_db.SessionLocal() as db:
            a1 = AssetRecord(
                asset_id="ast-f5-prod-01",
                org_id=org_id,
                asset_name="Formula Prod API",
                asset_type="Server",
                environment="Production",
                business_criticality="Critical",
                criticality=0.95,
                internet_facing=True,
                contains_sensitive_data=True,
                status="ACTIVE",
            )
            a2 = AssetRecord(
                asset_id="ast-f5-stg-01",
                org_id=org_id,
                asset_name="Formula Staging Worker",
                asset_type="Container",
                environment="Staging",
                business_criticality="Medium",
                criticality=0.50,
                status="ACTIVE",
            )
            db.add_all([a1, a2])
            db.flush()

            # 3 verified/closed findings with durations 4h, 12h, 20h -> exact mean MTTR = 12.0, median MTTR = 12.0
            f_res_1 = FindingRecord(
                id="fnd-m-res-1",
                org_id=org_id,
                asset_id=a1.asset_id,
                cve_id="CVE-2024-9001",
                package_name="openssl",
                package_ecosystem="deb",
                installed_version="1.1.1k",
                fixed_version="1.1.1w",
                scanner_source="TRIVY",
                scanner_severity="CRITICAL",
                cvss_score=9.8,
                cvss_severity="CRITICAL",
                ml_predicted_severity="CRITICAL",
                epss_score=0.82,
                is_kev=True,
                contextual_risk_score=0.92,
                contextual_risk_band="CRITICAL",
                correlation_key="k-m-1",
                status="CLOSED",
                first_seen_at=base_day_ts,
                verified_at=resolved_day_ts - 20 * 3600,  # +4h from base_day_ts (same day as base_day_ts)
                closed_at=base_day_ts + 4 * 3600,
                sla_due_at=base_day_ts + 24 * 3600,
                sla_breached=False,
                provenance_json=json.dumps({"nvd_status": "LIVE", "epss_is_live_data": True, "epss_status": "LIVE"}),
            )
            f_res_2 = FindingRecord(
                id="fnd-m-res-2",
                org_id=org_id,
                asset_id=a1.asset_id,
                cve_id="CVE-2024-9002",
                package_name="curl",
                package_ecosystem="deb",
                installed_version="7.80.0",
                fixed_version="8.4.0",
                scanner_source="TRIVY",
                scanner_severity="HIGH",
                cvss_score=7.5,
                cvss_severity="HIGH",
                ml_predicted_severity="HIGH",
                epss_score=0.45,
                is_kev=False,
                contextual_risk_score=0.72,
                contextual_risk_band="HIGH",
                correlation_key="k-m-2",
                status="VERIFIED",
                first_seen_at=base_day_ts,
                verified_at=base_day_ts + 12 * 3600,  # +12h
                sla_due_at=base_day_ts + 7 * 86400,
                sla_breached=False,
                provenance_json=json.dumps({"nvd_status": "AVAILABLE", "epss_is_live_data": False, "epss_status": "CACHED"}),
            )
            f_res_3 = FindingRecord(
                id="fnd-m-res-3",
                org_id=org_id,
                asset_id=a2.asset_id,
                cve_id="CVE-2024-9003",
                package_name="zlib",
                package_ecosystem="apk",
                installed_version="1.2.11",
                fixed_version="1.2.13",
                scanner_source="GRYPE",
                scanner_severity="MEDIUM",
                cvss_score=5.3,
                cvss_severity="MEDIUM",
                ml_predicted_severity="MEDIUM",
                epss_score=0.15,
                is_kev=False,
                contextual_risk_score=0.45,
                contextual_risk_band="MODERATE",
                correlation_key="k-m-3",
                status="CLOSED",
                first_seen_at=base_day_ts,
                verified_at=base_day_ts + 20 * 3600,  # +20h
                closed_at=resolved_day_ts,          # closed_at only used for average_time_to_remediation_hours; verified_at is +20h
                sla_due_at=base_day_ts + 30 * 86400,
                sla_breached=False,
                provenance_json=json.dumps({"nvd_status": "STALE", "epss_is_live_data": False, "epss_status": "STALE"}),
            )

            # 1 ACCEPTED_RISK finding (must NOT count as verified/closed in MTTR)
            f_acc = FindingRecord(
                id="fnd-m-acc-1",
                org_id=org_id,
                asset_id=a2.asset_id,
                cve_id="CVE-2024-9004",
                package_name="bash",
                package_ecosystem="deb",
                installed_version="5.1",
                scanner_source="TRIVY",
                scanner_severity="LOW",
                cvss_score=3.1,
                cvss_severity="LOW",
                epss_score=0.02,
                is_kev=False,
                contextual_risk_score=0.20,
                contextual_risk_band="LOW",
                correlation_key="k-m-4",
                status="ACCEPTED_RISK",
                first_seen_at=age_15d,
                provenance_json=json.dumps({"nvd_status": "UNAVAILABLE", "epss_status": "UNAVAILABLE"}),
            )

            # 3 OPEN findings with known ages (40d -> gt_30d, 15d -> 8_to_30d, 3d -> 1_to_7d) + 1 SLA breach
            f_open_old = FindingRecord(
                id="fnd-m-open-40d",
                org_id=org_id,
                asset_id=a1.asset_id,
                cve_id="CVE-2024-9005",
                package_name="nginx",
                package_ecosystem="deb",
                installed_version="1.20.0",
                scanner_source="TRIVY",
                scanner_severity="CRITICAL",
                cvss_score=9.1,
                cvss_severity="CRITICAL",
                is_kev=True,
                contextual_risk_score=0.88,
                contextual_risk_band="CRITICAL",
                correlation_key="k-m-5",
                status="IN_PROGRESS",
                first_seen_at=age_40d,
                sla_due_at=now - 10 * 86400,
                sla_breached=True,
                provenance_json=json.dumps({"nvd_status": "AVAILABLE", "epss_status": "CACHED"}),
            )
            f_open_mid = FindingRecord(
                id="fnd-m-open-15d",
                org_id=org_id,
                asset_id=a1.asset_id,
                cve_id="CVE-2024-9006",
                package_name="redis",
                package_ecosystem="deb",
                installed_version="6.2.1",
                fixed_version="6.2.14",
                scanner_source="GRYPE",
                scanner_severity="HIGH",
                cvss_score=7.8,
                cvss_severity="HIGH",
                epss_score=0.60,
                is_kev=False,
                contextual_risk_score=0.75,
                contextual_risk_band="HIGH",
                correlation_key="k-m-6",
                status="ASSIGNED",
                first_seen_at=age_15d,
                sla_due_at=now + 5 * 86400,
                sla_breached=False,
                provenance_json=json.dumps({"nvd_status": "UNAVAILABLE", "epss_status": "UNAVAILABLE"}),
            )
            f_open_new = FindingRecord(
                id="fnd-m-open-3d",
                org_id=org_id,
                asset_id=a2.asset_id,
                cve_id="CVE-2024-9007",
                package_name="pyyaml",
                package_ecosystem="pypi",
                installed_version="5.3",
                fixed_version="6.0",
                scanner_source="GRYPE",
                scanner_severity="MEDIUM",
                cvss_score=5.5,
                cvss_severity="MEDIUM",
                epss_score=None,
                is_kev=False,
                contextual_risk_score=0.52,
                contextual_risk_band="MODERATE",
                correlation_key="k-m-7",
                status="DISCOVERED",
                first_seen_at=age_3d,
                sla_due_at=now + 20 * 86400,
                sla_breached=False,
                provenance_json=json.dumps({}),
            )
            db.add_all([f_res_1, f_res_2, f_res_3, f_acc, f_open_old, f_open_mid, f_open_new])
            db.flush()

            # Discovery->Assignment (+2h on f_res_1, +6h on f_res_2) => avg 4.0h
            # Assignment->Verification (f_res_1: 4h-2h=2h, f_res_2: 12h-6h=6h) => avg 4.0h
            asg1 = RemediationAssignmentRecord(
                org_id=org_id,
                finding_id=f_res_1.id,
                assignee_user_id=admin_id,
                assigned_by_user_id=admin_id,
                created_at=base_day_ts + 2 * 3600,
            )
            asg2 = RemediationAssignmentRecord(
                org_id=org_id,
                finding_id=f_res_2.id,
                assignee_user_id=admin_id,
                assigned_by_user_id=admin_id,
                created_at=base_day_ts + 6 * 3600,
            )
            db.add_all([asg1, asg2])

            # Verification outcomes: 1 passed + 1 failed => 50.0%
            ver_ok = VerificationRecord(
                org_id=org_id,
                finding_id=f_res_1.id,
                verified_by_user_id=admin_id,
                method="MANUAL",
                outcome="VERIFIED_FIXED",
                note="Confirmed patched package.",
                created_at=base_day_ts + 4 * 3600,
            )
            ver_fail = VerificationRecord(
                org_id=org_id,
                finding_id=f_open_old.id,
                verified_by_user_id=admin_id,
                method="SCANNER",
                outcome="STILL_VULNERABLE",
                note="Vulnerable version still detected.",
                created_at=resolved_day_ts,
            )
            db.add_all([ver_ok, ver_fail])

            # 1 REOPENED activity on f_open_old (1 out of 7 findings => 14.29%)
            reopen_act = RemediationActivityRecord(
                org_id=org_id,
                finding_id=f_open_old.id,
                actor_user_id=admin_id,
                activity_type="STATUS_TRANSITION",
                from_status="VERIFIED",
                to_status="REOPENED",
                summary="Regression detected",
                created_at=resolved_day_ts,
            )
            db.add(reopen_act)

            # SBOM repeated vulnerable dependency across 2 assets/SBOMs
            job_sbom = IngestionJobRecord(
                org_id=org_id,
                asset_id=a1.asset_id,
                uploaded_by_user_id=admin_id,
                ingestion_type="SBOM_CYCLONEDX",
                source_name="CycloneDX",
                filename="formula-sbom.json",
                file_hash="a" * 64,
                file_size_bytes=512,
                processing_status="Completed",
            )
            db.add(job_sbom)
            db.flush()

            doc1 = SBOMDocumentRecord(
                org_id=org_id,
                asset_id=a1.asset_id,
                ingestion_job_id=job_sbom.id,
                sbom_format="CycloneDX",
                spec_version="1.5",
                document_name="api-sbom",
                component_count=2,
                vulnerable_component_count=1,
            )
            doc2 = SBOMDocumentRecord(
                org_id=org_id,
                asset_id=a2.asset_id,
                ingestion_job_id=job_sbom.id,
                sbom_format="SPDX",
                spec_version="2.3",
                document_name="worker-sbom",
                component_count=2,
                vulnerable_component_count=1,
            )
            db.add_all([doc1, doc2])
            db.flush()

            c1 = SBOMComponentRecord(
                sbom_id=doc1.id,
                org_id=org_id,
                asset_id=a1.asset_id,
                name="log4j-core",
                version="2.14.1",
                ecosystem="maven",
                match_status="MATCHED_VULNERABLE",
                match_method="CPE_VERSION",
                match_confidence=0.95,
            )
            c2 = SBOMComponentRecord(
                sbom_id=doc2.id,
                org_id=org_id,
                asset_id=a2.asset_id,
                name="log4j-core",
                version="2.14.1",
                ecosystem="maven",
                match_status="MATCHED_VULNERABLE",
                match_method="CPE_VERSION",
                match_confidence=0.95,
            )
            c3 = SBOMComponentRecord(
                sbom_id=doc1.id,
                org_id=org_id,
                asset_id=a1.asset_id,
                name="internal-lib",
                version="0.1.0",
                ecosystem="pypi",
                match_status="UNRESOLVED",
                resolution_reason="No CPE or PURL advisory mapping found",
            )
            db.add_all([c1, c2, c3])
            db.commit()

        # Verify overview KPIs
        ov = self.client.get("/api/v1/analytics/overview", headers=org_hdrs).json()
        self.assertEqual(ov["total_assets"], 2)
        self.assertEqual(ov["total_findings"], 7)
        self.assertEqual(ov["open_findings"], 3)
        self.assertEqual(ov["verified_fixes"], 3)
        self.assertEqual(ov["accepted_risks"], 1)
        self.assertEqual(ov["kev_listed_findings"], 2)
        self.assertEqual(ov["high_epss_findings"], 2)
        self.assertEqual(ov["sla_breaches"], 1)
        self.assertEqual(ov["unresolved_sbom_components"], 1)

        # Verify exact advanced remediation formulas
        rem = self.client.get("/api/v1/analytics/remediation", headers=org_hdrs).json()
        self.assertEqual(rem["total_findings"], 7)
        self.assertEqual(rem["total_open_findings"], 3)
        self.assertEqual(rem["verified_fixes_count"], 3)
        self.assertEqual(rem["accepted_risks_count"], 1)
        self.assertEqual(rem["mttr_hours"], 12.0)
        self.assertEqual(rem["median_time_to_remediate_hours"], 12.0)
        self.assertEqual(rem["avg_discovery_to_assignment_hours"], 4.0)
        self.assertEqual(rem["avg_assignment_to_verification_hours"], 4.0)
        self.assertEqual(rem["verification_attempts_count"], 2)
        self.assertEqual(rem["verification_success_rate_percentage"], 50.0)
        self.assertEqual(rem["reopened_count"], 1)
        self.assertEqual(rem["reopened_finding_rate_percentage"], round((1 / 7) * 100.0, 2))
        self.assertEqual(rem["sla_tracked_count"], 6)
        self.assertEqual(rem["sla_breached_count"], 1)
        self.assertEqual(rem["sla_breach_rate_percentage"], round((1 / 6) * 100.0, 2))
        self.assertEqual(rem["open_findings_by_age"]["gt_30d"], 1)
        self.assertEqual(rem["open_findings_by_age"]["8_to_30d"], 1)
        self.assertEqual(rem["open_findings_by_age"]["1_to_7d"], 1)

        # Verify SBOM repeated vulnerable dependencies
        sbom = self.client.get("/api/v1/analytics/sbom", headers=org_hdrs).json()
        self.assertEqual(sbom["total_sbom_documents"], 2)
        self.assertEqual(sbom["total_components"], 3)
        self.assertEqual(sbom["components_with_known_cves"], 2)
        self.assertEqual(sbom["unresolved_components"], 1)
        self.assertEqual(len(sbom["repeated_vulnerable_dependencies"]), 1)
        rep = sbom["repeated_vulnerable_dependencies"][0]
        self.assertEqual(rep["package_name"], "log4j-core")
        self.assertEqual(rep["occurrences"], 2)
        self.assertEqual(rep["affected_assets_count"], 2)

        # Verify Threat Intel freshness breakdown (LIVE / CACHED / STALE / UNAVAILABLE)
        ti = self.client.get("/api/v1/analytics/threat-intelligence", headers=org_hdrs).json()
        self.assertEqual(ti["finding_intel_freshness"]["LIVE"], 1)
        self.assertEqual(ti["finding_intel_freshness"]["CACHED"], 2)
        self.assertEqual(ti["finding_intel_freshness"]["STALE"], 1)
        self.assertEqual(ti["finding_intel_freshness"]["UNAVAILABLE"], 3)
        self.assertEqual(ti["vulnerabilities_with_known_fix"], 5)
        self.assertEqual(ti["vulnerabilities_without_known_fix"], 2)

        # Verify UTC Risk Trends buckets separate discovery vs resolution days cleanly
        trends = self.client.get("/api/v1/analytics/risk-trends", headers=org_hdrs).json()
        self.assertEqual(trends["timezone"], "UTC")
        by_day = {row["date"]: row for row in trends["series"]}
        disc_day = time.strftime("%Y-%m-%d", time.gmtime(base_day_ts))
        res_day = time.strftime("%Y-%m-%d", time.gmtime(resolved_day_ts))
        self.assertEqual(by_day[disc_day]["new_findings"], 3)
        self.assertEqual(by_day[disc_day]["resolved_findings"], 3)
        self.assertEqual(by_day[res_day]["reopened_findings"], 1)

    def test_06_all_eight_report_types_and_date_filters(self):
        admin_hdrs, admin_info = create_authenticated_headers(
            self.client,
            org_name="All Reports Corp",
            role="ADMIN",
        )
        org_id = admin_info["org_id"]
        now = time.time()
        with self.test_db.SessionLocal() as db:
            db.add(
                AssetRecord(
                    asset_id="ast-rpt-01",
                    org_id=org_id,
                    asset_name="Report Target Server",
                    environment="Production",
                    business_criticality="Critical",
                    criticality=0.9,
                    status="ACTIVE",
                )
            )
            db.add(
                FindingRecord(
                    id="fnd-rpt-old",
                    org_id=org_id,
                    asset_id="ast-rpt-01",
                    cve_id="CVE-2023-1111",
                    package_name="tar",
                    installed_version="1.30",
                    scanner_source="TRIVY",
                    scanner_severity="MEDIUM",
                    cvss_score=5.0,
                    cvss_severity="MEDIUM",
                    contextual_risk_score=0.45,
                    contextual_risk_band="MODERATE",
                    correlation_key="k-rpt-old",
                    status="DISCOVERED",
                    first_seen_at=now - 20 * 86400,
                )
            )
            db.add(
                FindingRecord(
                    id="fnd-rpt-new",
                    org_id=org_id,
                    asset_id="ast-rpt-01",
                    cve_id="CVE-2024-2222",
                    package_name="openssl",
                    installed_version="3.0.1",
                    fixed_version="3.0.13",
                    scanner_source="TRIVY",
                    scanner_severity="CRITICAL",
                    cvss_score=9.8,
                    cvss_severity="CRITICAL",
                    is_kev=True,
                    epss_score=0.91,
                    contextual_risk_score=0.95,
                    contextual_risk_band="CRITICAL",
                    correlation_key="k-rpt-new",
                    status="DISCOVERED",
                    first_seen_at=now - 1 * 86400,
                )
            )
            db.commit()

        # Verify date filter narrows overview/severity accurately
        recent_ov = self.client.get(
            f"/api/v1/analytics/overview?start_ts={now - 5 * 86400}&end_ts={now}",
            headers=admin_hdrs,
        )
        self.assertEqual(recent_ov.status_code, 200)
        self.assertEqual(recent_ov.json()["total_findings"], 1)

        # Invalid date range rejected safely
        bad_range = self.client.get(
            f"/api/v1/analytics/overview?start_ts={now}&end_ts={now - 100}",
            headers=admin_hdrs,
        )
        self.assertEqual(bad_range.status_code, 422)

        catalogue = self.client.get("/api/v1/reports", headers=admin_hdrs).json()
        self.assertEqual(len(catalogue), 8)

        for item in catalogue:
            rtype = item["report_type"]
            pdf_res = self.client.post(
                "/api/v1/reports/generate",
                headers=admin_hdrs,
                json={"report_type": rtype, "export_format": "PDF"},
            )
            self.assertEqual(pdf_res.status_code, 201, f"{rtype} PDF failed: {pdf_res.text}")
            dl_pdf = self.client.get(f"/api/v1/reports/{pdf_res.json()['id']}/download", headers=admin_hdrs)
            self.assertEqual(dl_pdf.status_code, 200)
            self.assertTrue(dl_pdf.content.startswith(b"%PDF"))

            json_res = self.client.post(
                "/api/v1/reports/generate",
                headers=admin_hdrs,
                json={"report_type": rtype, "export_format": "JSON"},
            )
            self.assertEqual(json_res.status_code, 201, f"{rtype} JSON failed: {json_res.text}")
            dl_json = self.client.get(f"/api/v1/reports/{json_res.json()['id']}/download", headers=admin_hdrs)
            parsed = json.loads(dl_json.content.decode("utf-8"))
            self.assertEqual(parsed["metadata"]["report_type"], rtype)
            self.assertIn("kpi_definitions", parsed["metadata"])
