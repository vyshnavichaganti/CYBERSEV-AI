import io
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.db.models import IngestionJobRecord
from backend.app.main import app
from backend.app.services.ingestion_service import (
    execute_sbom_ingestion_job,
    execute_scan_ingestion_job,
    recover_interrupted_ingestion_jobs,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class TestPersistenceAndSessionContinuity(unittest.TestCase):
    def setUp(self):
        self.temp_uploads = tempfile.mkdtemp(prefix="cybersev_persist_uploads_")
        self._prev_upload_dir = os.environ.get("UPLOAD_STORAGE_DIR")
        self._prev_storage_backend = os.environ.get("STORAGE_BACKEND")
        os.environ["UPLOAD_STORAGE_DIR"] = self.temp_uploads
        os.environ["STORAGE_BACKEND"] = "local"

    def tearDown(self):
        if self._prev_upload_dir is None:
            os.environ.pop("UPLOAD_STORAGE_DIR", None)
        else:
            os.environ["UPLOAD_STORAGE_DIR"] = self._prev_upload_dir
        if self._prev_storage_backend is None:
            os.environ.pop("STORAGE_BACKEND", None)
        else:
            os.environ["STORAGE_BACKEND"] = self._prev_storage_backend
        shutil.rmtree(self.temp_uploads, ignore_errors=True)

    def test_01_auth_refresh_preserves_existing_organization_and_rejects_unauthenticated(self):
        db_ctx = IsolatedTestDatabase()
        try:
            with TestClient(app) as client:
                unauth = client.post("/api/v1/auth/refresh")
                self.assertEqual(unauth.status_code, 401)

                headers, user_info = create_authenticated_headers(client, role="ADMIN")
                refreshed = client.post("/api/v1/auth/refresh", headers=headers)
                self.assertEqual(refreshed.status_code, 200)
                body = refreshed.json()
                self.assertEqual(body["user"]["id"], user_info["id"])
                self.assertEqual(body["user"]["org_id"], user_info["org_id"])
                self.assertTrue(body["access_token"])

                new_headers = {"Authorization": f"Bearer {body['access_token']}"}
                me = client.get("/api/v1/auth/me", headers=new_headers)
                self.assertEqual(me.status_code, 200)
                self.assertEqual(me.json()["org_id"], user_info["org_id"])
        finally:
            db_ctx.close()

    def test_02_recover_interrupted_jobs_and_retry_stale_processing_job(self):
        db_ctx = IsolatedTestDatabase()
        try:
            with TestClient(app) as client:
                headers, _ = create_authenticated_headers(client, role="ADMIN")
                trivy_payload = {
                    "SchemaVersion": 2,
                    "ArtifactName": "api-gw:v1",
                    "ArtifactType": "container_image",
                    "Results": [
                        {
                            "Target": "api-gw:v1 (ubuntu 22.04)",
                            "Vulnerabilities": [
                                {
                                    "VulnerabilityID": "CVE-2021-44228",
                                    "PkgName": "log4j-core",
                                    "InstalledVersion": "2.14.1",
                                    "FixedVersion": "2.17.1",
                                    "Severity": "CRITICAL",
                                    "Title": "Log4Shell",
                                    "Description": "Apache Log4j2 JNDI remote code execution vulnerability.",
                                }
                            ],
                        }
                    ],
                }
                with patch("backend.app.api.routes.scans.execute_scan_ingestion_job"):
                    up = client.post(
                        "/api/v1/scans/trivy",
                        headers=headers,
                        files={"file": ("trivy.json", io.BytesIO(json.dumps(trivy_payload).encode()), "application/json")},
                    )
                self.assertEqual(up.status_code, 202)
                job_id = up.json()["id"]

                # Simulate server restart leaving job stuck in Processing > 180s ago
                db = db_ctx.SessionLocal()
                try:
                    rec = db.query(IngestionJobRecord).filter(IngestionJobRecord.id == job_id).first()
                    rec.processing_status = "Processing"
                    rec.updated_at = time.time() - 300.0
                    db.commit()

                    recovered = recover_interrupted_ingestion_jobs(db, stale_after_seconds=180.0)
                    self.assertEqual(recovered, 1)
                    db.refresh(rec)
                    self.assertEqual(rec.processing_status, "Failed")
                    self.assertIn("interrupted by a server restart", rec.error_summary)
                finally:
                    db.close()

                # Retry executes from stored artifact without re-uploading
                with patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", return_value={}), patch(
                    "src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", return_value={}
                ):
                    retry_resp = client.post(f"/api/v1/scans/{job_id}/retry", headers=headers)
                    self.assertEqual(retry_resp.status_code, 202)

                status_resp = client.get(f"/api/v1/scans/{job_id}", headers=headers)
                err_resp = client.get(f"/api/v1/scans/{job_id}/errors", headers=headers)
                self.assertEqual(status_resp.status_code, 200)
                self.assertEqual(status_resp.json()["processing_status"], "Completed", err_resp.text)
                self.assertEqual(status_resp.json()["accepted_records"], 1)
        finally:
            db_ctx.close()

    def test_03_full_relogin_persistence_and_cross_org_isolation(self):
        db_ctx = IsolatedTestDatabase()
        try:
            trivy_payload = {
                "SchemaVersion": 2,
                "ArtifactName": "checkout-svc:1.0",
                "ArtifactType": "container_image",
                "Results": [
                    {
                        "Target": "checkout-svc:1.0",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2023-25690",
                                "PkgName": "apache2",
                                "InstalledVersion": "2.4.55",
                                "FixedVersion": "2.4.56",
                                "Severity": "CRITICAL",
                                "Title": "HTTP Request Splitting",
                                "Description": "Apache HTTP Server request smuggling vulnerability.",
                            }
                        ],
                    }
                ],
            }
            sbom_payload = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"component": {"name": "checkout-svc"}},
                "components": [
                    {
                        "name": "apache2",
                        "version": "2.4.55",
                        "purl": "pkg:deb/debian/apache2@2.4.55",
                    }
                ],
            }

            with patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", return_value={}), patch(
                "src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", return_value={}
            ):
                # Session 1 (Org A): register org + asset + Trivy + SBOM + remediation + report
                with TestClient(app) as client1:
                    reg_a = client1.post(
                        "/api/v1/auth/register",
                        json={
                            "organization_name": "PersistOrgAlpha",
                            "email": "alpha-admin@example.com",
                            "full_name": "Alpha Admin",
                            "password": "StrongPassword123!",
                        },
                    )
                    self.assertEqual(reg_a.status_code, 201)
                    headers_a = {"Authorization": f"Bearer {reg_a.json()['access_token']}"}

                    ast_resp = client1.post(
                        "/api/v1/assets",
                        headers=headers_a,
                        json={
                            "asset_id": "ASSET-ALPHA-01",
                            "asset_name": "Checkout API",
                            "asset_type": "Container",
                            "environment": "Production",
                            "business_criticality": "Critical",
                            "internet_facing": True,
                        },
                    )
                    self.assertEqual(ast_resp.status_code, 201)

                    scan_resp = client1.post(
                        "/api/v1/scans/trivy",
                        headers=headers_a,
                        data={"asset_id": "ASSET-ALPHA-01"},
                        files={"file": ("trivy.json", io.BytesIO(json.dumps(trivy_payload).encode()), "application/json")},
                    )
                    self.assertEqual(scan_resp.status_code, 202)
                    scan_id = scan_resp.json()["id"]

                    sbom_resp = client1.post(
                        "/api/v1/sbom/upload",
                        headers=headers_a,
                        data={"asset_id": "ASSET-ALPHA-01"},
                        files={"file": ("sbom.json", io.BytesIO(json.dumps(sbom_payload).encode()), "application/json")},
                    )
                    self.assertEqual(sbom_resp.status_code, 202)

                    findings_list = client1.get("/api/v1/findings", headers=headers_a).json()["items"]
                    self.assertEqual(len(findings_list), 1, client1.get(f"/api/v1/scans/{scan_id}/errors", headers=headers_a).text)
                    finding_id = findings_list[0]["id"]

                    tr_triage = client1.post(
                        f"/api/v1/findings/{finding_id}/transition",
                        headers=headers_a,
                        json={"target_status": "TRIAGED", "reason": "Confirmed in staging"},
                    )
                    self.assertEqual(tr_triage.status_code, 200, tr_triage.text)

                    tr_resp = client1.post(
                        f"/api/v1/findings/{finding_id}/transition",
                        headers=headers_a,
                        json={"target_status": "IN_PROGRESS", "reason": "Patch rollout started"},
                    )
                    self.assertEqual(tr_resp.status_code, 200, tr_resp.text)

                    rpt_resp = client1.post(
                        "/api/v1/reports/generate",
                        headers=headers_a,
                        json={"report_type": "EXECUTIVE_SECURITY_POSTURE", "export_format": "JSON", "filters": {}},
                    )
                    self.assertEqual(rpt_resp.status_code, 201)
                    report_id = rpt_resp.json()["id"]

                # Session 2 (Reopen & Relogin into Org A + Verify Org B isolation)
                with TestClient(app) as client2:
                    login_a = client2.post(
                        "/api/v1/auth/login",
                        json={"email": "alpha-admin@example.com", "password": "StrongPassword123!"},
                    )
                    self.assertEqual(login_a.status_code, 200)
                    h_relogin = {"Authorization": f"Bearer {login_a.json()['access_token']}"}

                    self.assertEqual(client2.get("/api/v1/assets/paged", headers=h_relogin).json()["total"], 1)
                    scans_after = client2.get("/api/v1/scans", headers=h_relogin).json()
                    self.assertEqual(scans_after["total"], 2)
                    self.assertTrue(any(j["id"] == scan_id and j["processing_status"] == "Completed" for j in scans_after["items"]))

                    sboms_after = client2.get("/api/v1/sbom", headers=h_relogin).json()
                    self.assertEqual(sboms_after["total"], 1)
                    self.assertEqual(sboms_after["items"][0]["component_count"], 1)

                    finding_after = client2.get(f"/api/v1/findings/{finding_id}", headers=h_relogin).json()
                    self.assertEqual(finding_after["status"], "IN_PROGRESS")

                    hist_after = client2.get("/api/v1/reports/history", headers=h_relogin).json()
                    self.assertEqual(hist_after["total"], 1)
                    dl = client2.get(f"/api/v1/reports/{report_id}/download", headers=h_relogin)
                    self.assertEqual(dl.status_code, 200)
                    self.assertIn("PersistOrgAlpha", dl.text)

                    logs_after = client2.get("/api/v1/audit-logs", headers=h_relogin).json()
                    self.assertGreaterEqual(len(logs_after), 4)

                    # Org B must NOT see or download Org A resources
                    reg_b = client2.post(
                        "/api/v1/auth/register",
                        json={
                            "organization_name": "PersistOrgBeta",
                            "email": "beta-admin@example.com",
                            "full_name": "Beta Admin",
                            "password": "StrongPassword123!",
                        },
                    )
                    self.assertEqual(reg_b.status_code, 201)
                    h_b = {"Authorization": f"Bearer {reg_b.json()['access_token']}"}
                    self.assertEqual(client2.get("/api/v1/assets/paged", headers=h_b).json()["total"], 0)
                    self.assertEqual(client2.get("/api/v1/scans", headers=h_b).json()["total"], 0)
                    self.assertEqual(client2.get("/api/v1/sbom", headers=h_b).json()["total"], 0)
                    self.assertEqual(client2.get("/api/v1/findings", headers=h_b).json()["total"], 0)
                    self.assertEqual(client2.get("/api/v1/reports/history", headers=h_b).json()["total"], 0)
                    self.assertEqual(client2.get(f"/api/v1/reports/{report_id}/download", headers=h_b).status_code, 404)
                    self.assertEqual(client2.get(f"/api/v1/scans/{scan_id}", headers=h_b).status_code, 404)
                    self.assertEqual(client2.get(f"/api/v1/findings/{finding_id}", headers=h_b).status_code, 404)
        finally:
            db_ctx.close()

    def test_04_frontend_proxy_and_polling_contracts(self):
        repo_root = Path(__file__).resolve().parents[1]
        proxy_src = (repo_root / "frontend" / "src" / "app" / "api" / "v1" / "[...path]" / "route.ts").read_text(
            encoding="utf-8"
        )
        self.assertIn("cache: 'no-store'", proxy_src)
        self.assertIn("Cache-Control", proxy_src)

        scans_src = (repo_root / "frontend" / "src" / "app" / "scans" / "page.tsx").read_text(encoding="utf-8")
        self.assertIn("hasActiveJobs", scans_src)

        sbom_src = (repo_root / "frontend" / "src" / "app" / "sbom" / "page.tsx").read_text(encoding="utf-8")
        self.assertIn("hasActiveSbomJobs", sbom_src)
        self.assertIn("fetchScans", sbom_src)


if __name__ == "__main__":
    unittest.main()
