"""
CYBERSEV-AI Phase 6 Production Readiness, Security Validation & End-to-End Audit Tests.
All tests run cleanly against an isolated temporary SQLite DB (`IsolatedTestDatabase`)
and temporary upload storage without mutating `data/cybersev.db`.
"""
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.core.config import Settings
from backend.app.core.logging import sanitize_log_dict
from backend.app.dependencies.model import get_inference_pipeline
from backend.app.main import app
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _fake_nvd_get_cve(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "description": "Remote heap buffer overflow in HTTP parser permits arbitrary code execution.",
        "cvss_score": 9.8 if cve_id == "CVE-2021-44228" else 7.5,
        "cvss_severity": "CRITICAL" if cve_id == "CVE-2021-44228" else "HIGH",
        "cpe_vendor": "apache",
        "cpe_product": "log4j" if cve_id == "CVE-2021-44228" else "openssl",
        "cwe_id": "CWE-502",
        "source": "TEST_FIXTURE_NVD",
        "availability_status": "AVAILABLE",
        "last_updated_at": "2026-12-01T00:00:00Z",
    }


def _fake_epss_batch(self, cve_ids):
    return {
        str(c).strip().upper(): {
            "epss_score": 0.94 if "44228" in str(c) else 0.35,
            "epss_percentile": 0.99,
            "source": "TEST_FIXTURE_EPSS",
            "status": "CACHED",
            "is_live_data": False,
        }
        for c in cve_ids
    }


class TestPhase6ProductionAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_uploads = tempfile.mkdtemp(prefix="cybersev_phase6_uploads_")
        cls._upload_patch = patch("backend.app.services.upload_security.UPLOAD_BASE_DIR", cls.tmp_uploads)
        cls._upload_patch.start()
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()
        cls._upload_patch.stop()
        shutil.rmtree(cls.tmp_uploads, ignore_errors=True)

    def test_01_production_config_rejects_missing_or_weak_secrets_and_wildcard_cors(self):
        with patch.dict(
            os.environ,
            {
                "ENVIRONMENT": "production",
                "ALLOW_INSECURE_DEV_DEFAULTS": "false",
                "JWT_SECRET_KEY": "",
                "CORS_ALLOWED_ORIGINS": "https://app.cybersev.example",
            },
            clear=False,
        ):
            with self.assertRaises(ValueError):
                Settings.from_env().validate_configuration()

        with patch.dict(
            os.environ,
            {
                "ENVIRONMENT": "production",
                "ALLOW_INSECURE_DEV_DEFAULTS": "false",
                "JWT_SECRET_KEY": "cybersev-dev-only-override-in-prod-env",
                "CORS_ALLOWED_ORIGINS": "https://app.cybersev.example",
            },
            clear=False,
        ):
            with self.assertRaises(ValueError):
                Settings.from_env().validate_configuration()

        with patch.dict(
            os.environ,
            {
                "ENVIRONMENT": "production",
                "ALLOW_INSECURE_DEV_DEFAULTS": "false",
                "JWT_SECRET_KEY": "short-secret",
                "CORS_ALLOWED_ORIGINS": "https://app.cybersev.example",
            },
            clear=False,
        ):
            with self.assertRaises(ValueError):
                Settings.from_env().validate_configuration()

        with patch.dict(
            os.environ,
            {
                "ENVIRONMENT": "production",
                "ALLOW_INSECURE_DEV_DEFAULTS": "false",
                "JWT_SECRET_KEY": "a-very-strong-production-secret-key-with-more-than-32-chars",
                "CORS_ALLOWED_ORIGINS": "*",
            },
            clear=False,
        ):
            with self.assertRaises(ValueError):
                Settings.from_env().validate_configuration()

        with patch.dict(
            os.environ,
            {
                "ENVIRONMENT": "production",
                "ALLOW_INSECURE_DEV_DEFAULTS": "false",
                "JWT_SECRET_KEY": "a-very-strong-production-secret-key-with-more-than-32-chars",
                "CORS_ALLOWED_ORIGINS": "https://app.cybersev.example",
            },
            clear=False,
        ):
            cfg = Settings.from_env()
            cfg.validate_configuration()
            self.assertEqual(cfg.ENVIRONMENT, "production")
            self.assertFalse(cfg.ENABLE_API_DOCS)

    def test_02_security_headers_log_redaction_and_readiness_db_probe(self):
        ready = self.client.get("/api/v1/ready")
        self.assertEqual(ready.status_code, 200, ready.text)
        data = ready.json()
        self.assertEqual(data["status"], "READY")
        self.assertTrue(data["readiness_checks"]["database_connected"])
        self.assertTrue(data["readiness_checks"]["pipeline_initialized"])
        self.assertTrue(data["readiness_checks"]["storage_accessible"])
        self.assertTrue(data["details"]["database"]["connected"])

        # Hardened response security headers
        self.assertEqual(ready.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(ready.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("Permissions-Policy", ready.headers)
        self.assertIn("Content-Security-Policy", ready.headers)

        # Auth route sets no-store cache headers
        bad_login = self.client.post(
            "/api/v1/auth/login",
            json={"email": "nonexistent@example.com", "password": "WrongPassword!1"},
        )
        self.assertIn("no-store", bad_login.headers.get("Cache-Control", ""))

        # Structured log redaction
        redacted = sanitize_log_dict(
            {
                "endpoint": "/api/v1/auth/login",
                "password": "SuperSecretPassword!",
                "token": "jwt.token.here",
                "api_key": "nvd-key",
                "database_url": "postgresql://user:pass@host/db",
            }
        )
        self.assertEqual(redacted["endpoint"], "/api/v1/auth/login")
        self.assertEqual(redacted["password"], "[REDACTED]")
        self.assertEqual(redacted["token"], "[REDACTED]")
        self.assertEqual(redacted["api_key"], "[REDACTED]")
        self.assertEqual(redacted["database_url"], "[REDACTED]")

    def test_03_rate_limit_anti_spoofing_auth_bucket_and_payload_size(self):
        from backend.app.core.config import settings

        # Oversized Content-Length rejected cleanly before body processing
        oversized = self.client.post(
            "/api/v1/predict",
            content=b"{}",
            headers={"Content-Type": "application/json", "Content-Length": str(settings.MAX_JSON_BODY_BYTES + 100)},
        )
        self.assertEqual(oversized.status_code, 413)

        # Auth limiter ignores forged X-Forwarded-For when TRUST_PROXY_HEADERS=False
        orig_auth_limit = settings.AUTH_RATE_LIMIT_REQUESTS
        orig_trust = settings.TRUST_PROXY_HEADERS
        try:
            settings.AUTH_RATE_LIMIT_REQUESTS = 3
            settings.TRUST_PROXY_HEADERS = False

            # Clear middleware auth bucket cleanly for test determinism
            mw = app.middleware_stack
            while mw is not None:
                if hasattr(mw, "auth_requests"):
                    mw.auth_requests.clear()
                    break
                mw = getattr(mw, "app", None)

            statuses = []
            for idx in range(4):
                res = self.client.post(
                    "/api/v1/auth/login",
                    json={"email": "nobody@example.com", "password": "BadPassword!123"},
                    headers={"X-Forwarded-For": f"198.51.100.{idx + 10}"},
                )
                statuses.append(res.status_code)
            self.assertEqual(statuses[:3], [401, 401, 401])
            self.assertEqual(statuses[3], 429)
        finally:
            settings.AUTH_RATE_LIMIT_REQUESTS = orig_auth_limit
            settings.TRUST_PROXY_HEADERS = orig_trust
            mw = app.middleware_stack
            while mw is not None:
                if hasattr(mw, "auth_requests"):
                    mw.auth_requests.clear()
                    break
                mw = getattr(mw, "app", None)

    def test_04_upload_magic_bytes_rejection(self):
        hdrs, _ = create_authenticated_headers(self.client, org_name="Magic Bytes Org", role="ADMIN")
        asset = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={
                "asset_name": "evidence-host",
                "asset_type": "Server",
                "environment": "Production",
                "business_criticality": "High",
            },
        )
        self.assertEqual(asset.status_code, 201)

        with patch("backend.app.services.ingestion_service.NVDClient.get_cve", _fake_nvd_get_cve), patch(
            "backend.app.services.ingestion_service.EPSSClient.get_batch_epss", _fake_epss_batch
        ):
            trivy = {
                "SchemaVersion": 2,
                "ArtifactName": "evidence-host",
                "Results": [
                    {
                        "Target": "pkg",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2023-5001",
                                "PkgName": "curl",
                                "InstalledVersion": "7.80",
                                "FixedVersion": "8.0",
                                "Severity": "HIGH",
                                "Title": "Curl overflow",
                                "Description": "Heap overflow in curl parser.",
                            }
                        ],
                    }
                ],
            }
            scan = self.client.post(
                "/api/v1/scans/trivy",
                headers=hdrs,
                files={"file": ("trivy.json", io.BytesIO(json.dumps(trivy).encode()), "application/json")},
            )
            self.assertEqual(scan.status_code, 202)

        finding_id = self.client.get("/api/v1/findings", headers=hdrs).json()["items"][0]["id"]

        # Disguised executable masquerading as .pdf must be rejected by magic-byte header validation
        bad_pdf = self.client.post(
            f"/api/v1/findings/{finding_id}/evidence",
            headers=hdrs,
            data={"explanation": "Disguised payload upload test.", "submit_for_verification": "false"},
            files={"file": ("fake_report.pdf", io.BytesIO(b"MZ_NOT_A_PDF_HEADER"), "application/pdf")},
        )
        self.assertEqual(bad_pdf.status_code, 400)

        # Valid %PDF- header is accepted safely
        good_pdf = self.client.post(
            f"/api/v1/findings/{finding_id}/evidence",
            headers=hdrs,
            data={"explanation": "Verified patch release notes PDF.", "submit_for_verification": "false"},
            files={"file": ("valid_notes.pdf", io.BytesIO(b"%PDF-1.4\n%Valid test PDF\n"), "application/pdf")},
        )
        self.assertEqual(good_pdf.status_code, 201)

    def test_05_ml_integrity_determinism_and_out_of_distribution(self):
        models_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "models"))
        manifest_path = os.path.join(models_dir, "artifacts_manifest.json")
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        for key in ("model", "preprocessing"):
            fname = manifest["artifacts"][key]["filename"]
            expected_sha = manifest["artifacts"][key]["sha256"]
            fpath = os.path.join(models_dir, fname)
            h = hashlib.sha256()
            with open(fpath, "rb") as af:
                for chunk in iter(lambda: af.read(65536), b""):
                    h.update(chunk)
            self.assertEqual(h.hexdigest(), expected_sha)

        pipeline = get_inference_pipeline()
        res_a = pipeline.predict_advisory(
            desc_text="Remote code execution via malformed JNDI LDAP URI lookup in logging library.",
            cpe_vendor="apache",
            cpe_product="log4j",
            cve_id="CVE-2021-44228",
            epss_score=0.94,
            asset_criticality=0.95,
        )
        res_b = pipeline.predict_advisory(
            desc_text="Remote code execution via malformed JNDI LDAP URI lookup in logging library.",
            cpe_vendor="apache",
            cpe_product="log4j",
            cve_id="CVE-2021-44228",
            epss_score=0.94,
            asset_criticality=0.95,
        )
        self.assertEqual(res_a["ml_severity_prediction"], res_b["ml_severity_prediction"])
        self.assertEqual(res_a["explainability"], res_b["explainability"])

        # Out-of-distribution input returns bounded valid structure without crashing
        ood = pipeline.predict_advisory(
            desc_text="zzzzqxjvk 12345 $$$ ### unknown-ood-token",
            cpe_vendor="nonexistentvendorxyz",
            cpe_product="nonexistentproductxyz",
            cve_id="CVE-2025-99999",
        )
        self.assertIn(ood["ml_severity_prediction"]["predicted_severity"], ("LOW", "MEDIUM", "HIGH", "CRITICAL"))
        self.assertAlmostEqual(sum(ood["ml_severity_prediction"]["probabilities"].values()), 1.0, places=3)

    def test_06_full_23_step_isolated_production_e2e_workflow(self):
        # 1. Register Org A & Org B
        admin_a_hdrs, admin_a = create_authenticated_headers(self.client, org_name="Prod Audit Org A", role="ADMIN")
        org_b_hdrs, _ = create_authenticated_headers(self.client, org_name="Prod Audit Org B", role="ADMIN")
        org_a_id = admin_a["org_id"]

        # 2-3. Create SECURITY_ANALYST and VIEWER users & login
        analyst_res = self.client.post(
            "/api/v1/auth/users",
            headers=admin_a_hdrs,
            json={
                "email": "e2e-analyst@prodaudit.example",
                "full_name": "E2E Analyst",
                "password": "StrongTestPassword!123",
                "role": "SECURITY_ANALYST",
            },
        )
        self.assertEqual(analyst_res.status_code, 201)
        analyst_id = analyst_res.json()["id"]

        viewer_res = self.client.post(
            "/api/v1/auth/users",
            headers=admin_a_hdrs,
            json={
                "email": "e2e-viewer@prodaudit.example",
                "full_name": "E2E Viewer",
                "password": "StrongTestPassword!123",
                "role": "VIEWER",
            },
        )
        self.assertEqual(viewer_res.status_code, 201)

        analyst_login = self.client.post(
            "/api/v1/auth/login",
            json={"email": "e2e-analyst@prodaudit.example", "password": "StrongTestPassword!123"},
        )
        self.assertEqual(analyst_login.status_code, 200)
        analyst_hdrs = {"Authorization": f"Bearer {analyst_login.json()['access_token']}"}

        viewer_login = self.client.post(
            "/api/v1/auth/login",
            json={"email": "e2e-viewer@prodaudit.example", "password": "StrongTestPassword!123"},
        )
        self.assertEqual(viewer_login.status_code, 200)
        viewer_hdrs = {"Authorization": f"Bearer {viewer_login.json()['access_token']}"}

        # 4. Create asset
        asset_res = self.client.post(
            "/api/v1/assets",
            headers=admin_a_hdrs,
            json={
                "asset_name": "prod-checkout-gateway",
                "asset_type": "Container",
                "environment": "Production",
                "business_criticality": "Critical",
                "internet_facing": True,
                "contains_sensitive_data": True,
            },
        )
        self.assertEqual(asset_res.status_code, 201)
        asset_id = asset_res.json()["asset_id"]

        # 5-12. Upload Trivy, Grype, CycloneDX SBOM, and SPDX SBOM (mocked offline NVD/EPSS)
        with patch("backend.app.services.ingestion_service.NVDClient.get_cve", _fake_nvd_get_cve), patch(
            "backend.app.services.ingestion_service.EPSSClient.get_batch_epss", _fake_epss_batch
        ):
            trivy_doc = {
                "SchemaVersion": 2,
                "ArtifactName": "prod-checkout-gateway",
                "Results": [
                    {
                        "Target": "app",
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
            r_trivy = self.client.post(
                "/api/v1/scans/trivy",
                headers=analyst_hdrs,
                data={"asset_id": asset_id},
                files={"file": ("trivy.json", io.BytesIO(json.dumps(trivy_doc).encode()), "application/json")},
            )
            self.assertEqual(r_trivy.status_code, 202)

            grype_doc = {
                "matches": [
                    {
                        "vulnerability": {"id": "CVE-2021-44228", "severity": "Critical", "fix": {"versions": ["2.17.1"]}},
                        "artifact": {"name": "log4j-core", "version": "2.14.1", "type": "java-archive"},
                    }
                ]
            }
            r_grype = self.client.post(
                "/api/v1/scans/grype",
                headers=analyst_hdrs,
                data={"asset_id": asset_id},
                files={"file": ("grype.json", io.BytesIO(json.dumps(grype_doc).encode()), "application/json")},
            )
            self.assertEqual(r_grype.status_code, 202)
            grype_job = self.client.get(f"/api/v1/scans/{r_grype.json()['id']}", headers=analyst_hdrs).json()
            self.assertGreaterEqual(grype_job["duplicate_records"], 1)

            cdx_doc = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [{"name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}],
            }
            r_cdx = self.client.post(
                "/api/v1/sbom/upload",
                headers=analyst_hdrs,
                data={"asset_id": asset_id},
                files={"file": ("cdx.json", io.BytesIO(json.dumps(cdx_doc).encode()), "application/json")},
            )
            self.assertEqual(r_cdx.status_code, 202)

            spdx_doc = {
                "spdxVersion": "SPDX-2.3",
                "name": "checkout-spdx",
                "packages": [
                    {
                        "SPDXID": "SPDXRef-Pkg-1",
                        "name": "internal-custom-sdk",
                        "versionInfo": "0.1.0",
                    }
                ],
            }
            r_spdx = self.client.post(
                "/api/v1/sbom/upload",
                headers=analyst_hdrs,
                data={"asset_id": asset_id},
                files={"file": ("spdx.json", io.BytesIO(json.dumps(spdx_doc).encode()), "application/json")},
            )
            self.assertEqual(r_spdx.status_code, 202)

        findings = self.client.get("/api/v1/findings", headers=analyst_hdrs).json()["items"]
        self.assertEqual(len(findings), 1)
        finding_id = findings[0]["id"]
        self.assertEqual(findings[0]["cve_id"], "CVE-2021-44228")
        self.assertIsNotNone(findings[0]["contextual_risk_score"])

        # 13-15. Assign + SLA + Evidence submission
        asg = self.client.post(
            f"/api/v1/findings/{finding_id}/assign",
            headers=analyst_hdrs,
            json={"assignee_user_id": analyst_id, "priority_level": "CRITICAL", "instructions": "Upgrade log4j-core to 2.17.1"},
        )
        self.assertEqual(asg.status_code, 201, asg.text)
        self.assertIsNotNone(asg.json()["due_at"])

        trans_prog = self.client.post(
            f"/api/v1/findings/{finding_id}/transition",
            headers=analyst_hdrs,
            json={"target_status": "IN_PROGRESS", "reason": "Upgrading container base dependencies"},
        )
        self.assertEqual(trans_prog.status_code, 200)

        evd = self.client.post(
            f"/api/v1/findings/{finding_id}/evidence",
            headers=analyst_hdrs,
            data={"explanation": "Patched log4j-core to 2.17.1 in pom.xml", "fixed_version": "2.17.1"},
            files={"file": ("patch_pr.txt", io.BytesIO(b"PR #412 upgraded log4j-core 2.14.1 -> 2.17.1"), "text/plain")},
        )
        self.assertEqual(evd.status_code, 201)

        # 16-18. Upload newer clean scan, verify remediation, close finding
        clean_trivy = {"SchemaVersion": 2, "ArtifactName": "prod-checkout-gateway", "Results": [{"Target": "app", "Vulnerabilities": []}]}
        r_clean = self.client.post(
            "/api/v1/scans/trivy",
            headers=analyst_hdrs,
            data={"asset_id": asset_id},
            files={"file": ("clean_trivy.json", io.BytesIO(json.dumps(clean_trivy).encode()), "application/json")},
        )
        self.assertEqual(r_clean.status_code, 202)

        ver = self.client.post(
            f"/api/v1/findings/{finding_id}/verify",
            headers=admin_a_hdrs,
            json={
                "method": "SCANNER",
                "outcome": "VERIFIED_FIXED",
                "scan_id": r_clean.json()["id"],
                "note": "Clean re-scan confirmed CVE-2021-44228 absent.",
            },
        )
        self.assertEqual(ver.status_code, 201, ver.text)

        cls_res = self.client.post(
            f"/api/v1/findings/{finding_id}/transition",
            headers=admin_a_hdrs,
            json={"target_status": "CLOSED", "reason": "Verified remediation complete"},
        )
        self.assertEqual(cls_res.status_code, 200)
        self.assertEqual(cls_res.json()["status"], "CLOSED")

        # 19-21. Analytics & Multi-format PDF/CSV/JSON exports
        ov = self.client.get("/api/v1/analytics/overview", headers=viewer_hdrs).json()
        self.assertEqual(ov["verified_fixes"], 1)
        self.assertEqual(ov["open_findings"], 0)

        for fmt, magic in (("PDF", b"%PDF"), ("CSV", b"CVE-2021-44228"), ("JSON", b"{")):
            gen = self.client.post(
                "/api/v1/reports/generate",
                headers=admin_a_hdrs,
                json={"report_type": "VULNERABILITY_ASSESSMENT", "export_format": fmt},
            )
            self.assertEqual(gen.status_code, 201)
            dl = self.client.get(f"/api/v1/reports/{gen.json()['id']}/download", headers=admin_a_hdrs)
            self.assertEqual(dl.status_code, 200)
            self.assertTrue(dl.content.startswith(magic) or magic in dl.content)

        # 22. Audit history
        audit_logs = self.client.get("/api/v1/audit-logs", headers=admin_a_hdrs)
        self.assertEqual(audit_logs.status_code, 200)
        self.assertGreater(len(audit_logs.json()), 0)
        # Viewer cannot view admin audit compliance endpoint
        self.assertEqual(self.client.get("/api/v1/audit-logs", headers=viewer_hdrs).status_code, 403)

        # 23. Cross-organization access restrictions (Org B cannot see Org A records)
        self.assertEqual(self.client.get(f"/api/v1/assets/{asset_id}", headers=org_b_hdrs).status_code, 404)
        self.assertEqual(self.client.get(f"/api/v1/findings/{finding_id}", headers=org_b_hdrs).status_code, 404)
        self.assertEqual(self.client.get("/api/v1/analytics/overview", headers=org_b_hdrs).json()["org_id"] != org_a_id, True)
        self.assertEqual(self.client.get("/api/v1/analytics/overview", headers=org_b_hdrs).json()["total_findings"], 0)
