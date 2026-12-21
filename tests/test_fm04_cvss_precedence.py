import json
import shutil
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.db.models import FindingRecord
from backend.app.main import app
from backend.app.services.ingestion_service import (
    enrich_and_upsert_finding,
    recalculate_finding_context,
)
from backend.app.services.sla_service import (
    DEFAULT_SLA_CONFIG,
    effective_finding_severity,
    normalize_authoritative_cvss,
    resolve_effective_severity_with_source,
)
from src.threat_intelligence.kev_client import KEVClient
from src.threat_intelligence.nvd_client import NVDClient
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class _FixedPredictionPipeline:
    """Deterministic stub pipeline returning an explicit ML severity prediction."""

    def __init__(self, predicted_severity: str, confidence: float = 0.78):
        self.predicted_severity = predicted_severity
        self.confidence = confidence

    def predict_advisory(
        self,
        *,
        desc_text: str,
        cpe_vendor: str,
        cpe_product: str,
        cve_id: str,
        epss_score: float,
        asset_criticality: float,
    ):
        return {
            "ml_severity_prediction": {
                "predicted_severity": self.predicted_severity,
                "confidence": self.confidence,
            },
            "explainability": {"top_tokens": ["request", "splitting"]},
        }


class _StubNVDClient:
    def __init__(self, payload: dict):
        self.payload = payload

    def get_cve(self, cve_id: str, db=None):
        return dict(self.payload, cve_id=cve_id)


class TestFM04CvssSeverityPrecedence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_fm04_uploads_")
        cls._upload_patch = patch(
            "backend.app.services.upload_security.UPLOAD_BASE_DIR",
            cls.upload_tmp,
        )
        cls._upload_patch.start()
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.test_db.close()
        finally:
            cls._upload_patch.stop()
            shutil.rmtree(cls.upload_tmp, ignore_errors=True)

    def _create_asset_and_org(self, org_name: str):
        hdrs, user = create_authenticated_headers(
            self.client, org_name=org_name, role="ADMIN"
        )
        res = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={
                "asset_name": f"asset-{user['org_id']}",
                "asset_type": "Server",
                "environment": "Production",
                "business_criticality": "Critical",
                "internet_facing": True,
                "contains_sensitive_data": True,
            },
        )
        self.assertEqual(res.status_code, 201, res.text)
        return hdrs, user, res.json()["asset_id"]

    def _run_upsert_case(
        self,
        *,
        org_id: str,
        asset_id: str,
        cve_id: str,
        nvd_score,
        nvd_sev,
        ml_pred: str,
        scanner_sev: str = "MEDIUM",
        raw_cvss_score=None,
        raw_cvss_sev=None,
        epss_score: float = 0.25,
        is_kev: bool = False,
        package_name: str = "httpd",
        scan_id: str | None = None,
    ) -> FindingRecord:
        db = self.test_db.SessionLocal()
        try:
            nvd_client = _StubNVDClient(
                {
                    "cve_id": cve_id,
                    "description": "HTTP request splitting vulnerability in Apache HTTP Server allowing smuggling.",
                    "cvss_score": nvd_score,
                    "cvss_severity": nvd_sev,
                    "cpe_vendor": "apache",
                    "cpe_product": "http_server",
                    "cwe_id": "CWE-444",
                    "source": "FM04_MOCK_NVD",
                    "availability_status": "AVAILABLE" if (nvd_score is not None or nvd_sev) else "NOT_FOUND",
                    "last_updated_at": "2026-12-10T00:00:00Z",
                }
            )
            kev = KEVClient()
            kev.is_loaded = True
            kev._kev_map = {cve_id: {"cveID": cve_id}} if is_kev else {}
            if is_kev:
                kev.lookup = lambda cid: {"is_kev": cid == cve_id, "status": "LISTED_IN_CISA_KEV", "catalog_last_synced_at": "2026-12-10T00:00:00Z"}
            epss_map = {
                cve_id: {
                    "epss_score": epss_score,
                    "epss_percentile": 0.91 if is_kev else 0.60,
                    "status": "AVAILABLE_CACHED",
                    "source": "FM04_MOCK_EPSS",
                    "is_live_data": False,
                    "fetched_at": "2026-12-10T00:00:00Z",
                }
            }
            raw_rec = {
                "cve_id": cve_id,
                "advisory_id": cve_id,
                "package_name": package_name,
                "package_ecosystem": "debian",
                "installed_version": "2.4.54",
                "fixed_version": "2.4.56",
                "scanner_source": "Trivy",
                "scanner_severity": scanner_sev,
                "title": f"{cve_id} advisory",
                "description": "HTTP request splitting vulnerability in Apache HTTP Server allowing smuggling.",
                "cvss_score": raw_cvss_score,
                "cvss_severity": raw_cvss_sev,
                "cwe_ids": ["CWE-444"],
                "references": [],
            }
            res = enrich_and_upsert_finding(
                db=db,
                org_id=org_id,
                scan_id=scan_id,
                raw_rec=raw_rec,
                asset_rec=None,
                corr_method="EXPLICIT_ASSET_ID",
                corr_confidence=1.0,
                nvd_cache={},
                epss_map=epss_map,
                nvd_client=nvd_client,
                kev_client=kev,
                pipeline=_FixedPredictionPipeline(ml_pred),
            )
            db.commit()
            fnd = (
                db.query(FindingRecord)
                .filter(FindingRecord.id == res["finding_id"])
                .first()
            )
            db.expunge(fnd)
            return fnd
        finally:
            db.close()

    def test_01_cve_2023_25690_cvss_critical_plus_ml_high_preserves_critical_and_sla(self):
        """Reproduces FM-04: CVE-2023-25690 (CVSS 9.8 CRITICAL) with ML=HIGH must retain CRITICAL + 24h SLA."""
        hdrs, user, asset_id = self._create_asset_and_org("FM04 Critical vs ML High")
        cve_id = "CVE-2023-25690"

        def _mock_nvd(self, cid: str, db=None):
            return {
                "cve_id": cid,
                "description": "Some HTTP/2 implementations in Apache HTTP Server allow request splitting via mod_proxy.",
                "cvss_score": 9.8,
                "cvss_severity": "CRITICAL",
                "cpe_vendor": "apache",
                "cpe_product": "http_server",
                "cwe_id": "CWE-444",
                "source": "FM04_MOCK_NVD",
                "availability_status": "AVAILABLE",
                "last_updated_at": "2026-12-10T00:00:00Z",
            }

        def _mock_epss(self, cve_ids):
            return {
                cid: {
                    "cve_id": cid,
                    "epss_score": 0.41,
                    "epss_percentile": 0.90,
                    "status": "AVAILABLE_CACHED",
                    "source": "FM04_MOCK_EPSS",
                    "is_live_data": False,
                    "fetched_at": "2026-12-10T00:00:00Z",
                }
                for cid in cve_ids
            }

        trivy_payload = {
            "SchemaVersion": 2,
            "ArtifactName": "apache-proxy",
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Type": "debian",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": cve_id,
                            "PkgName": "apache2",
                            "InstalledVersion": "2.4.54",
                            "FixedVersion": "2.4.56",
                            "Severity": "CRITICAL",
                            "CVSS": {"nvd": {"V3Score": 9.8}},
                        }
                    ],
                }
            ],
        }

        with (
            patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd),
            patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss),
            patch(
                "backend.app.services.ingestion_service.get_inference_pipeline",
                return_value=_FixedPredictionPipeline("HIGH"),
            ),
        ):
            up = self.client.post(
                "/api/v1/scans/trivy",
                headers=hdrs,
                data={"asset_id": asset_id},
                files={"file": ("cve_2023_25690.json", json.dumps(trivy_payload), "application/json")},
            )
            self.assertEqual(up.status_code, 202, up.text)

        fnds = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"]
        self.assertEqual(len(fnds), 1)
        fnd = fnds[0]
        self.assertEqual(fnd["cvss_score"], 9.8)
        self.assertEqual(fnd["cvss_severity"], "CRITICAL")
        self.assertEqual(fnd["ml_predicted_severity"], "HIGH")

        # Initial SLA deadline must reflect CRITICAL (24h = 86400s), NOT HIGH (7d = 604800s)
        sla_delta = fnd["sla_due_at"] - fnd["first_seen_at"]
        self.assertAlmostEqual(sla_delta, DEFAULT_SLA_CONFIG["CRITICAL"]["target_seconds"], delta=5)

        # Assigning finding without explicit priority_level uses effective_finding_severity -> CRITICAL
        asg = self.client.post(
            f"/api/v1/findings/{fnd['id']}/assign",
            headers=hdrs,
            json={"assignee_user_id": user["id"]},
        )
        self.assertEqual(asg.status_code, 201, asg.text)
        fnd_detail = self.client.get(f"/api/v1/findings/{fnd['id']}", headers=hdrs).json()
        self.assertEqual(fnd_detail["remediation_priority_level"], "CRITICAL")

        # Severity analytics must classify effective severity under CRITICAL while retaining ML HIGH separately
        posture = self.client.get("/api/v1/analytics/severity", headers=hdrs).json()
        self.assertEqual(posture["severity_distribution"]["CRITICAL"], 1)
        self.assertEqual(posture["severity_distribution"]["HIGH"], 0)
        self.assertEqual(posture["cvss_severity_distribution"]["CRITICAL"], 1)
        self.assertEqual(posture["ml_severity_distribution"]["HIGH"], 1)

    def test_02_cvss_precedence_matrix_and_separate_field_preservation(self):
        _, user, asset_id = self._create_asset_and_org("FM04 Matrix Org")

        cases = [
            # (cve, nvd_score, nvd_sev, ml_pred, expected_eff, expected_sla_tier)
            ("CVE-2024-9001", 8.1, "HIGH", "LOW", "HIGH", "HIGH"),
            ("CVE-2024-9002", 5.4, "MEDIUM", "CRITICAL", "MEDIUM", "MEDIUM"),
            ("CVE-2024-9003", 3.1, "LOW", "HIGH", "LOW", "LOW"),
        ]
        for cve_id, score, cvss_sev, ml_pred, exp_eff, exp_sla in cases:
            fnd = self._run_upsert_case(
                org_id=user["org_id"],
                asset_id=asset_id,
                cve_id=cve_id,
                nvd_score=score,
                nvd_sev=cvss_sev,
                ml_pred=ml_pred,
                package_name=f"pkg-{cve_id.lower()}",
            )
            self.assertEqual(fnd.cvss_severity, cvss_sev)
            self.assertEqual(fnd.ml_predicted_severity, ml_pred)
            self.assertEqual(effective_finding_severity(fnd), exp_eff)
            prov = json.loads(fnd.provenance_json)
            self.assertEqual(prov["effective_severity"], exp_eff)
            self.assertEqual(prov["effective_severity_source"], "PUBLISHED_CVSS")
            self.assertAlmostEqual(
                fnd.sla_due_at - fnd.first_seen_at,
                DEFAULT_SLA_CONFIG[exp_sla]["target_seconds"],
                delta=5,
            )

    def test_03_missing_and_invalid_cvss_handling_and_ml_fallback(self):
        _, user, asset_id = self._create_asset_and_org("FM04 Missing Invalid Org")

        # 1. Missing CVSS falls back cleanly to ML prediction and tags ML_PREDICTION_FALLBACK
        fnd_ml = self._run_upsert_case(
            org_id=user["org_id"],
            asset_id=asset_id,
            cve_id="CVE-2024-9101",
            nvd_score=None,
            nvd_sev=None,
            ml_pred="HIGH",
            scanner_sev="LOW",
            package_name="pkg-nocvss",
        )
        self.assertIsNone(fnd_ml.cvss_score)
        self.assertIsNone(fnd_ml.cvss_severity)
        self.assertEqual(fnd_ml.ml_predicted_severity, "HIGH")
        self.assertEqual(effective_finding_severity(fnd_ml), "HIGH")
        self.assertEqual(
            json.loads(fnd_ml.provenance_json)["effective_severity_source"],
            "ML_PREDICTION_FALLBACK",
        )

        # 2. Invalid CVSS values never masquerade as published CVSS severity
        invalid_pairs = [
            (15.0, "CRITICAL"),
            (-2.5, "HIGH"),
            (float("nan"), "MEDIUM"),
            (True, "CRITICAL"),
            ("bad-score", "HIGH"),
            (0.0, "NONE"),
            (None, "INVALID_LABEL"),
            (None, "UNKNOWN"),
        ]
        for raw_sc, raw_sv in invalid_pairs:
            norm_sc, norm_sv = normalize_authoritative_cvss(raw_sc, raw_sv)
            self.assertIsNone(norm_sv, f"Expected None severity for ({raw_sc}, {raw_sv})")

        # Malformed CVSS on upsert rejects bad CVSS while leaving ml_predicted_severity as fallback
        fnd_bad_cvss = self._run_upsert_case(
            org_id=user["org_id"],
            asset_id=asset_id,
            cve_id="CVE-2024-9102",
            nvd_score=14.2,
            nvd_sev="CRITICAL",
            ml_pred="MEDIUM",
            scanner_sev="UNKNOWN",
            raw_cvss_score="not-a-float",
            raw_cvss_sev="BOGUS",
            package_name="pkg-badcvss",
        )
        self.assertIsNone(fnd_bad_cvss.cvss_score)
        self.assertIsNone(fnd_bad_cvss.cvss_severity)
        self.assertEqual(effective_finding_severity(fnd_bad_cvss), "MEDIUM")
        self.assertEqual(
            json.loads(fnd_bad_cvss.provenance_json)["effective_severity_source"],
            "ML_PREDICTION_FALLBACK",
        )

        # 3. CVSS v4.0 parsing & invalid baseScore rejection in NVDClient._parse_nvd_cve_item
        v4_parsed = NVDClient._parse_nvd_cve_item(
            {
                "id": "CVE-2024-4040",
                "descriptions": [{"lang": "en", "value": "CVSS 4.0 test vulnerability description."}],
                "metrics": {
                    "cvssMetricV40": [
                        {"type": "Primary", "cvssData": {"baseScore": 9.3, "baseSeverity": "CRITICAL"}}
                    ]
                },
            }
        )
        self.assertEqual(v4_parsed["cvss_score"], 9.3)
        self.assertEqual(v4_parsed["cvss_severity"], "CRITICAL")

        bad_nvd = NVDClient._parse_nvd_cve_item(
            {
                "id": "CVE-2024-4041",
                "descriptions": [{"lang": "en", "value": "Invalid CVSS NVD test."}],
                "metrics": {
                    "cvssMetricV31": [
                        {"type": "Primary", "cvssData": {"baseScore": 99.0, "baseSeverity": "CRITICAL"}}
                    ]
                },
            }
        )
        self.assertIsNone(bad_nvd["cvss_score"])
        self.assertIsNone(bad_nvd["cvss_severity"])

    def test_04_kev_and_epss_do_not_overwrite_cvss_severity(self):
        _, user, asset_id = self._create_asset_and_org("FM04 KEV EPSS Org")
        fnd = self._run_upsert_case(
            org_id=user["org_id"],
            asset_id=asset_id,
            cve_id="CVE-2024-9201",
            nvd_score=5.3,
            nvd_sev="MEDIUM",
            ml_pred="LOW",
            epss_score=0.97,
            is_kev=True,
            package_name="pkg-kevepss",
        )
        self.assertTrue(fnd.is_kev)
        self.assertEqual(fnd.epss_score, 0.97)
        self.assertEqual(fnd.cvss_severity, "MEDIUM")
        self.assertEqual(effective_finding_severity(fnd), "MEDIUM")
        self.assertAlmostEqual(
            fnd.sla_due_at - fnd.first_seen_at,
            DEFAULT_SLA_CONFIG["MEDIUM"]["target_seconds"],
            delta=5,
        )

    def test_05_reprocessing_does_not_overwrite_authoritative_cvss_or_sla(self):
        _, user, asset_id = self._create_asset_and_org("FM04 Reprocess Org")
        db = self.test_db.SessionLocal()
        try:
            # First ingestion: CVSS 9.8 CRITICAL, ML HIGH
            kev = KEVClient()
            nvd_crit = _StubNVDClient(
                {
                    "cve_id": "CVE-2023-25690",
                    "description": "Apache HTTP request splitting flaw enabling request smuggling.",
                    "cvss_score": 9.8,
                    "cvss_severity": "CRITICAL",
                    "cpe_vendor": "apache",
                    "cpe_product": "http_server",
                    "cwe_id": "CWE-444",
                    "source": "FM04_MOCK_NVD",
                    "availability_status": "AVAILABLE",
                }
            )
            raw = {
                "cve_id": "CVE-2023-25690",
                "advisory_id": "CVE-2023-25690",
                "package_name": "httpd",
                "package_ecosystem": "debian",
                "installed_version": "2.4.54",
                "fixed_version": "2.4.56",
                "scanner_source": "Trivy",
                "scanner_severity": "CRITICAL",
                "title": "Apache request splitting",
                "description": "Apache HTTP request splitting flaw enabling request smuggling.",
                "cwe_ids": ["CWE-444"],
                "references": [],
            }
            res1 = enrich_and_upsert_finding(
                db=db,
                org_id=user["org_id"],
                scan_id=None,
                raw_rec=raw,
                asset_rec=None,
                corr_method="EXPLICIT_ASSET_ID",
                corr_confidence=1.0,
                nvd_cache={},
                epss_map={},
                nvd_client=nvd_crit,
                kev_client=kev,
                pipeline=_FixedPredictionPipeline("HIGH"),
            )
            db.commit()
            fnd = db.query(FindingRecord).filter(FindingRecord.id == res1["finding_id"]).first()
            orig_due = fnd.sla_due_at

            # Second ingestion (reprocess): NVD unavailable/empty and ML predicts LOW
            nvd_empty = _StubNVDClient(
                {
                    "cve_id": "CVE-2023-25690",
                    "description": "Apache HTTP request splitting flaw enabling request smuggling.",
                    "cvss_score": None,
                    "cvss_severity": None,
                    "source": "FM04_MOCK_NVD",
                    "availability_status": "UNAVAILABLE",
                }
            )
            res2 = enrich_and_upsert_finding(
                db=db,
                org_id=user["org_id"],
                scan_id=None,
                raw_rec=dict(raw, scanner_severity="LOW"),
                asset_rec=None,
                corr_method="EXPLICIT_ASSET_ID",
                corr_confidence=1.0,
                nvd_cache={},
                epss_map={},
                nvd_client=nvd_empty,
                kev_client=kev,
                pipeline=_FixedPredictionPipeline("LOW"),
            )
            db.commit()
            self.assertTrue(res2["is_duplicate"])
            db.refresh(fnd)

            # Authoritative CVSS, effective provenance source, and SLA must remain CRITICAL
            self.assertEqual(fnd.cvss_score, 9.8)
            self.assertEqual(fnd.cvss_severity, "CRITICAL")
            self.assertEqual(effective_finding_severity(fnd), "CRITICAL")
            self.assertEqual(fnd.sla_due_at, orig_due)
            prov = json.loads(fnd.provenance_json)
            self.assertEqual(prov["effective_severity"], "CRITICAL")
            self.assertEqual(prov["effective_severity_source"], "PUBLISHED_CVSS")

            # Recalculate context must also preserve PUBLISHED_CVSS CRITICAL precedence
            recalculate_finding_context(db, fnd, None)
            prov2 = json.loads(fnd.provenance_json)
            self.assertEqual(prov2["effective_severity"], "CRITICAL")
            self.assertEqual(prov2["effective_severity_source"], "PUBLISHED_CVSS")
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
