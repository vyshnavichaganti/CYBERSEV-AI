import json
import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy.exc import IntegrityError

from backend.app.db.models import (
    FindingRecord,
    IngestionJobRecord,
    SBOMComponentRecord,
    VulnerabilityRecord,
)
from backend.app.main import app
from backend.app.services import ingestion_service, upload_security
from backend.app.services.ingestion_service import (
    execute_sbom_ingestion_job,
    execute_scan_ingestion_job,
)
from src.threat_intelligence.epss_client import EPSSClient
from src.threat_intelligence.kev_client import KEVClient
from src.threat_intelligence.nvd_client import NVDClient
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class _MockHTTPResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def _nvd_payload(cve_id: str, description: str, score: float = 8.8, severity: str = "HIGH", vendor: str = "pallets", product: str = "urllib3"):
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "published": "2024-01-15T10:00:00.000",
                    "lastModified": "2024-02-01T12:00:00.000",
                    "descriptions": [{"lang": "en", "value": description}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {"baseScore": score, "baseSeverity": severity},
                            }
                        ]
                    },
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-200"}]}],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": f"cpe:2.3:a:{vendor}:{product}:1.26.4:*:*:*:*:*:*:*",
                                            "versionEndExcluding": "1.26.18",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]
    }


def _mock_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.35,
            "epss_percentile": 0.80,
            "source": "TEST_EPSS",
            "status": "SUCCESS",
            "availability_status": "AVAILABLE",
            "is_live_data": False,
            "fetched_at": "2026-12-21T00:00:00Z",
        }
        for cid in cve_ids
    }


class TestNVDSavepointIngestion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_nvd_sp_uploads_")
        cls._upload_patch = patch.object(upload_security, "UPLOAD_BASE_DIR", cls.upload_tmp)
        cls._upload_patch.start()
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()
        cls._upload_patch.stop()
        if os.path.exists(cls.upload_tmp):
            shutil.rmtree(cls.upload_tmp, ignore_errors=True)

    def _create_org_asset(self, tag: str) -> tuple[dict, str, str]:
        headers, user_info = create_authenticated_headers(self.client)
        res = self.client.post(
            "/api/v1/assets",
            headers=headers,
            json={
                "asset_name": f"NVD Savepoint Test Asset {tag}",
                "asset_type": "Application",
                "environment": "Production",
                "business_criticality": "High",
                "internet_facing": True,
                "contains_sensitive_data": True,
            },
        )
        self.assertEqual(res.status_code, 201, res.text)
        return headers, user_info["org_id"], res.json()["asset_id"]

    def _write_scan_job(self, org_id: str, asset_id: str, ingestion_type: str, source_name: str, payload: dict) -> str:
        job_id = f"ing-{int(time.time() * 1000)}-{source_name.lower()}"
        path = os.path.join(self.upload_tmp, f"{job_id}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        db = self.test_db.SessionLocal()
        try:
            now_ts = time.time()
            db.add(
                IngestionJobRecord(
                    id=job_id,
                    org_id=org_id,
                    asset_id=asset_id,
                    ingestion_type=ingestion_type,
                    source_name=source_name,
                    filename=f"{job_id}.json",
                    file_hash="a" * 64,
                    file_size_bytes=os.path.getsize(path),
                    stored_path=path,
                    upload_timestamp=now_ts,
                    processing_status="Uploaded",
                    total_records=1,
                    created_at=now_ts,
                    updated_at=now_ts,
                )
            )
            db.commit()
        finally:
            db.close()
        return job_id

    def test_01_grype_uncached_cve_live_nvd_upsert_does_not_break_savepoint(self):
        """Uncached CVE in Grype scan triggers live NVD DB cache upsert inside begin_nested() without InvalidRequestError."""
        _, org_id, asset_id = self._create_org_asset("grype-uncached")
        cve_id = "CVE-2023-45803"
        grype_payload = {
            "matches": [
                {
                    "vulnerability": {
                        "id": cve_id,
                        "severity": "Medium",
                        "description": "urllib3 HTTP redirect body leak.",
                    },
                    "artifact": {
                        "name": "urllib3",
                        "version": "1.26.4",
                        "type": "python",
                        "purl": "pkg:pypi/urllib3@1.26.4",
                    },
                }
            ]
        }
        job_id = self._write_scan_job(org_id, asset_id, "SCAN_GRYPE", "Grype", grype_payload)

        nvd = NVDClient(api_key="test-key", min_interval_seconds=0.0, max_retries=0)
        kev = KEVClient(catalog_path=os.path.join(self.upload_tmp, "missing_kev.json"), auto_sync=False)
        epss = EPSSClient(cache_path=os.path.join(self.upload_tmp, "epss.json"))
        try:
            with patch.object(EPSSClient, "get_batch_epss", _mock_epss_batch), patch(
                "httpx.Client.get",
                return_value=_MockHTTPResponse(
                    200,
                    _nvd_payload(cve_id, "Live NVD description for uncached Grype CVE-2023-45803."),
                ),
            ):
                execute_scan_ingestion_job(
                    job_id,
                    self.test_db.SessionLocal,
                    nvd_client=nvd,
                    epss_client=epss,
                    kev_client=kev,
                )
        finally:
            nvd.close()
            kev.close()
            epss.close()

        db = self.test_db.SessionLocal()
        try:
            job = db.query(IngestionJobRecord).filter_by(id=job_id).first()
            self.assertEqual(job.processing_status, "Completed", job.errors_json)
            self.assertEqual(job.accepted_records, 1)
            self.assertEqual(job.rejected_records, 0)

            vuln = db.query(VulnerabilityRecord).filter_by(cve_id=cve_id).first()
            self.assertIsNotNone(vuln)
            self.assertIn("Live NVD description", vuln.description)

            finding = db.query(FindingRecord).filter_by(org_id=org_id, asset_id=asset_id, cve_id=cve_id).first()
            self.assertIsNotNone(finding)
            self.assertEqual(finding.cvss_severity, "HIGH")
        finally:
            db.close()

    def test_02_sbom_expired_cve_live_nvd_refresh_does_not_break_savepoint(self):
        """SBOM ingestion hitting an expired VulnerabilityRecord triggers live NVD update cleanly inside begin_nested()."""
        _, org_id, asset_id = self._create_org_asset("sbom-expired-nvd")
        cve_id = "CVE-2026-88002"
        db = self.test_db.SessionLocal()
        try:
            db.add(
                VulnerabilityRecord(
                    cve_id=cve_id,
                    description="Initial expired seed advisory for requests_sp_test.",
                    vendor="python",
                    product="requests_sp_test",
                    cvss_score=7.5,
                    cvss_severity="HIGH",
                    affected_cpes_json=json.dumps(
                        {
                            "cpes": ["cpe:2.3:a:python:requests_sp_test:*:*:*:*:*:*:*:*"],
                            "ranges": [
                                {
                                    "criteria": "cpe:2.3:a:python:requests_sp_test:*:*:*:*:*:*:*:*",
                                    "vendor": "python",
                                    "product": "requests_sp_test",
                                    "ecosystem": "python",
                                    "versionEndExcluding": "5.3.18",
                                }
                            ],
                        }
                    ),
                    source="NVD_API_2.0",
                    status="FETCHED",
                    last_updated_at=time.time() - 86400 * 30,
                    cache_expires_at=time.time() - 60,
                    created_at=time.time() - 86400 * 30,
                )
            )
            db.commit()
        finally:
            db.close()

        sbom_payload = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {"component": {"name": "sbom-nvd-app", "version": "1.0.0"}},
            "components": [
                {
                    "type": "library",
                    "name": "requests_sp_test",
                    "version": "5.3.17",
                    "purl": "pkg:pypi/requests_sp_test@5.3.17",
                }
            ],
        }
        job_id = self._write_scan_job(org_id, asset_id, "SBOM_CYCLONEDX", "CycloneDX", sbom_payload)

        nvd = NVDClient(api_key="test-key", min_interval_seconds=0.0, max_retries=0)
        kev = KEVClient(catalog_path=os.path.join(self.upload_tmp, "missing_kev.json"), auto_sync=False)
        epss = EPSSClient(cache_path=os.path.join(self.upload_tmp, "epss.json"))
        try:
            with patch.object(EPSSClient, "get_batch_epss", _mock_epss_batch), patch(
                "httpx.Client.get",
                return_value=_MockHTTPResponse(
                    200,
                    _nvd_payload(
                        cve_id,
                        "Refreshed NVD advisory during SBOM ingestion.",
                        score=9.8,
                        severity="CRITICAL",
                        vendor="python",
                        product="requests_sp_test",
                    ),
                ),
            ):
                execute_sbom_ingestion_job(
                    job_id,
                    self.test_db.SessionLocal,
                    nvd_client=nvd,
                    epss_client=epss,
                    kev_client=kev,
                )
        finally:
            nvd.close()
            kev.close()
            epss.close()

        db = self.test_db.SessionLocal()
        try:
            job = db.query(IngestionJobRecord).filter_by(id=job_id).first()
            self.assertEqual(job.processing_status, "Completed", job.errors_json)
            self.assertEqual(job.rejected_records, 0)

            comp = db.query(SBOMComponentRecord).filter_by(org_id=org_id, asset_id=asset_id, name="requests_sp_test").first()
            self.assertIsNotNone(comp)
            self.assertEqual(comp.match_status, "MATCHED_VULNERABLE")

            vuln = db.query(VulnerabilityRecord).filter_by(cve_id=cve_id).first()
            self.assertEqual(vuln.description, "Refreshed NVD advisory during SBOM ingestion.")
            self.assertEqual(vuln.cvss_severity, "CRITICAL")

            finding = db.query(FindingRecord).filter_by(org_id=org_id, asset_id=asset_id, cve_id=cve_id).first()
            self.assertIsNotNone(finding)
        finally:
            db.close()

    def test_03_cached_cve_ingestion_skips_live_nvd_and_preserves_cache(self):
        """Fresh cached CVE skips upstream NVD call and preserves cached metadata cleanly."""
        _, org_id, asset_id = self._create_org_asset("cached-cve")
        cve_id = "CVE-2026-88003"
        now_ts = time.time()
        db = self.test_db.SessionLocal()
        try:
            db.add(
                VulnerabilityRecord(
                    cve_id=cve_id,
                    description="Authoritative cached NVD description that must remain intact.",
                    vendor="cached_vendor",
                    product="cached_pkg",
                    cvss_score=6.5,
                    cvss_severity="MEDIUM",
                    source="NVD_API_2.0",
                    status="FETCHED",
                    last_updated_at=now_ts,
                    cache_expires_at=now_ts + 86400,
                    created_at=now_ts,
                )
            )
            db.commit()
        finally:
            db.close()

        trivy_payload = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "app.lock",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": cve_id,
                            "PkgName": "cached_pkg",
                            "InstalledVersion": "1.0.0",
                            "Severity": "MEDIUM",
                            "Description": "Scanner description.",
                        }
                    ],
                }
            ],
        }
        job_id = self._write_scan_job(org_id, asset_id, "SCAN_TRIVY", "Trivy", trivy_payload)

        nvd = NVDClient(api_key="test-key", min_interval_seconds=0.0, max_retries=0)
        kev = KEVClient(catalog_path=os.path.join(self.upload_tmp, "missing_kev.json"), auto_sync=False)
        epss = EPSSClient(cache_path=os.path.join(self.upload_tmp, "epss.json"))
        try:
            with patch.object(EPSSClient, "get_batch_epss", _mock_epss_batch), patch(
                "httpx.Client.get",
                side_effect=AssertionError("Live NVD HTTP call should not occur for fresh cached CVE"),
            ):
                execute_scan_ingestion_job(
                    job_id,
                    self.test_db.SessionLocal,
                    nvd_client=nvd,
                    epss_client=epss,
                    kev_client=kev,
                )
        finally:
            nvd.close()
            kev.close()
            epss.close()

        db = self.test_db.SessionLocal()
        try:
            job = db.query(IngestionJobRecord).filter_by(id=job_id).first()
            self.assertEqual(job.processing_status, "Completed", job.errors_json)
            vuln = db.query(VulnerabilityRecord).filter_by(cve_id=cve_id).first()
            self.assertEqual(vuln.description, "Authoritative cached NVD description that must remain intact.")
            finding = db.query(FindingRecord).filter_by(org_id=org_id, asset_id=asset_id, cve_id=cve_id).first()
            self.assertIsNotNone(finding)
        finally:
            db.close()

    def test_04_nvd_unavailable_preserves_ingestion_and_stale_cache(self):
        """NVD network failures must not break ingestion or erase expired cached VulnerabilityRecords."""
        _, org_id, asset_id = self._create_org_asset("nvd-unavail")
        uncached_cve = "CVE-2026-88004"
        stale_cve = "CVE-2026-88005"
        old_ts = time.time() - 86400 * 30
        db = self.test_db.SessionLocal()
        try:
            db.add(
                VulnerabilityRecord(
                    cve_id=stale_cve,
                    description="Preserved stale cached advisory description for unavailable NVD fallback.",
                    vendor="stale_vendor",
                    product="stale_pkg",
                    cvss_score=7.1,
                    cvss_severity="HIGH",
                    source="NVD_API_2.0",
                    status="FETCHED",
                    last_updated_at=old_ts,
                    cache_expires_at=old_ts + 3600,
                    created_at=old_ts,
                )
            )
            db.commit()
        finally:
            db.close()

        grype_payload = {
            "matches": [
                {
                    "vulnerability": {
                        "id": uncached_cve,
                        "severity": "High",
                        "description": "Scanner fallback description for uncached unavailable CVE.",
                    },
                    "artifact": {"name": "pkg-a", "version": "1.0.0", "type": "python"},
                },
                {
                    "vulnerability": {
                        "id": stale_cve,
                        "severity": "High",
                        "description": "Scanner fallback description for stale CVE.",
                    },
                    "artifact": {"name": "stale_pkg", "version": "2.0.0", "type": "python"},
                },
            ]
        }
        job_id = self._write_scan_job(org_id, asset_id, "SCAN_GRYPE", "Grype", grype_payload)

        nvd = NVDClient(api_key="test-key", min_interval_seconds=0.0, max_retries=0)
        kev = KEVClient(catalog_path=os.path.join(self.upload_tmp, "missing_kev.json"), auto_sync=False)
        epss = EPSSClient(cache_path=os.path.join(self.upload_tmp, "epss.json"))
        try:
            with patch.object(EPSSClient, "get_batch_epss", _mock_epss_batch), patch(
                "httpx.Client.get",
                side_effect=httpx.ConnectError("NVD unreachable"),
            ):
                execute_scan_ingestion_job(
                    job_id,
                    self.test_db.SessionLocal,
                    nvd_client=nvd,
                    epss_client=epss,
                    kev_client=kev,
                )
        finally:
            nvd.close()
            kev.close()
            epss.close()

        db = self.test_db.SessionLocal()
        try:
            job = db.query(IngestionJobRecord).filter_by(id=job_id).first()
            self.assertEqual(job.processing_status, "Completed", job.errors_json)
            self.assertEqual(job.accepted_records, 2)

            stale_row = db.query(VulnerabilityRecord).filter_by(cve_id=stale_cve).first()
            self.assertIsNotNone(stale_row)
            self.assertEqual(
                stale_row.description,
                "Preserved stale cached advisory description for unavailable NVD fallback.",
            )
            f1 = db.query(FindingRecord).filter_by(org_id=org_id, asset_id=asset_id, cve_id=uncached_cve).first()
            f2 = db.query(FindingRecord).filter_by(org_id=org_id, asset_id=asset_id, cve_id=stale_cve).first()
            self.assertIsNotNone(f1)
            self.assertIsNotNone(f2)
        finally:
            db.close()

    def test_05_rejected_record_savepoint_rolled_back_while_other_uncached_records_succeed(self):
        """Failure in record 2 after live NVD lookup rolls back only record 2 while record 1 and record 3 commit."""
        _, org_id, asset_id = self._create_org_asset("partial-rollback")
        cve1, cve2, cve3 = "CVE-2026-88011", "CVE-2026-88012", "CVE-2026-88013"
        grype_payload = {
            "matches": [
                {
                    "vulnerability": {"id": cve1, "severity": "High", "description": "Valid 1."},
                    "artifact": {"name": "pkg-one", "version": "1.0.0", "type": "python"},
                },
                {
                    "vulnerability": {"id": cve2, "severity": "High", "description": "Failing 2."},
                    "artifact": {"name": "pkg-two", "version": "1.0.0", "type": "python"},
                },
                {
                    "vulnerability": {"id": cve3, "severity": "Critical", "description": "Valid 3."},
                    "artifact": {"name": "pkg-three", "version": "1.0.0", "type": "python"},
                },
            ]
        }
        job_id = self._write_scan_job(org_id, asset_id, "SCAN_GRYPE", "Grype", grype_payload)

        nvd = NVDClient(api_key="test-key", min_interval_seconds=0.0, max_retries=0)
        kev = KEVClient(catalog_path=os.path.join(self.upload_tmp, "missing_kev.json"), auto_sync=False)
        epss = EPSSClient(cache_path=os.path.join(self.upload_tmp, "epss.json"))

        orig_enrich = ingestion_service.enrich_and_upsert_finding

        def _fail_on_second(db, org_id, scan_id, raw_rec, **kwargs):
            res = orig_enrich(db=db, org_id=org_id, scan_id=scan_id, raw_rec=raw_rec, **kwargs)
            if raw_rec.get("cve_id") == cve2:
                raise RuntimeError("Simulated downstream persistence error on record 2")
            return res

        def _nvd_router(url, **kwargs):
            cid = (kwargs.get("params") or {}).get("cveId", "CVE-2026-88011")
            return _MockHTTPResponse(200, _nvd_payload(cid, f"Live NVD description for {cid}."))

        try:
            with patch.object(EPSSClient, "get_batch_epss", _mock_epss_batch), patch(
                "httpx.Client.get",
                side_effect=_nvd_router,
            ), patch.object(ingestion_service, "enrich_and_upsert_finding", side_effect=_fail_on_second):
                execute_scan_ingestion_job(
                    job_id,
                    self.test_db.SessionLocal,
                    nvd_client=nvd,
                    epss_client=epss,
                    kev_client=kev,
                )
        finally:
            nvd.close()
            kev.close()
            epss.close()

        db = self.test_db.SessionLocal()
        try:
            job = db.query(IngestionJobRecord).filter_by(id=job_id).first()
            self.assertEqual(job.processing_status, "Partially Completed", job.errors_json)
            self.assertEqual(job.accepted_records, 2)
            self.assertEqual(job.rejected_records, 1)
            self.assertIn("Simulated downstream persistence error", job.errors_json)

            self.assertIsNotNone(db.query(FindingRecord).filter_by(org_id=org_id, cve_id=cve1).first())
            self.assertIsNone(db.query(FindingRecord).filter_by(org_id=org_id, cve_id=cve2).first())
            self.assertIsNotNone(db.query(FindingRecord).filter_by(org_id=org_id, cve_id=cve3).first())

            self.assertIsNotNone(db.query(VulnerabilityRecord).filter_by(cve_id=cve1).first())
            self.assertIsNone(db.query(VulnerabilityRecord).filter_by(cve_id=cve2).first())
            self.assertIsNotNone(db.query(VulnerabilityRecord).filter_by(cve_id=cve3).first())
        finally:
            db.close()

    def test_06_direct_nested_integrity_error_recovery_and_top_level_commit_intact(self):
        """Inner IntegrityError during get_cve inside begin_nested() recovers cleanly without breaking outer savepoint."""
        cve_nested = "CVE-2026-88021"
        cve_top = "CVE-2026-88022"
        nvd = NVDClient(api_key="test-key", min_interval_seconds=0.0, max_retries=0)
        sess = self.test_db.SessionLocal()
        try:
            # 1. Top-level get_cve commits directly so a separate session immediately sees the row
            with patch(
                "httpx.Client.get",
                return_value=_MockHTTPResponse(200, _nvd_payload(cve_top, "Top-level committed description.")),
            ):
                nvd.get_cve(cve_top, db=sess)

            other_sess = self.test_db.SessionLocal()
            try:
                self.assertIsNotNone(other_sess.query(VulnerabilityRecord).filter_by(cve_id=cve_top).first())
            finally:
                other_sess.close()

            # 2. Nested get_cve must NOT commit if outer transaction rolls back
            # Flush an uncommitted outer DML row first so pysqlite starts a real SQL BEGIN transaction
            sess.add(
                VulnerabilityRecord(
                    cve_id="CVE-2026-88029",
                    description="Outer pending row.",
                    vendor="v",
                    product="p",
                    source="NVD_API_2.0",
                    status="FETCHED",
                    last_updated_at=time.time(),
                    created_at=time.time(),
                )
            )
            sess.flush()
            with patch(
                "httpx.Client.get",
                return_value=_MockHTTPResponse(200, _nvd_payload("CVE-2026-88023", "Rolled back nested NVD row.")),
            ):
                with sess.begin_nested():
                    nvd.get_cve("CVE-2026-88023", db=sess)
                sess.rollback()

            verify_rb = self.test_db.SessionLocal()
            try:
                self.assertIsNone(verify_rb.query(VulnerabilityRecord).filter_by(cve_id="CVE-2026-88023").first())
                self.assertIsNone(verify_rb.query(VulnerabilityRecord).filter_by(cve_id="CVE-2026-88029").first())
            finally:
                verify_rb.close()

            # 3. Inner IntegrityError during get_cve inside begin_nested() must NOT close caller savepoint
            companion_cve = "CVE-2026-88024"
            with sess.begin_nested():
                orig_flush = sess.flush
                state = {"calls": 0}

                def _flaky_flush(*args, **kwargs):
                    state["calls"] += 1
                    if state["calls"] == 1:
                        raise IntegrityError("INSERT", {}, Exception("UNIQUE constraint failed"))
                    return orig_flush(*args, **kwargs)

                with patch.object(sess, "flush", side_effect=_flaky_flush), patch(
                    "httpx.Client.get",
                    return_value=_MockHTTPResponse(200, _nvd_payload(cve_nested, "Savepoint recovered description.")),
                ):
                    res = nvd.get_cve(cve_nested, db=sess)

                # Outer savepoint remains open and usable for subsequent writes
                sess.add(
                    VulnerabilityRecord(
                        cve_id=companion_cve,
                        description="Post-recovery sibling write in same savepoint.",
                        vendor="v",
                        product="p",
                        source="NVD_API_2.0",
                        status="FETCHED",
                        last_updated_at=time.time(),
                        created_at=time.time(),
                    )
                )
            sess.commit()

            self.assertEqual(res["availability_status"], "FETCHED")
            self.assertIsNotNone(sess.query(VulnerabilityRecord).filter_by(cve_id=companion_cve).first())
        finally:
            sess.close()
            nvd.close()
