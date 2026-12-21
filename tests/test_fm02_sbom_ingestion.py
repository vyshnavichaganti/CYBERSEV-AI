import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.db.models import (
    AuditLogRecord,
    IngestionJobRecord,
    SBOMComponentRecord,
    SBOMDocumentRecord,
)
from backend.app.main import app
from backend.app.services.ingestion_service import execute_sbom_ingestion_job
from src.ingestion.sbom_parser import parse_sbom_document
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class TestFM02SbomIngestionFix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_fm02_uploads_")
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

    def _create_asset(self, headers: dict, name: str) -> str:
        resp = self.client.post(
            "/api/v1/assets",
            headers=headers,
            json={
                "asset_name": name,
                "asset_type": "Application",
                "environment": "Production",
                "business_criticality": "Critical",
            },
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        return resp.json()["asset_id"]

    def test_01_cyclonedx_and_spdx_ingestion_and_tenant_asset_linking(self):
        hdrs_a, _ = create_authenticated_headers(
            self.client, org_name="FM02 Primary Org", role="ADMIN"
        )
        hdrs_b, _ = create_authenticated_headers(
            self.client, org_name="FM02 Isolated Org", role="ADMIN"
        )
        asset_id = self._create_asset(hdrs_a, "fm02-billing-app")

        cyclonedx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm02-billing-app"}},
            "components": [
                {
                    "type": "library",
                    "name": "requests",
                    "version": "2.31.0",
                    "purl": "pkg:pypi/requests@2.31.0",
                },
                {
                    "type": "library",
                    "name": "cryptography",
                    "version": "42.0.5",
                    "purl": "pkg:pypi/cryptography@42.0.5",
                },
            ],
        }
        up_cdx = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs_a,
            data={"asset_id": asset_id},
            files={
                "file": (
                    "cyclonedx.json",
                    json.dumps(cyclonedx),
                    "application/json",
                )
            },
        )
        self.assertEqual(up_cdx.status_code, 202, up_cdx.text)
        cdx_job_id = up_cdx.json()["id"]
        cdx_job = self.client.get(
            f"/api/v1/scans/{cdx_job_id}", headers=hdrs_a
        ).json()
        self.assertEqual(cdx_job["processing_status"], "Completed")
        self.assertIsNone(cdx_job["error_summary"])
        cdx_sbom_id = cdx_job["metadata"]["sbom_id"]

        spdx = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "fm02-spdx-service",
            "packages": [
                {
                    "SPDXID": "SPDXRef-Flask",
                    "name": "flask",
                    "versionInfo": "3.0.3",
                    "externalRefs": [
                        {
                            "referenceType": "purl",
                            "referenceLocator": "pkg:pypi/flask@3.0.3",
                        }
                    ],
                }
            ],
        }
        up_spdx = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs_a,
            data={"asset_id": asset_id},
            files={"file": ("spdx.json", json.dumps(spdx), "application/json")},
        )
        self.assertEqual(up_spdx.status_code, 202, up_spdx.text)
        spdx_job_id = up_spdx.json()["id"]
        spdx_job = self.client.get(
            f"/api/v1/scans/{spdx_job_id}", headers=hdrs_a
        ).json()
        self.assertEqual(spdx_job["processing_status"], "Completed")
        self.assertIsNone(spdx_job["error_summary"])
        spdx_sbom_id = spdx_job["metadata"]["sbom_id"]

        # Verify persisted DB linkage, tenant ownership, and completion audit events
        db = self.test_db.SessionLocal()
        try:
            cdx_doc = (
                db.query(SBOMDocumentRecord)
                .filter(SBOMDocumentRecord.id == cdx_sbom_id)
                .first()
            )
            spdx_doc = (
                db.query(SBOMDocumentRecord)
                .filter(SBOMDocumentRecord.id == spdx_sbom_id)
                .first()
            )
            self.assertIsNotNone(cdx_doc)
            self.assertIsNotNone(spdx_doc)
            self.assertEqual(cdx_doc.asset_id, asset_id)
            self.assertEqual(spdx_doc.asset_id, asset_id)
            self.assertEqual(cdx_doc.org_id, spdx_doc.org_id)

            cdx_comps = (
                db.query(SBOMComponentRecord)
                .filter(SBOMComponentRecord.sbom_id == cdx_sbom_id)
                .all()
            )
            spdx_comps = (
                db.query(SBOMComponentRecord)
                .filter(SBOMComponentRecord.sbom_id == spdx_sbom_id)
                .all()
            )
            self.assertEqual(len(cdx_comps), 2)
            self.assertEqual(len(spdx_comps), 1)
            self.assertTrue(all(c.asset_id == asset_id for c in cdx_comps))
            self.assertTrue(all(c.org_id == cdx_doc.org_id for c in cdx_comps))

            cdx_audits = (
                db.query(AuditLogRecord)
                .filter(
                    AuditLogRecord.org_id == cdx_doc.org_id,
                    AuditLogRecord.action == "SBOM_INGESTION_COMPLETE",
                    AuditLogRecord.resource_id == cdx_sbom_id,
                )
                .all()
            )
            self.assertEqual(len(cdx_audits), 1)
            self.assertEqual(
                json.loads(cdx_audits[0].metadata_json)["job_id"], cdx_job_id
            )
        finally:
            db.close()

        # Cross-tenant isolation check
        self.assertEqual(
            self.client.get(
                f"/api/v1/sbom/{cdx_sbom_id}/components", headers=hdrs_b
            ).status_code,
            404,
        )

    def test_02_regression_missing_records_key_in_sbom_parser_output(self):
        cyclonedx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm02-regression"}},
            "components": [
                {
                    "type": "library",
                    "name": "click",
                    "version": "8.1.7",
                    "purl": "pkg:pypi/click@8.1.7",
                }
            ],
        }
        parsed = parse_sbom_document(cyclonedx)
        # Pre-fix bug accessed parsed["records"], which parse_sbom_document never emits.
        self.assertIn("components", parsed)
        self.assertNotIn("records", parsed)

        hdrs, _ = create_authenticated_headers(
            self.client, org_name="FM02 Regression Org", role="ADMIN"
        )
        asset_id = self._create_asset(hdrs, "fm02-regression-app")
        up = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={
                "file": (
                    "regression.json",
                    json.dumps(cyclonedx),
                    "application/json",
                )
            },
        )
        self.assertEqual(up.status_code, 202, up.text)
        job_data = self.client.get(
            f"/api/v1/scans/{up.json()['id']}", headers=hdrs
        ).json()
        self.assertEqual(job_data["processing_status"], "Completed")
        self.assertEqual(job_data["accepted_records"], 1)

    def test_03_invalid_sbom_and_worker_failure_rollback_without_partial_components(self):
        hdrs, user = create_authenticated_headers(
            self.client, org_name="FM02 Failure Org", role="ADMIN"
        )
        asset_id = self._create_asset(hdrs, "fm02-failure-app")

        # 1. API upload pre-validation rejects malformed SBOM cleanly
        bad_resp = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={
                "file": (
                    "invalid_sbom.json",
                    b'{"not_an_sbom": true}',
                    "application/json",
                )
            },
        )
        self.assertEqual(bad_resp.status_code, 400)
        self.assertEqual(
            len(
                self.client.get(
                    f"/api/v1/sbom?asset_id={asset_id}", headers=hdrs
                ).json()["items"]
            ),
            0,
        )

        # 2. Direct worker failure during execute_sbom_ingestion_job rolls back cleanly
        fd, bad_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        with open(bad_path, "w", encoding="utf-8") as handle:
            handle.write("{corrupted-json")

        db = self.test_db.SessionLocal()
        try:
            fail_job = IngestionJobRecord(
                id="ing-fm02fail1",
                org_id=user["org_id"],
                asset_id=asset_id,
                uploaded_by_user_id=user["id"],
                ingestion_type="SBOM_CYCLONEDX",
                source_name="CycloneDX",
                filename="corrupted.json",
                file_hash="badhash001",
                file_size_bytes=15,
                stored_path=bad_path,
                processing_status="Uploaded",
            )
            db.add(fail_job)
            db.commit()
        finally:
            db.close()

        try:
            execute_sbom_ingestion_job("ing-fm02fail1", self.test_db.SessionLocal)
            db = self.test_db.SessionLocal()
            try:
                job_row = (
                    db.query(IngestionJobRecord)
                    .filter(IngestionJobRecord.id == "ing-fm02fail1")
                    .first()
                )
                self.assertEqual(job_row.processing_status, "Failed")
                self.assertIsNotNone(job_row.error_summary)
                self.assertEqual(
                    db.query(SBOMDocumentRecord)
                    .filter(SBOMDocumentRecord.ingestion_job_id == "ing-fm02fail1")
                    .count(),
                    0,
                )
                self.assertEqual(
                    db.query(SBOMComponentRecord)
                    .filter(SBOMComponentRecord.asset_id == asset_id)
                    .count(),
                    0,
                )
                fail_audits = (
                    db.query(AuditLogRecord)
                    .filter(
                        AuditLogRecord.org_id == user["org_id"],
                        AuditLogRecord.action == "SBOM_INGESTION_FAILED",
                        AuditLogRecord.resource_id == "ing-fm02fail1",
                    )
                    .all()
                )
                self.assertEqual(len(fail_audits), 1)
            finally:
                db.close()
        finally:
            if os.path.exists(bad_path):
                os.remove(bad_path)

    def test_04_retrying_failed_job_produces_no_duplicate_components_or_audits(self):
        hdrs, user = create_authenticated_headers(
            self.client, org_name="FM02 Retry Org", role="ADMIN"
        )
        asset_id = self._create_asset(hdrs, "fm02-retry-app")

        fd, retry_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        with open(retry_path, "w", encoding="utf-8") as handle:
            handle.write("not valid json")

        db = self.test_db.SessionLocal()
        try:
            job = IngestionJobRecord(
                id="ing-fm02retry1",
                org_id=user["org_id"],
                asset_id=asset_id,
                uploaded_by_user_id=user["id"],
                ingestion_type="SBOM_CYCLONEDX",
                source_name="CycloneDX",
                filename="retry-sbom.json",
                file_hash="retryhash001",
                file_size_bytes=200,
                stored_path=retry_path,
                processing_status="Uploaded",
            )
            db.add(job)
            db.commit()
        finally:
            db.close()

        try:
            # Fail twice on the same job_id -> must stay 1 SBOM_INGESTION_FAILED audit
            execute_sbom_ingestion_job("ing-fm02retry1", self.test_db.SessionLocal)
            execute_sbom_ingestion_job("ing-fm02retry1", self.test_db.SessionLocal)

            db = self.test_db.SessionLocal()
            try:
                self.assertEqual(
                    db.query(AuditLogRecord)
                    .filter(
                        AuditLogRecord.org_id == user["org_id"],
                        AuditLogRecord.action == "SBOM_INGESTION_FAILED",
                        AuditLogRecord.resource_id == "ing-fm02retry1",
                    )
                    .count(),
                    1,
                )
            finally:
                db.close()

            # Replace stored payload with valid CycloneDX SBOM and retry via API + duplicate worker run
            valid_cdx = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"component": {"name": "fm02-retry-app"}},
                "components": [
                    {
                        "type": "library",
                        "name": "pydantic",
                        "version": "2.7.0",
                        "purl": "pkg:pypi/pydantic@2.7.0",
                    },
                    {
                        "type": "library",
                        "name": "uvicorn",
                        "version": "0.29.0",
                        "purl": "pkg:pypi/uvicorn@0.29.0",
                    },
                ],
            }
            with open(retry_path, "w", encoding="utf-8") as handle:
                json.dump(valid_cdx, handle)

            retry_resp = self.client.post(
                "/api/v1/scans/ing-fm02retry1/retry", headers=hdrs
            )
            self.assertEqual(retry_resp.status_code, 202, retry_resp.text)
            retried_job = self.client.get(
                "/api/v1/scans/ing-fm02retry1", headers=hdrs
            ).json()
            self.assertEqual(retried_job["processing_status"], "Completed")

            # Re-executing the same job_id again must create zero duplicate components or audits
            execute_sbom_ingestion_job("ing-fm02retry1", self.test_db.SessionLocal)

            db = self.test_db.SessionLocal()
            try:
                sbom_docs = (
                    db.query(SBOMDocumentRecord)
                    .filter(SBOMDocumentRecord.asset_id == asset_id)
                    .all()
                )
                self.assertEqual(len(sbom_docs), 1)
                self.assertEqual(
                    db.query(SBOMComponentRecord)
                    .filter(SBOMComponentRecord.sbom_id == sbom_docs[0].id)
                    .count(),
                    2,
                )
                complete_audits = (
                    db.query(AuditLogRecord)
                    .filter(
                        AuditLogRecord.org_id == user["org_id"],
                        AuditLogRecord.action == "SBOM_INGESTION_COMPLETE",
                        AuditLogRecord.resource_id == sbom_docs[0].id,
                    )
                    .all()
                )
                matching_job_audits = [
                    a
                    for a in complete_audits
                    if a.metadata_json
                    and json.loads(a.metadata_json).get("job_id") == "ing-fm02retry1"
                ]
                self.assertEqual(len(matching_job_audits), 1)
            finally:
                db.close()
        finally:
            if os.path.exists(retry_path):
                os.remove(retry_path)


if __name__ == "__main__":
    unittest.main()
