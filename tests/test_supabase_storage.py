"""Isolated automated tests for private Supabase Storage integration and local disk fallback."""

import io
import json
import os
import shutil
import tempfile
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import Settings
from backend.app.db.models import GeneratedReportRecord, IngestionJobRecord, RemediationEvidenceRecord
from backend.app.main import app
from backend.app.services import audit_service, object_storage as storage_mod, upload_security
from backend.app.services.object_storage import (
    StorageConfigurationError,
    StorageError,
    StorageObjectNotFoundError,
    build_object_key,
    normalize_supabase_url,
    object_storage,
    parse_supabase_storage_uri,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class _FakeSupabaseStorageTransport:
    """In-memory mock of Supabase Storage v1 REST endpoints gated by service-role auth."""

    def __init__(
        self,
        *,
        expected_key: str,
        bucket: str = "cybersev-artifacts",
        bucket_public: bool = False,
    ):
        self.expected_key = expected_key
        self.bucket = bucket
        self.bucket_public = bucket_public
        self.objects: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.calls: List[Tuple[str, str]] = []
        self.fail_next: Dict[str, List[Any]] = {}

    def queue_failure(self, method: str, spec: Any) -> None:
        self.fail_next.setdefault(method.upper(), []).append(spec)

    def handler(self, request: httpx.Request) -> httpx.Response:
        method = request.method.upper()
        path = request.url.path
        self.calls.append((method, path))

        auth = request.headers.get("authorization", "")
        apikey = request.headers.get("apikey", "")
        if auth != f"Bearer {self.expected_key}" or apikey != self.expected_key:
            return httpx.Response(403, json={"error": "Unauthorized"})

        queued = self.fail_next.get(method)
        if queued:
            action = queued.pop(0)
            if isinstance(action, Exception):
                raise action
            return httpx.Response(int(action), json={"error": "Simulated storage outage"})

        # Health probe: GET /storage/v1/bucket/{bucket}
        if method == "GET" and path.startswith("/storage/v1/bucket/"):
            bkt = path.split("/storage/v1/bucket/", 1)[1]
            if bkt != self.bucket:
                return httpx.Response(404, json={"error": "Bucket not found"})
            return httpx.Response(200, json={"id": self.bucket, "name": self.bucket, "public": self.bucket_public})

        # List objects: POST /storage/v1/object/list/{bucket}
        if method == "POST" and path.startswith("/storage/v1/object/list/"):
            bkt = path.split("/storage/v1/object/list/", 1)[1]
            body = json.loads(request.content.decode("utf-8")) if request.content else {}
            prefix = str(body.get("prefix") or "")
            items = []
            for (obj_bkt, obj_key), meta in self.objects.items():
                if obj_bkt == bkt and obj_key.startswith(prefix):
                    rel = obj_key[len(prefix) :]
                    if "/" not in rel:
                        items.append({"name": rel, "id": obj_key})
            return httpx.Response(200, json=items)

        # Batch delete: DELETE /storage/v1/object/{bucket} with {"prefixes": [...]}
        if method == "DELETE" and path == f"/storage/v1/object/{self.bucket}" and request.content:
            body = json.loads(request.content.decode("utf-8"))
            removed = []
            for key in body.get("prefixes", []):
                if (self.bucket, key) in self.objects:
                    del self.objects[(self.bucket, key)]
                    removed.append({"name": key})
            return httpx.Response(200, json=removed)

        # Authenticated download / existence check: GET/HEAD /storage/v1/object/authenticated/{bucket}/{key}
        auth_prefix = "/storage/v1/object/authenticated/"
        if path.startswith(auth_prefix) and method in ("GET", "HEAD"):
            rem = path[len(auth_prefix) :]
            if "/" not in rem:
                return httpx.Response(404, json={"error": "not_found"})
            bkt, key = rem.split("/", 1)
            entry = self.objects.get((bkt, key))
            if entry is None:
                return httpx.Response(404, json={"statusCode": "404", "error": "not_found"})
            if method == "HEAD":
                return httpx.Response(200, headers={"Content-Type": entry["content_type"]})
            return httpx.Response(200, content=entry["bytes"], headers={"Content-Type": entry["content_type"]})

        # Object upload / delete: POST/DELETE /storage/v1/object/{bucket}/{key}
        obj_prefix = "/storage/v1/object/"
        if path.startswith(obj_prefix):
            rem = path[len(obj_prefix) :]
            if "/" not in rem:
                return httpx.Response(404, json={"error": "not_found"})
            bkt, key = rem.split("/", 1)
            if bkt != self.bucket:
                return httpx.Response(404, json={"error": "Bucket not found"})
            if method == "POST":
                upsert = request.headers.get("x-upsert", "false").lower() == "true"
                if (bkt, key) in self.objects and not upsert:
                    return httpx.Response(409, json={"error": "Duplicate", "message": "The resource already exists"})
                self.objects[(bkt, key)] = {
                    "bytes": bytes(request.content),
                    "content_type": request.headers.get("content-type", "application/octet-stream"),
                }
                return httpx.Response(200, json={"Key": f"{bkt}/{key}"})
            if method == "DELETE":
                if (bkt, key) not in self.objects:
                    return httpx.Response(404, json={"statusCode": "404", "error": "not_found"})
                del self.objects[(bkt, key)]
                return httpx.Response(200, json={"message": "Successfully deleted"})

        return httpx.Response(400, json={"error": "Unsupported storage request"})


def _mock_nvd_get_cve(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "description": "Remote vulnerability used for Supabase storage verification.",
        "cvss_score": 8.4,
        "cvss_severity": "HIGH",
        "cpe_vendor": "openssl",
        "cpe_product": "openssl",
        "cwe_id": "CWE-119",
        "source": "TEST_NVD_STUB",
        "availability_status": "AVAILABLE",
    }


def _mock_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.45,
            "epss_percentile": 0.88,
            "source": "TEST_EPSS_STUB",
            "status": "AVAILABLE_CACHED",
            "is_live_data": False,
        }
        for cid in cve_ids
    }


def test_storage_config_validation_and_secret_redaction():
    """Validates Supabase Storage config handling, weak-key refusal, and secret redaction."""
    bad_backend = {
        "STORAGE_BACKEND": "s3",
    }
    with patch.dict(os.environ, bad_backend, clear=False):
        with pytest.raises(ValueError, match="STORAGE_BACKEND"):
            Settings.from_env().validate_configuration()

    missing_creds = {
        "STORAGE_BACKEND": "supabase",
        "SUPABASE_URL": "",
        "SUPABASE_SERVICE_ROLE_KEY": "",
    }
    with patch.dict(os.environ, missing_creds, clear=False):
        with pytest.raises(ValueError, match="SUPABASE_URL"):
            Settings.from_env().validate_configuration()

    placeholder_key = {
        "STORAGE_BACKEND": "supabase",
        "SUPABASE_URL": "https://exampleproj.supabase.co",
        "SUPABASE_SERVICE_ROLE_KEY": "change-me",
    }
    with patch.dict(os.environ, placeholder_key, clear=False):
        with pytest.raises(ValueError, match="SUPABASE_SERVICE_ROLE_KEY"):
            Settings.from_env().validate_configuration()

    valid_cfg_env = {
        "STORAGE_BACKEND": "supabase",
        "SUPABASE_URL": "https://exampleproj.supabase.co/",
        "SUPABASE_SERVICE_ROLE_KEY": "sb-test-service-role-placeholder-value-not-real-001",
        "SUPABASE_STORAGE_BUCKET": "cybersev-artifacts",
    }
    with patch.dict(os.environ, valid_cfg_env, clear=False):
        cfg = Settings.from_env()
        cfg.validate_configuration()
        assert cfg.SUPABASE_URL == "https://exampleproj.supabase.co"
        assert cfg.SUPABASE_STORAGE_BUCKET == "cybersev-artifacts"

    # Audit sanitizer must strip Supabase service-role keys if passed in metadata
    sanitized = audit_service.sanitize_audit_metadata(
        {
            "supabase_service_role_key": "sb-secret-123",
            "service_role": "sb-secret-456",
            "safe": "ok",
        }
    )
    assert sanitized["supabase_service_role_key"] == "[REDACTED]"
    assert sanitized["service_role"] == "[REDACTED]"
    assert sanitized["safe"] == "ok"


def test_supabase_storage_end_to_end_uploads_downloads_auth_retry_and_failures():
    """
    Exercises Trivy/Grype scans, CycloneDX SBOM, remediation evidence attachments,
    and PDF/CSV/JSON reports against mocked private Supabase Storage (`cybersev-artifacts`),
    covering cross-tenant 404 isolation, unauthenticated 401, retry, deletion, and outages.
    """
    dummy_url = "https://proj-test-ref.supabase.co"
    dummy_service_key = "sb-service-role-test-placeholder-never-expose-001"
    fake = _FakeSupabaseStorageTransport(expected_key=dummy_service_key, bucket="cybersev-artifacts")

    iso_db = IsolatedTestDatabase(seed_demo_data=True)
    tmp_local = tempfile.mkdtemp(prefix="sb_storage_local_unused_")
    orig_client = object_storage._http_client
    try:
        object_storage.close()
        object_storage._http_client = httpx.Client(transport=httpx.MockTransport(fake.handler))
        client = TestClient(app)

        env_vars = {
            "STORAGE_BACKEND": "supabase",
            "SUPABASE_URL": dummy_url,
            "SUPABASE_SERVICE_ROLE_KEY": dummy_service_key,
            "SUPABASE_STORAGE_BUCKET": "cybersev-artifacts",
        }
        with patch.dict(os.environ, env_vars, clear=False), patch.object(
            upload_security, "UPLOAD_BASE_DIR", tmp_local
        ), patch("backend.app.services.ingestion_service.NVDClient.get_cve", _mock_nvd_get_cve), patch(
            "backend.app.services.ingestion_service.EPSSClient.get_batch_epss", _mock_epss_batch
        ):
            # 1. Readiness checks private bucket without exposing service-role keys or URL
            ready = client.get("/api/v1/ready")
            assert ready.status_code == 200, ready.text
            ready_json = ready.json()
            assert ready_json["readiness_checks"]["storage_accessible"] is True
            assert ready_json["details"]["storage"]["backend"] == "supabase"
            assert ready_json["details"]["storage"]["bucket"] == "cybersev-artifacts"
            assert ready_json["details"]["storage"]["private"] is True
            assert dummy_service_key not in ready.text
            assert dummy_url not in ready.text

            hdrs_a, user_a = create_authenticated_headers(client, org_name="Supabase Org A", role="ADMIN")
            hdrs_b, _ = create_authenticated_headers(client, org_name="Supabase Org B", role="ADMIN")
            org_a_id = user_a["org_id"]

            asset_res = client.post(
                "/api/v1/assets",
                headers=hdrs_a,
                json={"asset_id": "SB-WEB-01", "asset_name": "sb-web-01", "environment": "Production"},
            )
            assert asset_res.status_code == 201, asset_res.text

            # 2. Raw Trivy scan upload -> Supabase Storage + download + scanner verification + retry
            trivy_payload = {
                "SchemaVersion": 2,
                "ArtifactName": "sb-web-01",
                "Results": [
                    {
                        "Target": "package-lock.json",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-8881",
                                "PkgName": "openssl",
                                "InstalledVersion": "3.0.1",
                                "FixedVersion": "3.0.2",
                                "Severity": "HIGH",
                            }
                        ],
                    }
                ],
            }
            trivy_bytes = json.dumps(trivy_payload).encode("utf-8")
            scan_res = client.post(
                "/api/v1/scans/trivy",
                headers=hdrs_a,
                data={"asset_id": "SB-WEB-01"},
                files={"file": ("trivy_sb.json", io.BytesIO(trivy_bytes), "application/json")},
            )
            assert scan_res.status_code == 202, scan_res.text
            scan_id = scan_res.json()["id"]
            assert "stored_path" not in scan_res.json()

            db = iso_db.SessionLocal()
            try:
                job = db.query(IngestionJobRecord).filter(IngestionJobRecord.id == scan_id).first()
                assert job is not None
                assert job.stored_path.startswith(f"supabase://cybersev-artifacts/{org_a_id}/scans/")
                assert os.listdir(tmp_local) == []  # Nothing written to ephemeral local disk
            finally:
                db.close()

            # Authenticated download matches uploaded bytes
            dl_scan = client.get(f"/api/v1/scans/{scan_id}/download", headers=hdrs_a)
            assert dl_scan.status_code == 200
            assert dl_scan.content == trivy_bytes
            # Unauthenticated & cross-tenant download blocked
            assert client.get(f"/api/v1/scans/{scan_id}/download").status_code == 401
            assert client.get(f"/api/v1/scans/{scan_id}/download", headers=hdrs_b).status_code == 404

            # 3. SBOM upload -> Supabase Storage + download
            cdx_bytes = json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "metadata": {"component": {"name": "sb-web-01"}},
                    "components": [{"type": "library", "name": "openssl", "version": "3.0.1"}],
                }
            ).encode("utf-8")
            sbom_res = client.post(
                "/api/v1/sbom/upload",
                headers=hdrs_a,
                data={"asset_id": "SB-WEB-01"},
                files={"file": ("cdx_sb.json", io.BytesIO(cdx_bytes), "application/json")},
            )
            assert sbom_res.status_code == 202, sbom_res.text
            sbom_job_id = sbom_res.json()["id"]
            dl_sbom = client.get(f"/api/v1/scans/{sbom_job_id}/download", headers=hdrs_a)
            assert dl_sbom.status_code == 200
            assert dl_sbom.content == cdx_bytes

            # 4. Rejected invalid upload cleans up object from Supabase Storage
            before_keys = set(fake.objects.keys())
            bad_trivy = client.post(
                "/api/v1/scans/trivy",
                headers=hdrs_a,
                files={"file": ("bad_trivy.json", io.BytesIO(b'{"not_trivy": true}'), "application/json")},
            )
            assert bad_trivy.status_code == 400
            assert set(fake.objects.keys()) == before_keys

            # 5. Remediation evidence attachment upload -> Supabase Storage + download
            finding_id = client.get("/api/v1/findings", headers=hdrs_a).json()["items"][0]["id"]
            pdf_magic = b"%PDF-1.4\n% Supabase evidence attachment bytes\n"
            evd_res = client.post(
                f"/api/v1/findings/{finding_id}/evidence",
                headers=hdrs_a,
                data={"explanation": "Patched openssl to 3.0.2 and verified container digest.", "fixed_version": "3.0.2"},
                files={"file": ("patch_proof.pdf", io.BytesIO(pdf_magic), "application/pdf")},
            )
            assert evd_res.status_code == 201, evd_res.text
            evd_id = evd_res.json()["id"]
            assert "attachment_stored_path" not in evd_res.json()

            db = iso_db.SessionLocal()
            try:
                ev_rec = db.query(RemediationEvidenceRecord).filter(RemediationEvidenceRecord.id == evd_id).first()
                assert ev_rec.attachment_stored_path.startswith(f"supabase://cybersev-artifacts/{org_a_id}/evidence/")
            finally:
                db.close()

            dl_ev = client.get(f"/api/v1/findings/{finding_id}/evidence/{evd_id}/download", headers=hdrs_a)
            assert dl_ev.status_code == 200
            assert dl_ev.content == pdf_magic
            assert client.get(f"/api/v1/findings/{finding_id}/evidence/{evd_id}/download").status_code == 401
            assert client.get(f"/api/v1/findings/{finding_id}/evidence/{evd_id}/download", headers=hdrs_b).status_code == 404

            # Clean verification scan via Supabase Storage (with patched openssl inventory)
            clean_trivy = {
                "SchemaVersion": 2,
                "ArtifactName": "sb-web-01",
                "Results": [
                    {
                        "Target": "package-lock.json",
                        "Class": "lang-pkgs",
                        "Packages": [{"Name": "openssl", "Version": "3.0.2"}],
                        "Vulnerabilities": [],
                    }
                ],
            }
            clean_scan = client.post(
                "/api/v1/scans/trivy",
                headers=hdrs_a,
                data={"asset_id": "SB-WEB-01"},
                files={"file": ("clean_reverify.json", io.BytesIO(json.dumps(clean_trivy).encode()), "application/json")},
            )
            assert clean_scan.status_code == 202
            ver_res = client.post(
                f"/api/v1/findings/{finding_id}/verify",
                headers=hdrs_a,
                json={"method": "SCANNER", "scan_id": clean_scan.json()["id"], "note": "Clean re-scan from Supabase Storage."},
            )
            assert ver_res.status_code == 201, ver_res.text
            assert ver_res.json()["outcome"] == "VERIFIED_FIXED"

            # 6. Generated PDF, CSV, JSON reports -> Supabase Storage + download + delete
            report_ids = []
            for fmt, magic in (("PDF", b"%PDF"), ("CSV", b"# Report,"), ("JSON", b"{")):
                gen = client.post(
                    "/api/v1/reports/generate",
                    headers=hdrs_a,
                    json={"report_type": "EXECUTIVE_SECURITY_POSTURE", "export_format": fmt},
                )
                assert gen.status_code == 201, gen.text
                rid = gen.json()["id"]
                report_ids.append(rid)
                dl_rep = client.get(f"/api/v1/reports/{rid}/download", headers=hdrs_a)
                assert dl_rep.status_code == 200
                assert dl_rep.content.startswith(magic)
                assert client.get(f"/api/v1/reports/{rid}/download", headers=hdrs_b).status_code == 404
                assert client.get(f"/api/v1/reports/{rid}/download").status_code == 401

            db = iso_db.SessionLocal()
            try:
                rep_rec = db.query(GeneratedReportRecord).filter(GeneratedReportRecord.id == report_ids[0]).first()
                assert rep_rec.stored_path.startswith(f"supabase://cybersev-artifacts/{org_a_id}/reports/")
                # 7. Retry scan job against Supabase Storage after transient storage glitch
                job_retry = db.query(IngestionJobRecord).filter(IngestionJobRecord.id == scan_id).first()
                job_retry.processing_status = "Failed"
                db.commit()
            finally:
                db.close()

            fake.queue_failure("HEAD", 503)
            retry_res = client.post(f"/api/v1/scans/{scan_id}/retry", headers=hdrs_a)
            assert retry_res.status_code == 202, retry_res.text

            # 8. Cross-tenant object key defense in depth
            assert parse_supabase_storage_uri(f"supabase://cybersev-artifacts/{org_a_id}/reports/a.pdf") == (
                "cybersev-artifacts",
                f"{org_a_id}/reports/a.pdf",
            )
            with pytest.raises(StorageObjectNotFoundError):
                object_storage.get_bytes(
                    f"supabase://cybersev-artifacts/{org_a_id}/reports/a.pdf",
                    expected_org_id="org-other-tenant",
                )

            # 9. Missing object handling (remove underlying bucket object directly)
            db = iso_db.SessionLocal()
            try:
                rep_target = db.query(GeneratedReportRecord).filter(GeneratedReportRecord.id == report_ids[1]).first()
                _, missing_key = parse_supabase_storage_uri(rep_target.stored_path)
            finally:
                db.close()
            del fake.objects[("cybersev-artifacts", missing_key)]
            miss_dl = client.get(f"/api/v1/reports/{report_ids[1]}/download", headers=hdrs_a)
            assert miss_dl.status_code == 404

            # 10. Storage outage failure handling (no secret exposure, clean 502/503)
            for _ in range(3):
                fake.queue_failure("GET", httpx.ConnectError("upstream unreachable"))
            outage_dl = client.get(f"/api/v1/reports/{report_ids[0]}/download", headers=hdrs_a)
            assert outage_dl.status_code == 503
            assert dummy_service_key not in outage_dl.text
            assert dummy_url not in outage_dl.text

            for _ in range(3):
                fake.queue_failure("GET", 500)
            unready = client.get("/api/v1/ready")
            assert unready.status_code == 503
            assert unready.json()["readiness_checks"]["storage_accessible"] is False

            # 11. Authenticated ADMIN report & scan deletions clean up remote object + DB row
            assert client.delete(f"/api/v1/reports/{report_ids[0]}", headers=hdrs_b).status_code == 404
            del_rep = client.delete(f"/api/v1/reports/{report_ids[0]}", headers=hdrs_a)
            assert del_rep.status_code == 200
            assert client.get(f"/api/v1/reports/{report_ids[0]}", headers=hdrs_a).status_code == 404

            assert client.delete(f"/api/v1/scans/{scan_id}", headers=hdrs_b).status_code == 404
            del_scan = client.delete(f"/api/v1/scans/{scan_id}", headers=hdrs_a)
            assert del_scan.status_code == 200
            assert client.get(f"/api/v1/scans/{scan_id}", headers=hdrs_a).status_code == 404

    finally:
        object_storage.close()
        object_storage._http_client = orig_client
        iso_db.close()
        shutil.rmtree(tmp_local, ignore_errors=True)


def test_local_filesystem_storage_remains_default_for_development():
    """Verifies local filesystem mode continues working when Supabase Storage env vars are omitted."""
    iso_db = IsolatedTestDatabase(seed_demo_data=True)
    tmp_local = tempfile.mkdtemp(prefix="sb_storage_dev_local_")
    try:
        client = TestClient(app)
        with patch.dict(
            os.environ,
            {"STORAGE_BACKEND": "local", "SUPABASE_URL": "", "SUPABASE_SERVICE_ROLE_KEY": ""},
            clear=False,
        ), patch.object(upload_security, "UPLOAD_BASE_DIR", tmp_local):
            assert object_storage.active_backend() == "local"
            hdrs, _ = create_authenticated_headers(client, org_name="Local Dev Storage Org", role="ADMIN")
            rpt = client.post(
                "/api/v1/reports/generate",
                headers=hdrs,
                json={"report_type": "EXECUTIVE_SECURITY_POSTURE", "export_format": "JSON"},
            )
            assert rpt.status_code == 201, rpt.text
            rid = rpt.json()["id"]
            dl = client.get(f"/api/v1/reports/{rid}/download", headers=hdrs)
            assert dl.status_code == 200
            db = iso_db.SessionLocal()
            try:
                rec = db.query(GeneratedReportRecord).filter(GeneratedReportRecord.id == rid).first()
                assert os.path.exists(rec.stored_path)
                assert os.path.commonpath([os.path.realpath(tmp_local), os.path.realpath(rec.stored_path)]) == os.path.realpath(tmp_local)
            finally:
                db.close()
    finally:
        iso_db.close()
        shutil.rmtree(tmp_local, ignore_errors=True)


def test_object_key_and_bucket_guards():
    assert build_object_key("org-abc", "reports", "rpt-1.pdf") == "org-abc/reports/rpt-1.pdf"
    with pytest.raises(StorageConfigurationError):
        object_storage.close()
        with patch.dict(os.environ, {"STORAGE_BACKEND": "supabase", "SUPABASE_URL": "", "SUPABASE_SERVICE_ROLE_KEY": ""}, clear=False):
            object_storage.active_backend()
    with pytest.raises(ValueError):
        build_object_key("org-abc", "reports", "a" * 500 + ".pdf")


def test_supabase_url_normalization_and_health_error_diagnostics():
    """Verifies safe URL normalization and non-secret transport error surfacing in readiness."""
    # Accepts valid URLs, trims quotes/slashes, strips /storage/v1 or /rest/v1, maps S3 host -> REST host
    assert normalize_supabase_url(' "https://proj123.supabase.co/" ') == "https://proj123.supabase.co"
    assert normalize_supabase_url("https://proj123.supabase.co/storage/v1") == "https://proj123.supabase.co"
    assert normalize_supabase_url("https://proj123.supabase.co/storage/v1/s3") == "https://proj123.supabase.co"
    assert normalize_supabase_url("https://proj123.storage.supabase.co/storage/v1/s3") == "https://proj123.supabase.co"

    # Rejects dashboard URL and direct database host explicitly
    with pytest.raises(StorageConfigurationError) as dash_exc:
        normalize_supabase_url("https://supabase.com/dashboard/project/proj123")
    assert dash_exc.value.error_code == "DashboardURLProvided"

    with pytest.raises(StorageConfigurationError) as db_exc:
        normalize_supabase_url("https://db.proj123.supabase.co")
    assert db_exc.value.error_code == "DatabaseHostProvided"

    # Readiness surfaces exact transport exception class cleanly without exposing URL/key
    fake = _FakeSupabaseStorageTransport(expected_key="sb-diag-placeholder-key-001", bucket="cybersev-artifacts")
    iso_db = IsolatedTestDatabase(seed_demo_data=True)
    orig_client = object_storage._http_client
    try:
        object_storage.close()
        object_storage._http_client = httpx.Client(transport=httpx.MockTransport(fake.handler))
        client = TestClient(app)
        base_env = {
            "STORAGE_BACKEND": "supabase",
            "SUPABASE_URL": "https://proj123.supabase.co",
            "SUPABASE_SERVICE_ROLE_KEY": "sb-diag-placeholder-key-001",
            "SUPABASE_STORAGE_BUCKET": "cybersev-artifacts",
        }
        with patch.dict(os.environ, base_env, clear=False):
            for _ in range(3):
                fake.queue_failure("GET", httpx.ConnectError("Name or service not known"))
            r_conn = client.get("/api/v1/ready")
            assert r_conn.status_code == 503
            assert r_conn.json()["readiness_checks"]["storage_accessible"] is False
            assert r_conn.json()["details"]["storage"]["error"] == "ConnectError"
            assert "sb-diag-placeholder-key-001" not in r_conn.text
            assert "proj123.supabase.co" not in r_conn.text

            for _ in range(3):
                fake.queue_failure("GET", httpx.ConnectTimeout("timed out"))
            r_to = client.get("/api/v1/ready")
            assert r_to.status_code == 503
            assert r_to.json()["details"]["storage"]["error"] == "ConnectTimeout"

        with patch.dict(
            os.environ,
            {**base_env, "SUPABASE_URL": "https://supabase.com/dashboard/project/proj123"},
            clear=False,
        ):
            r_dash = client.get("/api/v1/ready")
            assert r_dash.status_code == 503
            assert r_dash.json()["readiness_checks"]["storage_accessible"] is False
            assert r_dash.json()["details"]["storage"]["error"] == "DashboardURLProvided"

        with patch.dict(
            os.environ,
            {**base_env, "SUPABASE_SERVICE_ROLE_KEY": "sb_publishable_fake_placeholder_001"},
            clear=False,
        ):
            r_pub = client.get("/api/v1/ready")
            assert r_pub.status_code == 503
            assert r_pub.json()["details"]["storage"]["error"] == "PublishableKeyProvided"
    finally:
        object_storage.close()
        object_storage._http_client = orig_client
        iso_db.close()


def test_sb_secret_key_uses_apikey_header_without_bearer_jwt_and_surfaces_http_400_reason():
    """
    New Supabase `sb_secret_` keys are non-JWT opaque keys: sending `Authorization: Bearer sb_secret_...`
    triggers HTTP 400 Invalid Compact JWS on Supabase Storage, so only `apikey` must be sent.
    """
    seen_headers: List[Dict[str, str]] = []
    secret_key = "sb_secret_test_placeholder_key_value_001"
    objects: Dict[str, bytes] = {}

    def _sb_secret_handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append({k.lower(): v for k, v in request.headers.items()})
        auth = request.headers.get("authorization")
        apikey = request.headers.get("apikey")
        # Simulate strict Supabase Storage rejecting Bearer sb_secret_ with HTTP 400 Invalid Compact JWS
        if auth and auth.startswith("Bearer sb_secret_"):
            return httpx.Response(400, json={"statusCode": "400", "error": "Invalid Compact JWS"})
        if apikey != secret_key:
            return httpx.Response(401, json={"error": "Unauthorized"})

        p = request.url.path
        if p == "/storage/v1/bucket/cybersev-artifacts":
            return httpx.Response(200, json={"id": "cybersev-artifacts", "public": False})
        if p == "/storage/v1/bucket/missing-bucket":
            return httpx.Response(400, json={"statusCode": "404", "error": "Bucket not found"})
        if request.method == "POST" and p.startswith("/storage/v1/object/cybersev-artifacts/"):
            key = p.split("/storage/v1/object/cybersev-artifacts/", 1)[1]
            objects[key] = bytes(request.content)
            return httpx.Response(200, json={"Key": f"cybersev-artifacts/{key}"})
        if request.method == "GET" and p.startswith("/storage/v1/object/authenticated/cybersev-artifacts/"):
            key = p.split("/storage/v1/object/authenticated/cybersev-artifacts/", 1)[1]
            return httpx.Response(200, content=objects[key])
        if request.method == "DELETE" and p.startswith("/storage/v1/object/cybersev-artifacts/"):
            key = p.split("/storage/v1/object/cybersev-artifacts/", 1)[1]
            objects.pop(key, None)
            return httpx.Response(200, json={"message": "Deleted"})
        return httpx.Response(404, json={"error": "not_found"})

    iso_db = IsolatedTestDatabase(seed_demo_data=True)
    orig_client = object_storage._http_client
    try:
        object_storage.close()
        object_storage._http_client = httpx.Client(transport=httpx.MockTransport(_sb_secret_handler))
        client = TestClient(app)
        env = {
            "STORAGE_BACKEND": "supabase",
            "SUPABASE_URL": "https://proj123.supabase.co",
            "SUPABASE_SERVICE_ROLE_KEY": f' "{secret_key}" ',
            "SUPABASE_STORAGE_BUCKET": "cybersev-artifacts",
        }
        with patch.dict(os.environ, env, clear=False):
            r = client.get("/api/v1/ready")
            assert r.status_code == 200, r.text
            assert r.json()["readiness_checks"]["storage_accessible"] is True
            assert r.json()["details"]["storage"]["private"] is True
            assert "authorization" not in seen_headers[-1]
            assert seen_headers[-1]["apikey"] == secret_key

            # Verify put/get/delete roundtrip under sb_secret_ key
            uri = object_storage.put_bytes(
                org_id="org-sb-secret",
                category="reports",
                filename="rpt-1.pdf",
                raw_bytes=b"%PDF-sb-secret-ok",
                content_type="application/pdf",
            )
            assert object_storage.get_bytes(uri, expected_org_id="org-sb-secret") == b"%PDF-sb-secret-ok"
            assert object_storage.delete_object(uri, expected_org_id="org-sb-secret") is True

            # Verify HTTP 400 Bucket not found surfaces safe detail token
            with patch.dict(os.environ, {**env, "SUPABASE_STORAGE_BUCKET": "missing-bucket"}, clear=False):
                r_miss = client.get("/api/v1/ready")
                assert r_miss.status_code == 503
                assert r_miss.json()["details"]["storage"]["error"] == "HTTP_400:Bucket_not_found"
    finally:
        object_storage.close()
        object_storage._http_client = orig_client
        iso_db.close()


def test_health_generic_error_prefers_sanitized_message_and_status_code():
    """
    When Supabase Storage returns `{"error": "Error", "message": ...}`, check_health()
    must surface the meaningful message (and distinct statusCode) while redacting secrets/URLs.
    """
    scenarios = [
        (
            400,
            {"statusCode": "404", "error": "Error", "message": "Bucket not found"},
            "HTTP_400:404_Bucket_not_found",
        ),
        (
            400,
            {"statusCode": "400", "error": "Error", "message": "Invalid Compact JWS"},
            "HTTP_400:Invalid_Compact_JWS",
        ),
        (
            400,
            {
                "statusCode": "401",
                "error": "Error",
                "message": "Auth Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig url https://proj123.supabase.co/storage/v1",
            },
            "HTTP_400:401_Auth_cred_redacted_url_url_redacted",
        ),
        (
            400,
            {
                "statusCode": "403",
                "error": "Error",
                "message": "Rejected sb_secret_real_secret_value with password=mysecret and apikey=anothersecret",
            },
            "HTTP_400:403_Rejected_key_redacted_with_cred_redacted_and_cred_redacted",
        ),
    ]

    orig_client = object_storage._http_client
    iso_db = IsolatedTestDatabase(seed_demo_data=True)
    try:
        client = TestClient(app)
        env = {
            "STORAGE_BACKEND": "supabase",
            "SUPABASE_URL": "https://proj123.supabase.co",
            "SUPABASE_SERVICE_ROLE_KEY": "sb_secret_test_placeholder_key_value_001",
            "SUPABASE_STORAGE_BUCKET": "cybersev-artifacts",
        }
        for http_status, body, expected_error in scenarios:
            object_storage.close()
            object_storage._http_client = httpx.Client(
                transport=httpx.MockTransport(
                    lambda req, s=http_status, b=body: httpx.Response(s, json=b)
                )
            )
            with patch.dict(os.environ, env, clear=False):
                r = client.get("/api/v1/ready")
                assert r.status_code == 503
                err = r.json()["details"]["storage"]["error"]
                assert err == expected_error
                assert not err.endswith("_")
                assert "eyJ" not in err
                assert "sb_secret_" not in err
                assert "https://" not in err
                assert "mysecret" not in err
                assert "anothersecret" not in err
                assert "Bearer" not in err
    finally:
        object_storage.close()
        object_storage._http_client = orig_client
        iso_db.close()
