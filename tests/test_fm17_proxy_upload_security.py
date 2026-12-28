import asyncio
import io
import json
import os
import shutil
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.core.config import (
    Settings,
    is_trusted_proxy_ip,
    parse_trusted_proxy_networks,
    settings,
)
from backend.app.main import app
from backend.app.middleware.rate_limit import RateLimitMiddleware
from backend.app.services import upload_security
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _mock_nvd_get_cve(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "description": "Mocked NVD advisory for FM-17 security tests.",
        "cvss_score": 8.1,
        "cvss_severity": "HIGH",
        "cpe_vendor": "openssl",
        "cpe_product": "openssl",
        "cwe_id": "CWE-119",
        "source": "FM17_TEST_FIXTURE",
        "availability_status": "AVAILABLE",
        "last_updated_at": "2026-12-10T00:00:00Z",
    }


def _mock_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.42,
            "epss_percentile": 0.85,
            "source": "FM17_TEST_FIXTURE",
            "status": "AVAILABLE_CACHED",
            "is_live_data": False,
            "fetched_at": "2026-12-10T00:00:00Z",
        }
        for cid in cve_ids
    }


def _mock_epss_score(self, cve_id: str, db=None):
    return _mock_epss_batch(self, [cve_id])[cve_id]


def _get_rate_limit_middleware() -> RateLimitMiddleware:
    if app.middleware_stack is None:
        app.middleware_stack = app.build_middleware_stack()
    mw = app.middleware_stack
    while mw is not None:
        if isinstance(mw, RateLimitMiddleware) or hasattr(mw, "auth_requests"):
            return mw
        mw = getattr(mw, "app", None)
    raise AssertionError("RateLimitMiddleware not found on app.middleware_stack")


class TestFM17ProxyUploadSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_fm17_uploads_")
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

    def _clear_rate_buckets(self):
        mw = _get_rate_limit_middleware()
        mw.auth_requests.clear()
        mw.requests.clear()

    def test_01_trusted_proxy_resolution_right_to_left_and_spoof_resistance(self):
        mw = _get_rate_limit_middleware()
        orig_trust = settings.TRUST_PROXY_HEADERS
        orig_cidrs = list(settings.TRUSTED_PROXY_CIDRS)
        try:
            # A) Refuses wildcard / all-IP proxy CIDRs
            for bad in (["0.0.0.0/0"], ["::/0"], ["*"]):
                with self.assertRaises(ValueError):
                    parse_trusted_proxy_networks(bad)

            # B) Untrusted direct peer IP CANNOT spoof X-Forwarded-For even when TRUST_PROXY_HEADERS=True
            settings.TRUST_PROXY_HEADERS = True
            settings.TRUSTED_PROXY_CIDRS = ["127.0.0.1/32", "10.20.0.0/16"]
            untrusted_conn = SimpleNamespace(
                client=SimpleNamespace(host="198.51.100.77"),
                headers={"x-forwarded-for": "1.2.3.4, 203.0.113.9", "x-real-ip": "1.2.3.4"},
            )
            self.assertEqual(mw._resolve_client_key(untrusted_conn), "198.51.100.77")
            self.assertFalse(is_trusted_proxy_ip("198.51.100.77"))

            # C) Multiple X-Forwarded-For hops from trusted proxy resolves right-to-left (ignores spoofed left prefix)
            trusted_conn = SimpleNamespace(
                client=SimpleNamespace(host="127.0.0.1"),
                headers={"x-forwarded-for": "1.1.1.1, 203.0.113.42, 10.20.1.5"},
            )
            self.assertEqual(mw._resolve_client_key(trusted_conn), "203.0.113.42")

            # D) Malformed non-IP XFF entry from trusted proxy without real client IP falls back cleanly to peer IP
            garbage_conn = SimpleNamespace(
                client=SimpleNamespace(host="127.0.0.1"),
                headers={"x-forwarded-for": "evil-spoofed-value"},
            )
            self.assertEqual(mw._resolve_client_key(garbage_conn), "127.0.0.1")

            # E) HTTP rate-limit enforcement: rotating leftmost X-Forwarded-For when trusted proxy appends true IP
            #    cannot evade AUTH_RATE_LIMIT_REQUESTS
            orig_auth_limit = settings.AUTH_RATE_LIMIT_REQUESTS
            try:
                settings.AUTH_RATE_LIMIT_REQUESTS = 2
                self._clear_rate_buckets()
                # Simulate an appending proxy appending verified peer IP 203.0.113.88 after attacker spoof
                statuses = []
                for idx in range(3):
                    r = self.client.post(
                        "/api/v1/auth/login",
                        json={"email": "attacker@example.com", "password": "BadPassword!123"},
                        headers={"X-Forwarded-For": f"198.51.100.{idx + 1}, 203.0.113.88"},
                    )
                    statuses.append(r.status_code)
                self.assertEqual(statuses, [401, 401, 429])
            finally:
                settings.AUTH_RATE_LIMIT_REQUESTS = orig_auth_limit
                self._clear_rate_buckets()
        finally:
            settings.TRUST_PROXY_HEADERS = orig_trust
            settings.TRUSTED_PROXY_CIDRS = orig_cidrs

    def test_02_trusted_host_cors_and_body_size_including_chunked_streaming(self):
        # 1. Host header injection blocked
        bad_host = self.client.get("/api/v1/health", headers={"Host": "evil.attacker.com"})
        self.assertEqual(bad_host.status_code, 400)
        self.assertEqual(bad_host.json()["error"]["code"], "INVALID_HOST_HEADER")

        # 2. Strict production refuses wildcard CORS and wildcard ALLOWED_HOSTS
        with patch.dict(
            os.environ,
            {
                "ENVIRONMENT": "production",
                "ALLOW_INSECURE_DEV_DEFAULTS": "false",
                "JWT_SECRET_KEY": "a-very-strong-production-secret-key-with-more-than-32-chars",
                "CORS_ALLOWED_ORIGINS": "https://app.cybersev.example",
                "ALLOWED_HOSTS": "*",
            },
            clear=False,
        ):
            with self.assertRaises(ValueError):
                Settings.from_env().validate_configuration()

        # 3. Negative Content-Length rejected cleanly
        neg_cl = self.client.post(
            "/api/v1/predict",
            content=b"{}",
            headers={"Content-Type": "application/json", "Content-Length": "-10"},
        )
        self.assertEqual(neg_cl.status_code, 400)
        self.assertEqual(neg_cl.json()["error"]["code"], "INVALID_CONTENT_LENGTH")

        # 4. Chunked/streaming payload WITHOUT Content-Length exceeding MAX_JSON_BODY_BYTES is stopped with 413 + CORS!
        mw = RateLimitMiddleware(lambda scope, receive, send: None)
        orig_json_limit = settings.MAX_JSON_BODY_BYTES
        try:
            settings.MAX_JSON_BODY_BYTES = 100
            self._clear_rate_buckets()

            async def _fake_app(scope, receive, send):
                # Consume chunks like FastAPI route would
                while True:
                    msg = await receive()
                    if not msg.get("more_body", False):
                        break
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok"})

            guard = RateLimitMiddleware(_fake_app)
            chunks = [
                {"type": "http.request", "body": b"x" * 60, "more_body": True},
                {"type": "http.request", "body": b"y" * 60, "more_body": False},
            ]
            sent_messages = []

            async def _fake_receive():
                return chunks.pop(0) if chunks else {"type": "http.request", "body": b"", "more_body": False}

            async def _fake_send(msg):
                sent_messages.append(msg)

            scope = {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/predict",
                "headers": [(b"content-type", b"application/json")],
                "client": ("127.0.0.1", 12345),
            }
            asyncio.run(guard(scope, _fake_receive, _fake_send))
            self.assertEqual(sent_messages[0]["status"], 413)
            self.assertIn(b"PAYLOAD_TOO_LARGE", sent_messages[1]["body"])
        finally:
            settings.MAX_JSON_BODY_BYTES = orig_json_limit
            self._clear_rate_buckets()

    def test_03_upload_path_traversal_mime_mismatch_archive_and_binary_disguise(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM17 Upload Sec Org", role="ADMIN")
        asset = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={"asset_name": "fm17-sec-host", "asset_type": "Server", "environment": "Production"},
        )
        self.assertEqual(asset.status_code, 201)
        asset_id = asset.json()["asset_id"]

        # 1. Path traversal & null-byte filenames rejected cleanly with 400 (no file created anywhere)
        valid_trivy_bytes = json.dumps({"SchemaVersion": 2, "Results": []}).encode("utf-8")
        for bad_name in (
            "../../etc/passwd.json",
            "..\\..\\windows\\win.ini.json",
            "/etc/cron.d/pwn.json",
            "sub/../evil.json",
            "evil.exe\x00.json",
            "evil.exe%00.json",
        ):
            r = self.client.post(
                "/api/v1/scans/trivy",
                headers=hdrs,
                files={"file": (bad_name, valid_trivy_bytes, "application/json")},
            )
            self.assertEqual(r.status_code, 400, f"Expected 400 for {bad_name!r}, got {r.status_code}: {r.text}")
            self.assertNotIn(self.upload_tmp, r.text)

        from fastapi import HTTPException as _FastHTTPExc
        for raw_bad in ("C:\\temp\\evil.json", "evil.exe\x00.json"):
            with self.assertRaises(_FastHTTPExc) as ctx:
                upload_security._validate_raw_filename(raw_bad, "report.json")
            self.assertEqual(ctx.exception.status_code, 400)

        # 2. Extension / MIME mismatch rejected cleanly (400 / 415)
        r_bad_ext = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            files={"file": ("scan.zip", valid_trivy_bytes, "application/json")},
        )
        self.assertEqual(r_bad_ext.status_code, 400)

        r_bad_mime = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            files={"file": ("scan.json", valid_trivy_bytes, "application/zip")},
        )
        self.assertEqual(r_bad_mime.status_code, 415)

        # 3. Disguised archives & binary executables masquerading as .json -> 400
        for label, payload in (
            ("zip", b"PK\x03\x04\x14\x00\x00\x00malicious-zip"),
            ("gzip", b"\x1f\x8b\x08\x00gzip-archive"),
            ("pe_exe", b"MZ\x90\x00executable-header"),
            ("elf", b"\x7fELFbinary-header"),
            ("pdf", b"%PDF-1.7 fake pdf"),
        ):
            r_bin = self.client.post(
                "/api/v1/sbom/upload",
                headers=hdrs,
                files={"file": (f"{label}.json", payload, "application/json")},
            )
            self.assertEqual(r_bin.status_code, 400, f"Expected 400 for {label}, got {r_bin.status_code}")

        # 4. Non-finite JSON (NaN) and deeply nested JSON bomb (> MAX_JSON_DEPTH=32) -> 400
        r_nan = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            files={"file": ("nan.json", b'{"SchemaVersion": NaN, "Results": []}', "application/json")},
        )
        self.assertEqual(r_nan.status_code, 400)

        deep_bomb = {"SchemaVersion": 2, "Results": []}
        cursor = deep_bomb
        for _ in range(40):
            nxt = {}
            cursor["nest"] = nxt
            cursor = nxt
        r_bomb = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            files={"file": ("bomb.json", json.dumps(deep_bomb).encode("utf-8"), "application/json")},
        )
        self.assertEqual(r_bomb.status_code, 400)

        # 5. Evidence attachment MIME/ext mismatch, null bytes in .txt, malformed .json evidence
        with patch("backend.app.services.ingestion_service.NVDClient.get_cve", _mock_nvd_get_cve), patch(
            "backend.app.services.ingestion_service.EPSSClient.get_batch_epss", _mock_epss_batch
        ):
            scan_ok = self.client.post(
                "/api/v1/scans/trivy",
                headers=hdrs,
                data={"asset_id": asset_id},
                files={
                    "file": (
                        "trivy.json",
                        json.dumps(
                            {
                                "SchemaVersion": 2,
                                "Results": [
                                    {
                                        "Target": "app",
                                        "Vulnerabilities": [
                                            {
                                                "VulnerabilityID": "CVE-2023-9001",
                                                "PkgName": "openssl",
                                                "InstalledVersion": "3.0.0",
                                                "FixedVersion": "3.0.1",
                                                "Severity": "HIGH",
                                            }
                                        ],
                                    }
                                ],
                            }
                        ).encode("utf-8"),
                        "application/json",
                    )
                },
            )
            self.assertEqual(scan_ok.status_code, 202, scan_ok.text)
        fid = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"][0]["id"]

        # PNG extension sent with application/pdf MIME -> 415 mismatch
        ev_mismatch = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=hdrs,
            data={"explanation": "MIME mismatch adversarial probe.", "submit_for_verification": "false"},
            files={"file": ("shot.png", b"\x89PNG\r\n\x1a\nfake", "application/pdf")},
        )
        self.assertEqual(ev_mismatch.status_code, 415)

        # .txt containing ZIP bytes or null bytes -> 400
        ev_zip_txt = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=hdrs,
            data={"explanation": "ZIP bytes masquerading as txt.", "submit_for_verification": "false"},
            files={"file": ("notes.txt", b"PK\x03\x04zip-data", "text/plain")},
        )
        self.assertEqual(ev_zip_txt.status_code, 400)

        # .json evidence with invalid JSON -> 400
        ev_bad_json = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=hdrs,
            data={"explanation": "Broken JSON evidence payload test.", "submit_for_verification": "false"},
            files={"file": ("proof.json", b"{not-json", "application/json")},
        )
        self.assertEqual(ev_bad_json.status_code, 400)

        # Path traversal filename on evidence -> 400
        ev_trav = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=hdrs,
            data={"explanation": "Path traversal evidence filename test.", "submit_for_verification": "false"},
            files={"file": ("../escape.txt", b"hello", "text/plain")},
        )
        self.assertEqual(ev_trav.status_code, 400)

        # 6. Oversized upload (> MAX_UPLOAD_BYTES) rejected 413 & exclusive file write prevents overwrite
        orig_defaults = upload_security.validate_and_store_json_upload.__defaults__
        upload_security.validate_and_store_json_upload.__defaults__ = (64, None)
        try:
            r_big = self.client.post(
                "/api/v1/scans/grype",
                headers=hdrs,
                files={"file": ("big.json", json.dumps({"matches": list(range(50))}).encode("utf-8"), "application/json")},
            )
            self.assertEqual(r_big.status_code, 413)
        finally:
            upload_security.validate_and_store_json_upload.__defaults__ = orig_defaults

        # Exclusive write prevents overwriting any existing uploaded file
        target_dir = upload_security._resolve_org_storage_dir(user["org_id"], storage_root=self.upload_tmp)
        upload_security._write_new_file_exclusively(target_dir, "fixed_name.json", b'{"ok":true}')
        with self.assertRaises(_FastHTTPExc) as exc_ov:
            upload_security._write_new_file_exclusively(target_dir, "fixed_name.json", b'{"overwrite":true}')
        self.assertEqual(exc_ov.exception.status_code, 409)

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_04_cross_tenant_upload_isolation_and_valid_ingestion_regressions(self):
        hdrs_a, _ = create_authenticated_headers(self.client, org_name="FM17 Tenant A", role="ADMIN")
        hdrs_b, _ = create_authenticated_headers(self.client, org_name="FM17 Tenant B", role="ADMIN")

        asset_a = self.client.post(
            "/api/v1/assets",
            headers=hdrs_a,
            json={"asset_id": "FM17-AST-A", "asset_name": "fm17-app-a", "environment": "Production"},
        )
        self.assertEqual(asset_a.status_code, 201)

        # Cross-tenant Trivy & SBOM upload targeting Org A's asset MUST fail 404
        trivy_valid = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "app",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2023-9100",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.0.0",
                            "FixedVersion": "3.0.2",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
        cross_scan = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_b,
            data={"asset_id": "FM17-AST-A"},
            files={"file": ("scan.json", json.dumps(trivy_valid).encode("utf-8"), "application/json")},
        )
        self.assertEqual(cross_scan.status_code, 404)

        cdx_valid = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm17-app-a"}},
            "components": [{"type": "library", "name": "curl", "version": "8.0.0", "purl": "pkg:generic/curl@8.0.0"}],
        }
        cross_sbom = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs_b,
            data={"asset_id": "FM17-AST-A"},
            files={"file": ("cdx.json", json.dumps(cdx_valid).encode("utf-8"), "application/json")},
        )
        self.assertEqual(cross_sbom.status_code, 404)

        # Valid Trivy, Grype, CycloneDX, and SPDX uploads succeed cleanly inside Org A and never expose stored_path
        r_trivy = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_a,
            data={"asset_id": "FM17-AST-A"},
            files={"file": ("trivy.json", json.dumps(trivy_valid).encode("utf-8"), "application/json")},
        )
        self.assertEqual(r_trivy.status_code, 202, r_trivy.text)
        self.assertNotIn("stored_path", r_trivy.json())
        self.assertNotIn(self.upload_tmp, r_trivy.text)

        grype_valid = {
            "matches": [
                {
                    "vulnerability": {"id": "CVE-2023-9101", "severity": "High"},
                    "artifact": {"name": "zlib", "version": "1.2.11", "purl": "pkg:deb/zlib@1.2.11"},
                }
            ]
        }
        r_grype = self.client.post(
            "/api/v1/scans/grype",
            headers=hdrs_a,
            data={"asset_id": "FM17-AST-A"},
            files={"file": ("grype.json", json.dumps(grype_valid).encode("utf-8"), "application/json")},
        )
        self.assertEqual(r_grype.status_code, 202, r_grype.text)

        r_cdx = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs_a,
            data={"asset_id": "FM17-AST-A"},
            files={"file": ("cdx.json", json.dumps(cdx_valid).encode("utf-8"), "application/json")},
        )
        self.assertEqual(r_cdx.status_code, 202, r_cdx.text)

        spdx_valid = {
            "spdxVersion": "SPDX-2.3",
            "name": "fm17-spdx",
            "packages": [{"name": "openssl", "versionInfo": "3.0.0"}],
        }
        r_spdx = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs_a,
            data={"asset_id": "FM17-AST-A"},
            files={"file": ("spdx.json", json.dumps(spdx_valid).encode("utf-8"), "application/json")},
        )
        self.assertEqual(r_spdx.status_code, 202, r_spdx.text)

    def test_05_static_nginx_and_compose_hardening_configuration(self):
        with open(os.path.abspath("deploy/nginx.conf"), "r", encoding="utf-8") as f:
            nginx_cfg = f.read()
        self.assertNotIn("$proxy_add_x_forwarded_for", nginx_cfg)
        self.assertIn("proxy_set_header X-Forwarded-For $remote_addr;", nginx_cfg)
        self.assertIn("server_tokens off;", nginx_cfg)
        self.assertIn("limit_req_status 429;", nginx_cfg)
        self.assertIn("location ~ ^/api/v1/auth/(login|register)$", nginx_cfg)
        self.assertNotIn("location /api/v1/auth/", nginx_cfg)
        self.assertIn("client_max_body_size 12m;", nginx_cfg)
        self.assertIn("client_max_body_size 2m;", nginx_cfg)

        with open(os.path.abspath("docker-compose.prod.yml"), "r", encoding="utf-8") as f:
            prod_compose = f.read()
        self.assertIn("TRUST_PROXY_HEADERS=true", prod_compose)
        self.assertIn("TRUSTED_PROXY_CIDRS=", prod_compose)


if __name__ == "__main__":
    unittest.main()
