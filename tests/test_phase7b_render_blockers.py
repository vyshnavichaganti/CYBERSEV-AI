import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import yaml
from fastapi.testclient import TestClient

from backend.app.api.routes import readiness as readiness_routes
from backend.app.core.config import Settings, _resolve_allowed_hosts, settings
from backend.app.main import app
from backend.app.services import upload_security
from src.threat_intelligence.epss_client import (
    CACHE_FILE_PATH,
    EPSSClient,
    get_epss_client,
    reset_epss_client,
    resolve_epss_cache_path,
)
from src.threat_intelligence.kev_client import (
    CATALOG_PATH,
    KEVClient,
    get_kev_client,
    reset_kev_client,
    resolve_kev_cache_path,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestPhase7BRenderBlockers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iso_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        reset_kev_client()
        reset_epss_client()
        cls.iso_db.close()

    def tearDown(self):
        reset_kev_client()
        reset_epss_client()

    def test_01_c01_render_blueprint_installs_frontend_dev_deps_and_sets_persistent_paths(self):
        """C-01 & H-02: render.yaml installs frontend devDependencies under NODE_ENV=production and sets persistent TI paths."""
        blueprint = yaml.safe_load((REPO_ROOT / "render.yaml").read_text(encoding="utf-8"))
        services = {svc["name"]: svc for svc in blueprint["services"]}

        frontend = services["cybersev-frontend"]
        self.assertEqual(frontend["runtime"], "node")
        self.assertIn("--include=dev", frontend["buildCommand"])
        self.assertIn("npm run build", frontend["buildCommand"])

        backend = services["cybersev-backend"]
        env_map = {e["key"]: e.get("value") for e in backend["envVars"]}
        self.assertEqual(backend["disk"]["mountPath"], "/var/data/cybersev")
        self.assertEqual(env_map["UPLOAD_STORAGE_DIR"], "/var/data/cybersev/uploads")
        self.assertEqual(env_map["KEV_CACHE_PATH"], "/var/data/cybersev/threat_intel/cisa_kev.json")
        self.assertEqual(env_map["EPSS_CACHE_PATH"], "/var/data/cybersev/threat_intel/epss_cache.json")
        self.assertEqual(env_map["TRUST_PROXY_HEADERS"], "false")

    def test_02_h01_backend_entrypoint_drops_root_after_initializing_persistent_disk(self):
        """H-01: backend/Dockerfile + docker-entrypoint.sh handle mounted disk ownership and drop to non-root cybersev."""
        entrypoint_bytes = (REPO_ROOT / "backend" / "docker-entrypoint.sh").read_bytes()
        self.assertNotIn(b"\r\n", entrypoint_bytes)
        entrypoint_txt = entrypoint_bytes.decode("utf-8")
        self.assertIn("chown -R cybersev:cybersev", entrypoint_txt)
        self.assertIn("setpriv", entrypoint_txt)
        self.assertIn("KEV_CACHE_PATH", entrypoint_txt)
        self.assertIn("EPSS_CACHE_PATH", entrypoint_txt)
        self.assertIn("UPLOAD_STORAGE_DIR", entrypoint_txt)

        dockerfile_txt = (REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn('ENTRYPOINT ["/app/backend/docker-entrypoint.sh"]', dockerfile_txt)
        self.assertIn("/var/data/cybersev/uploads", dockerfile_txt)
        self.assertIn("/var/data/cybersev/threat_intel", dockerfile_txt)

    def test_03_h02_kev_and_epss_cache_env_overrides_and_readiness_cold_start(self):
        """H-02: KEV_CACHE_PATH & EPSS_CACHE_PATH honor env overrides, create parent dirs atomically, and preserve defaults."""
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("KEV_CACHE_PATH", None)
            os.environ.pop("EPSS_CACHE_PATH", None)
            self.assertEqual(resolve_kev_cache_path(), CATALOG_PATH)
            self.assertEqual(resolve_epss_cache_path(), CACHE_FILE_PATH)

        with tempfile.TemporaryDirectory() as tmp_dir:
            kev_target = os.path.join(tmp_dir, "threat_intel", "nested", "cisa_kev.json")
            epss_target = os.path.join(tmp_dir, "threat_intel", "nested", "epss_cache.json")
            upload_target = os.path.join(tmp_dir, "uploads")

            with patch.dict(
                os.environ,
                {
                    "KEV_CACHE_PATH": kev_target,
                    "EPSS_CACHE_PATH": epss_target,
                },
                clear=False,
            ):
                reset_kev_client()
                reset_epss_client()

                kev = get_kev_client()
                epss = get_epss_client()
                self.assertEqual(kev.catalog_path, os.path.abspath(kev_target))
                self.assertEqual(epss.cache_path, os.path.abspath(epss_target))

                # Cold start with missing cache files -> readiness still reports 200 READY cleanly
                with patch.object(upload_security, "UPLOAD_BASE_DIR", upload_target), patch.object(
                    readiness_routes, "UPLOAD_BASE_DIR", upload_target
                ):
                    r_cold = self.client.get("/api/v1/ready")
                    self.assertEqual(r_cold.status_code, 200)
                    body_cold = r_cold.json()
                    self.assertEqual(body_cold["status"], "READY")
                    self.assertTrue(body_cold["readiness_checks"]["storage_accessible"])
                    self.assertFalse(body_cold["details"]["threat_intelligence"]["kev_loaded"])

                # Atomic write via EPSSClient & KEVClient creates parent directories cleanly
                epss._save_cache(
                    {
                        "CVE-2024-99991": {
                            "cve_id": "CVE-2024-99991",
                            "epss_score": 0.42,
                            "epss_percentile": 0.91,
                            "date": "2026-12-20",
                            "cached_timestamp": 1766000000.0,
                        }
                    }
                )
                self.assertTrue(os.path.exists(epss_target))
                saved_epss = json.loads(pathlib.Path(epss_target).read_text(encoding="utf-8"))
                self.assertEqual(saved_epss["CVE-2024-99991"]["epss_score"], 0.42)

                # Explicit path constructor still wins over env override
                explicit_kev = os.path.join(tmp_dir, "explicit.json")
                self.assertEqual(KEVClient(catalog_path=explicit_kev).catalog_path, os.path.abspath(explicit_kev))
                explicit_epss = os.path.join(tmp_dir, "explicit_epss.json")
                self.assertEqual(EPSSClient(cache_path=explicit_epss).cache_path, os.path.abspath(explicit_epss))

    def test_04_h03_render_external_hostname_and_health_probe_host_handling(self):
        """H-03: RENDER_EXTERNAL_HOSTNAME is included cleanly; private IP health probes pass while evil Host is blocked."""
        with patch.dict(
            os.environ,
            {
                "ENVIRONMENT": "production",
                "ALLOW_INSECURE_DEV_DEFAULTS": "false",
                "JWT_SECRET_KEY": "a-strong-production-secret-with-at-least-32-characters",
                "CORS_ALLOWED_ORIGINS": "https://cybersev-frontend.onrender.com",
                "ALLOWED_HOSTS": "custom.cybersev.example,localhost",
                "RENDER_EXTERNAL_HOSTNAME": "cybersev-backend.onrender.com",
            },
            clear=False,
        ):
            resolved = Settings.from_env()
            resolved.validate_configuration()
            self.assertIn("cybersev-backend.onrender.com", resolved.ALLOWED_HOSTS)
            self.assertIn("custom.cybersev.example", resolved.ALLOWED_HOSTS)

        # Wildcard ALLOWED_HOSTS must still be rejected even if RENDER_EXTERNAL_HOSTNAME is set
        with patch.dict(
            os.environ,
            {
                "ENVIRONMENT": "production",
                "ALLOW_INSECURE_DEV_DEFAULTS": "false",
                "JWT_SECRET_KEY": "a-strong-production-secret-with-at-least-32-characters",
                "CORS_ALLOWED_ORIGINS": "https://cybersev-frontend.onrender.com",
                "ALLOWED_HOSTS": "*",
                "RENDER_EXTERNAL_HOSTNAME": "cybersev-backend.onrender.com",
            },
            clear=False,
        ):
            with self.assertRaises(ValueError):
                Settings.from_env().validate_configuration()

        # Scheme stripping safety for manual ALLOWED_HOSTS entries without wildcard
        hosts = _resolve_allowed_hosts(
            "production",
            ["https://cybersev-frontend.onrender.com"],
            raw_hosts="https://cybersev-backend.onrender.com/,localhost",
        )
        self.assertIn("cybersev-backend.onrender.com", hosts)

        # Private/loopback IP probes succeed on GET/HEAD /api/v1/ready and /health
        r_priv_ready = self.client.get("/api/v1/ready", headers={"Host": "10.24.0.5:8000"})
        self.assertEqual(r_priv_ready.status_code, 200)
        r_priv_health = self.client.get("/health", headers={"Host": "10.24.0.5:8000"})
        self.assertEqual(r_priv_health.status_code, 200)

        # Private IP on non-health endpoint and external attacker Host on ANY endpoint remain blocked (400)
        r_priv_predict = self.client.post(
            "/api/v1/predict",
            json={"description": "Buffer overflow in test utility allowing code execution."},
            headers={"Host": "10.24.0.5:8000"},
        )
        self.assertEqual(r_priv_predict.status_code, 400)
        self.assertEqual(r_priv_predict.json()["error"]["code"], "INVALID_HOST_HEADER")

        for probe_path in ("/api/v1/health", "/api/v1/ready", "/health", "/ready"):
            r_evil = self.client.get(probe_path, headers={"Host": "evil.attacker.com"})
            self.assertEqual(r_evil.status_code, 400)
            self.assertEqual(r_evil.json()["error"]["code"], "INVALID_HOST_HEADER")

        # Authenticated prediction succeeds and arbitrary X-Forwarded-For never bypasses shared rate limit
        auth_headers, *_ = create_authenticated_headers(self.client)
        orig_trust = settings.TRUST_PROXY_HEADERS
        orig_auth_limit = settings.AUTH_RATE_LIMIT_REQUESTS
        try:
            settings.TRUST_PROXY_HEADERS = False
            r_auth_pred = self.client.post(
                "/api/v1/predict",
                json={"description": "Remote buffer overflow vulnerability in web server parser."},
                headers={**auth_headers, "X-Forwarded-For": "198.51.100.44"},
            )
            self.assertEqual(r_auth_pred.status_code, 200)

            settings.AUTH_RATE_LIMIT_REQUESTS = 2
            mw = app.middleware_stack
            while mw is not None and not hasattr(mw, "auth_requests"):
                mw = getattr(mw, "app", None)
            if mw is not None:
                mw.auth_requests.clear()
                mw.requests.clear()

            # Spoofing different X-Forwarded-For values shares the same peer bucket and triggers 429
            statuses = []
            for idx in range(3):
                r_lim = self.client.post(
                    "/api/v1/auth/login",
                    json={"email": "probe@example.com", "password": "BadPassword!123"},
                    headers={"X-Forwarded-For": f"198.51.100.{10 + idx}"},
                )
                statuses.append(r_lim.status_code)
            self.assertEqual(statuses, [401, 401, 429])
        finally:
            settings.TRUST_PROXY_HEADERS = orig_trust
            settings.AUTH_RATE_LIMIT_REQUESTS = orig_auth_limit
