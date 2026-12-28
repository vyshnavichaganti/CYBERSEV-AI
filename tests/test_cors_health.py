import os
import sys
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app.core.config import PRODUCTION_VERCEL_ORIGIN, Settings, _resolve_allowed_origins, settings
from backend.app.main import app
from tests.test_helpers import IsolatedTestDatabase


class TestCrossOriginHealthAndCORS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iso_db = IsolatedTestDatabase(seed_demo_data=False)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.iso_db.close()

    def test_01_production_vercel_origin_explicitly_allowed_and_normalized(self):
        self.assertIn("https://cybersev-ai.vercel.app", settings.ALLOWED_ORIGINS)
        self.assertNotIn("*", settings.ALLOWED_ORIGINS)

        # Unset env preserves local dev origins plus production Vercel origin
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CORS_ALLOWED_ORIGINS", None)
            os.environ.pop("ALLOWED_ORIGINS", None)
            resolved = _resolve_allowed_origins()
            self.assertIn("https://cybersev-ai.vercel.app", resolved)
            self.assertIn("http://localhost:3000", resolved)

        # Trailing slash on Vercel origin is normalized cleanly without duplicates
        normalized = _resolve_allowed_origins("https://cybersev-ai.vercel.app/, https://custom.example.com/")
        self.assertEqual(normalized, ["https://cybersev-ai.vercel.app", "https://custom.example.com"])

        # Wildcard '*' remains strictly rejected in production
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

    def test_02_cross_origin_health_get_and_preflight_for_vercel(self):
        vercel_origin = PRODUCTION_VERCEL_ORIGIN

        for path in ("/health", "/api/v1/health"):
            res = self.client.get(path, headers={"Origin": vercel_origin})
            self.assertEqual(res.status_code, 200, res.text)
            self.assertEqual(res.headers.get("access-control-allow-origin"), vercel_origin)
            self.assertEqual(res.headers.get("access-control-allow-credentials"), "true")

            body = res.json()
            self.assertEqual(body["status"], "healthy")
            self.assertIn("api_version", body)
            self.assertIn("model_loaded", body)
            self.assertIn("model_version", body)
            self.assertIn("timestamp", body)

            preflight = self.client.options(
                path,
                headers={
                    "Origin": vercel_origin,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "Authorization, Content-Type, X-Custom-Header",
                },
            )
            self.assertEqual(preflight.status_code, 200, preflight.text)
            self.assertEqual(preflight.headers.get("access-control-allow-origin"), vercel_origin)
            self.assertEqual(preflight.headers.get("access-control-allow-credentials"), "true")

        # Non-GET methods and custom headers on API routes are also permitted cleanly for Vercel origin
        api_preflight = self.client.options(
            "/api/v1/auth/login",
            headers={
                "Origin": vercel_origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization, Content-Type, X-Request-ID, Cache-Control",
            },
        )
        self.assertEqual(api_preflight.status_code, 200, api_preflight.text)
        self.assertEqual(api_preflight.headers.get("access-control-allow-origin"), vercel_origin)
        self.assertEqual(api_preflight.headers.get("access-control-allow-credentials"), "true")
        self.assertIn("POST", api_preflight.headers.get("access-control-allow-methods", ""))

    def test_03_disallowed_origin_rejected_and_error_responses_keep_cors(self):
        evil_origin = "https://evil.attacker.example"
        get_evil = self.client.get("/api/v1/health", headers={"Origin": evil_origin})
        self.assertEqual(get_evil.status_code, 200)
        self.assertIsNone(get_evil.headers.get("access-control-allow-origin"))

        pre_evil = self.client.options(
            "/api/v1/health",
            headers={
                "Origin": evil_origin,
                "Access-Control-Request-Method": "GET",
            },
        )
        self.assertEqual(pre_evil.status_code, 400)

        # Unauthenticated API call from Vercel origin retains CORS headers on 401
        unauth_res = self.client.get(
            "/api/v1/assets",
            headers={"Origin": PRODUCTION_VERCEL_ORIGIN},
        )
        self.assertEqual(unauth_res.status_code, 401)
        self.assertEqual(unauth_res.headers.get("access-control-allow-origin"), PRODUCTION_VERCEL_ORIGIN)
        self.assertEqual(unauth_res.headers.get("access-control-allow-credentials"), "true")

        # Validation error (422) on auth route from Vercel origin retains CORS headers
        invalid_login = self.client.post(
            "/api/v1/auth/login",
            json={},
            headers={"Origin": PRODUCTION_VERCEL_ORIGIN},
        )
        self.assertEqual(invalid_login.status_code, 422)
        self.assertEqual(invalid_login.headers.get("access-control-allow-origin"), PRODUCTION_VERCEL_ORIGIN)
        self.assertEqual(invalid_login.headers.get("access-control-allow-credentials"), "true")
