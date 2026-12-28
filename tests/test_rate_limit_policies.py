import time
import unittest
from unittest.mock import patch

import jwt
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient

from backend.app.core.config import settings
from backend.app.main import app as production_app
from backend.app.middleware.rate_limit import RateLimitMiddleware
from backend.app.observability.metrics import metrics_collector


def _new_client() -> TestClient:
    app = FastAPI()

    @app.get("/api/v1/assets/paged")
    async def assets():
        return {"category": "assets"}

    @app.get("/api/v1/findings")
    async def findings():
        return {"category": "findings"}

    @app.get("/api/v1/scans")
    async def scans():
        return {"category": "scans"}

    @app.get("/api/v1/auth/me")
    async def current_user():
        return {"authenticated": True}

    @app.post("/api/v1/auth/login")
    async def login():
        return Response(status_code=401)

    @app.post("/api/v1/assets")
    async def create_asset():
        return {"created": True}

    @app.post("/api/v1/findings")
    async def update_finding():
        return {"updated": True}

    app.add_middleware(RateLimitMiddleware)
    return TestClient(app)


def _access_token(user_id: str, org_id: str = "org-test") -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "sub": user_id,
            "org_id": org_id,
            "role": "ADMIN",
            "exp": now + 300,
        },
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )


class TestRateLimitPolicies(unittest.TestCase):
    def setUp(self):
        self.client = _new_client()
        self.settings_patch = patch.multiple(
            settings,
            RATE_LIMIT_REQUESTS=60,
            AUTH_RATE_LIMIT_REQUESTS=20,
            RATE_LIMIT_WINDOW_SECONDS=60,
            create=True,
        )
        self.settings_patch.start()
        self.read_limits_patch = patch.multiple(
            settings,
            READ_RATE_LIMIT_REQUESTS=300,
            READ_CATEGORY_RATE_LIMIT_REQUESTS=60,
            create=True,
        )
        self.read_limits_patch.start()

    def tearDown(self):
        self.read_limits_patch.stop()
        self.settings_patch.stop()
        self.client.close()

    def test_reads_have_per_category_limits_and_retry_after(self):
        with patch.multiple(
            settings,
            READ_RATE_LIMIT_REQUESTS=100,
            READ_CATEGORY_RATE_LIMIT_REQUESTS=1,
        ):
            first_asset = self.client.get("/api/v1/assets/paged?page=1")
            first_finding = self.client.get("/api/v1/findings")
            throttled_asset = self.client.get("/api/v1/assets/paged?page=2")

        self.assertEqual(first_asset.status_code, 200)
        self.assertEqual(first_finding.status_code, 200)
        self.assertEqual(throttled_asset.status_code, 429)
        self.assertEqual(throttled_asset.json()["error"]["code"], "RATE_LIMIT_EXCEEDED")
        self.assertGreaterEqual(int(throttled_asset.headers["Retry-After"]), 1)

    def test_authenticated_users_do_not_share_read_buckets_with_each_other_or_anonymous_clients(self):
        with patch.multiple(
            settings,
            READ_RATE_LIMIT_REQUESTS=100,
            READ_CATEGORY_RATE_LIMIT_REQUESTS=1,
        ):
            anonymous_first = self.client.get("/api/v1/assets/paged")
            user_one_first = self.client.get(
                "/api/v1/assets/paged",
                headers={"Authorization": f"Bearer {_access_token('user-one')}"},
            )
            user_two_first = self.client.get(
                "/api/v1/assets/paged",
                headers={"Authorization": f"Bearer {_access_token('user-two')}"},
            )
            user_one_second = self.client.get(
                "/api/v1/assets/paged",
                headers={"Authorization": f"Bearer {_access_token('user-one')}"},
            )
            anonymous_second = self.client.get("/api/v1/assets/paged")

        self.assertEqual(anonymous_first.status_code, 200)
        self.assertEqual(user_one_first.status_code, 200)
        self.assertEqual(user_two_first.status_code, 200)
        self.assertEqual(user_one_second.status_code, 429)
        self.assertEqual(anonymous_second.status_code, 429)

    def test_authentication_and_mutation_limits_remain_enforced(self):
        with patch.multiple(settings, AUTH_RATE_LIMIT_REQUESTS=1):
            login_statuses = [
                self.client.post("/api/v1/auth/login").status_code,
                self.client.post("/api/v1/auth/login").status_code,
            ]
            login_throttle = self.client.post("/api/v1/auth/login")

        self.assertEqual(login_statuses, [401, 429])
        self.assertEqual(login_throttle.json()["error"]["code"], "AUTH_RATE_LIMIT_EXCEEDED")
        self.assertIn("Retry-After", login_throttle.headers)
        auth_me = self.client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {_access_token('user-auth-me')}"},
        )
        self.assertEqual(auth_me.status_code, 200)

        self.client.close()
        self.client = _new_client()
        with patch.multiple(settings, RATE_LIMIT_REQUESTS=1):
            first_write = self.client.post("/api/v1/assets")
            second_write = self.client.post("/api/v1/findings")
            safe_read = self.client.get("/api/v1/scans")

        self.assertEqual(first_write.status_code, 200)
        self.assertEqual(second_write.status_code, 429)
        self.assertEqual(second_write.json()["error"]["code"], "RATE_LIMIT_EXCEEDED")
        self.assertEqual(safe_read.status_code, 200)

    def test_rate_limit_rejections_are_included_in_operational_metrics(self):
        with TestClient(production_app) as client:
            client.get("/health")
            middleware = production_app.middleware_stack
            while middleware is not None:
                if isinstance(middleware, RateLimitMiddleware):
                    middleware.requests.clear()
                    middleware.auth_requests.clear()
                    break
                middleware = getattr(middleware, "app", None)

            before = metrics_collector.get_metrics_json()
            with patch.multiple(
                settings,
                READ_RATE_LIMIT_REQUESTS=10,
                READ_CATEGORY_RATE_LIMIT_REQUESTS=1,
            ):
                first = client.get("/api/v1/auth/me")
                throttled = client.get("/api/v1/auth/me")
            after = metrics_collector.get_metrics_json()

        self.assertEqual(first.status_code, 401)
        self.assertEqual(throttled.status_code, 429)
        self.assertEqual(after["total_requests"] - before["total_requests"], 2)
        self.assertEqual(
            after["status_code_distribution"][429]
            - before["status_code_distribution"][429],
            1,
        )
        self.assertEqual(
            after["rate_limit_violations"] - before["rate_limit_violations"],
            1,
        )

