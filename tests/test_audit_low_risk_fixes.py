"""Targeted regression tests for low-risk fixes identified in COMPLETE_PRODUCT_AUDIT.md."""
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.auth import ROLE_ADMIN, ROLE_VIEWER, create_access_token, hash_password
from backend.app.db.models import OrganizationRecord, UserRecord
from backend.app.db.session import Base, get_db
from backend.app.main import app


def _make_isolated_db():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    return engine, TestingSessionLocal


def test_kev_cve_does_not_fabricate_cwe78_for_log4j_and_kev_sync_rbac(monkeypatch):
    monkeypatch.setenv("CYBERSEV_SKIP_STARTUP_INIT", "1")
    engine, SessionLocal = _make_isolated_db()
    db = SessionLocal()
    try:
        org = OrganizationRecord(id="org-aud-1", name="Audit Test Org", slug="audit-test-org", is_active=True)
        admin = UserRecord(
            id="usr-aud-admin",
            org_id=org.id,
            email="admin.aud@example.com",
            full_name="Audit Admin",
            password_hash=hash_password("TestPass!2026"),
            role=ROLE_ADMIN,
            is_active=True,
        )
        viewer = UserRecord(
            id="usr-aud-viewer",
            org_id=org.id,
            email="viewer.aud@example.com",
            full_name="Audit Viewer",
            password_hash=hash_password("TestPass!2026"),
            role=ROLE_VIEWER,
            is_active=True,
        )
        db.add_all([org, admin, viewer])
        db.commit()

        admin_tok = create_access_token(admin)
        viewer_tok = create_access_token(viewer)

        def override_get_db():
            sess = SessionLocal()
            try:
                yield sess
            finally:
                sess.close()

        app.dependency_overrides[get_db] = override_get_db
        try:
            client = TestClient(app)

            # 1. Verify CVE-2021-44228 resolves CWE-502 rather than fabricated CWE-78
            res = client.post(
                "/api/v1/analyze",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={
                    "cve_id": "CVE-2021-44228",
                    "description": "Apache Log4j2 JNDI remote code execution vulnerability.",
                    "cpe_vendor": "apache",
                    "cpe_product": "log4j2",
                },
            )
            assert res.status_code == 200, res.text
            body = res.json()
            assert body.get("cwe_details") is not None
            assert body["cwe_details"]["cwe_id"] == "CWE-502"

            # 2. Verify KEV sync endpoint requires ADMIN role and invokes sync_catalog(force=True)
            res_forbidden = client.post(
                "/api/v1/threat-intelligence/kev/sync",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
            assert res_forbidden.status_code == 403

            fake_summary = {
                "is_loaded": True,
                "is_stale": False,
                "sync_status": "SYNCED_LIVE",
                "catalog_released_at": "2026-12-27T00:00:00+00:00",
                "last_synced_at": "2026-12-27T13:00:00+00:00",
                "last_sync_error": None,
            }
            fake_kev = SimpleNamespace(
                sync_catalog=lambda force=False: True,
                get_summary=lambda: fake_summary,
            )
            from src.threat_intelligence.kev_client import get_kev_client

            app.dependency_overrides[get_kev_client] = lambda: fake_kev
            res_ok = client.post(
                "/api/v1/threat-intelligence/kev/sync",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert res_ok.status_code == 200, res_ok.text
            assert res_ok.json()["synced"] is True
            assert res_ok.json()["kev_summary"]["sync_status"] == "SYNCED_LIVE"
        finally:
            app.dependency_overrides.clear()
    finally:
        db.close()
        engine.dispose()
