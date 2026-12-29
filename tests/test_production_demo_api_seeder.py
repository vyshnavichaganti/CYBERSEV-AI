import os
import sys
import tempfile
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app.main import app
from backend.app.services import reporting_service, upload_security
from scripts.seed_production_demo_api import check_persistence_ready, run_production_api_seed
from src.threat_intelligence.epss_client import get_epss_client
from src.threat_intelligence.nvd_client import get_nvd_client
from tests.test_demo_seed import _StubEPSSClient, _StubNVDClient
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class _MockReadyResponse:
    def __init__(self, env_name: str, dialect: str, storage_ok: bool):
        self.status_code = 200
        self.text = "ok"
        self._body = {
            "status": "READY",
            "readiness_checks": {"storage_accessible": storage_ok},
            "details": {"environment": env_name, "database": {"dialect": dialect}},
        }

    def json(self):
        return self._body


class _MockReadyClient:
    def __init__(self, env_name: str, dialect: str, storage_ok: bool = True):
        self.resp = _MockReadyResponse(env_name, dialect, storage_ok)

    def request(self, method, url, **kwargs):
        return self.resp


def test_persistence_gate_refuses_non_prod_or_sqlite():
    for env_name, dialect, storage_ok in (
        ("development", "sqlite", True),
        ("production", "sqlite", True),
        ("development", "postgresql", True),
        ("production", "postgresql", False),
    ):
        client = _MockReadyClient(env_name, dialect, storage_ok)
        try:
            check_persistence_ready(client, "/api/v1", allow_non_prod=False)
            raise AssertionError(f"Expected refusal for {(env_name, dialect, storage_ok)}")
        except RuntimeError as exc:
            assert "Refusing to seed ephemeral/non-production backend" in str(exc)

    ok_client = _MockReadyClient("production", "postgresql", True)
    body = check_persistence_ready(ok_client, "/api/v1", allow_non_prod=False)
    assert body["details"]["database"]["dialect"] == "postgresql"


def test_api_seeder_end_to_end_idempotent_and_isolated():
    with tempfile.TemporaryDirectory() as tmp_uploads:
        iso_db = IsolatedTestDatabase(seed_demo_data=False)
        client = TestClient(app)
        try:
            with patch.object(upload_security, "UPLOAD_BASE_DIR", tmp_uploads):
                real_headers, real_user = create_authenticated_headers(
                    client, org_name="Existing Customer Corp", role="ADMIN"
                )
                asset_res = client.post(
                    "/api/v1/assets",
                    headers=real_headers,
                    json={
                        "asset_id": "CUST-REAL-01",
                        "asset_name": "Customer Real Asset",
                        "asset_type": "Server",
                        "environment": "Production",
                        "business_criticality": "High",
                    },
                )
                assert asset_res.status_code == 201, asset_res.text

                nvd_stub = _StubNVDClient()
                epss_stub = _StubEPSSClient()
                demo_email = f"demo.api.{uuid.uuid4().hex[:8]}@example.invalid"
                demo_pw = f"DemoApiPass-{uuid.uuid4().hex}"

                app.dependency_overrides[get_nvd_client] = lambda: nvd_stub
                app.dependency_overrides[get_epss_client] = lambda: epss_stub
                try:
                    with patch("backend.app.services.ingestion_service.get_nvd_client", return_value=nvd_stub), patch(
                        "backend.app.services.ingestion_service.get_epss_client", return_value=epss_stub
                    ), patch("backend.app.api.routes.analyze.get_epss_client", return_value=epss_stub):
                        res1 = run_production_api_seed(
                            client,
                            base_url="/api/v1",
                            admin_email=demo_email,
                            password=demo_pw,
                            allow_non_prod=True,
                            sync_kev_live=False,
                            refresh_nvd_live=False,
                        )

                        assert res1["org_created"] is True
                        assert res1["assets_created"] == 8
                        assert res1["scan_jobs_executed"] == 11
                        assert res1["sbom_jobs_executed"] == 2
                        assert res1["remediation_actions"] == 7
                        assert res1["evaluations_created"] == 4
                        assert res1["reports_created"] == 3
                        assert res1["schedules_created"] == 1

                        # Verify findings span all 8 lifecycle states including DEFERRED and ACCEPTED_RISK
                        login_demo = client.post("/api/v1/auth/login", json={"email": demo_email, "password": demo_pw})
                        assert login_demo.status_code == 200
                        demo_hdrs = {"Authorization": f"Bearer {login_demo.json()['access_token']}"}
                        findings = client.get("/api/v1/findings?page=1&page_size=200", headers=demo_hdrs).json()["items"]
                        statuses = {f["status"] for f in findings}
                        assert {
                            "DISCOVERED",
                            "ASSIGNED",
                            "IN_PROGRESS",
                            "DEFERRED",
                            "ACCEPTED_RISK",
                            "VERIFICATION_PENDING",
                            "VERIFIED",
                            "CLOSED",
                        }.issubset(statuses), statuses

                        # Verify prioritization queue preserves honest severity provenance (CVSS vs ML)
                        queue_res = client.get("/api/v1/queue", headers=demo_hdrs)
                        assert queue_res.status_code == 200
                        q_items = queue_res.json()["items"]
                        assert len(q_items) >= 8
                        log4j_q = [q for q in q_items if q["cve_id"] == "CVE-2021-44228"]
                        assert log4j_q and log4j_q[0]["severity_source"] == "CVSS"
                        assert log4j_q[0]["ml_predicted_severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")

                        # Verify PDF, CSV, JSON downloads and schedule run + history endpoints
                        reports_hist = client.get("/api/v1/reports/history?page=1&page_size=50", headers=demo_hdrs).json()["items"]
                        assert len(reports_hist) == 3
                        for rep in reports_hist:
                            dl = client.get(f"/api/v1/reports/{rep['id']}/download", headers=demo_hdrs)
                            assert dl.status_code == 200
                            if rep["export_format"] == "PDF":
                                assert dl.content.startswith(b"%PDF")
                            elif rep["export_format"] == "JSON":
                                assert dl.json()["metadata"]["organization_id"] == res1["org_id"]

                        scheds = client.get("/api/v1/reports/schedules", headers=demo_hdrs).json()
                        assert len(scheds) == 1
                        run_sched = client.post(f"/api/v1/reports/schedules/{scheds[0]['id']}/run", headers=demo_hdrs)
                        assert run_sched.status_code == 201
                        sched_hist = client.get(f"/api/v1/reports/schedules/{scheds[0]['id']}/history", headers=demo_hdrs)
                        assert sched_hist.status_code == 200 and len(sched_hist.json()) == 1

                        # Verify audit log integrity verification endpoint passes cleanly
                        chain_res = client.get("/api/v1/audit-logs/verify", headers=demo_hdrs)
                        assert chain_res.status_code == 200
                        assert chain_res.json()["verified"] is True

                        # Verify cross-tenant isolation against Customer Org
                        cust_findings = client.get(f"/api/v1/findings/{findings[0]['id']}", headers=real_headers)
                        assert cust_findings.status_code == 404
                        cust_rep = client.get(f"/api/v1/reports/{reports_hist[0]['id']}/download", headers=real_headers)
                        assert cust_rep.status_code == 404

                        # Second run must be 100% idempotent (0 duplicates)
                        res2 = run_production_api_seed(
                            client,
                            base_url="/api/v1",
                            admin_email=demo_email,
                            password=demo_pw,
                            allow_non_prod=True,
                            sync_kev_live=False,
                            refresh_nvd_live=False,
                        )
                        assert res2["org_created"] is False
                        assert res2["assets_created"] == 0
                        assert res2["scan_jobs_executed"] == 0
                        assert res2["sbom_jobs_executed"] == 0
                        assert res2["remediation_actions"] == 0
                        assert res2["evaluations_created"] == 0
                        assert res2["reports_created"] == 0
                        assert res2["schedules_created"] == 0

                        # Customer org isolation remains completely untouched
                        cust_assets = client.get("/api/v1/assets", headers=real_headers).json()
                        assert [a["asset_id"] for a in cust_assets] == ["CUST-REAL-01"]
                        assert real_user["org_id"] != res1["org_id"]
                finally:
                    app.dependency_overrides.pop(get_nvd_client, None)
                    app.dependency_overrides.pop(get_epss_client, None)
        finally:
            iso_db.close()
