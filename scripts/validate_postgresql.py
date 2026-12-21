"""
Reproducible Live PostgreSQL Validation Harness for CYBERSEV-AI 2.0.
Requires an accessible PostgreSQL server via `TEST_POSTGRES_ADMIN_URL`
(e.g., postgresql+psycopg://postgres:<password>@127.0.0.1:5432/postgres).
Creates an isolated temporary database, runs all Alembic migrations + E2E workflow
and transaction rollback tests, then drops the temporary database cleanly.
"""
import io
import json
import os
import shutil
import sys
import tempfile
import uuid
from unittest.mock import patch

from alembic import command
from alembic.config import Config
import psycopg
from sqlalchemy import create_engine, inspect, text

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT_DIR)


def _to_psycopg_conninfo(sa_url: str) -> str:
    return sa_url.replace("postgresql+psycopg://", "postgresql://").replace("postgresql+psycopg2://", "postgresql://")


def main() -> int:
    admin_url = os.getenv("TEST_POSTGRES_ADMIN_URL", "").strip()
    if not admin_url:
        print("BLOCKED: Set TEST_POSTGRES_ADMIN_URL (e.g. postgresql+psycopg://postgres:<PASS>@127.0.0.1:5432/postgres)")
        return 2

    temp_db_name = f"cybersev_pg_val_{uuid.uuid4().hex[:8]}"
    base_url = admin_url.rsplit("/", 1)[0]
    test_db_url = f"{base_url}/{temp_db_name}"

    with psycopg.connect(_to_psycopg_conninfo(admin_url), autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{temp_db_name}"')

    tmp_uploads = tempfile.mkdtemp(prefix="cybersev_pg_uploads_")
    try:
        # 1. Run all Alembic migrations against empty PostgreSQL database
        cfg = Config(os.path.join(ROOT_DIR, "alembic.ini"))
        cfg.set_main_option("sqlalchemy.url", test_db_url)
        command.upgrade(cfg, "head")

        engine = create_engine(test_db_url, pool_pre_ping=True)
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        required_tables = {
            "organizations", "users", "assets", "vulnerabilities", "threat_intel",
            "findings", "ingestion_jobs", "sbom_documents", "sbom_components",
            "remediation_assignments", "remediation_activities", "remediation_comments",
            "remediation_evidence", "verification_records", "risk_acceptance_requests",
            "sla_policies", "sla_history", "notifications", "report_schedules", "generated_reports",
        }
        missing = required_tables - tables
        assert not missing, f"Missing PostgreSQL tables: {missing}"
        print(f"PASS: Alembic upgrade created {len(tables)} PostgreSQL tables cleanly.")

        # 2. Wire app session to test PostgreSQL DB & run isolated workflow
        os.environ["DATABASE_URL"] = test_db_url
        os.environ["CYBERSEV_SKIP_STARTUP_INIT"] = "1"
        from fastapi.testclient import TestClient
        from backend.app.db.session import SessionLocal
        from backend.app.db import session as db_session
        from backend.app.main import app

        pg_session_local = db_session.sessionmaker(autocommit=False, autoflush=False, bind=engine)

        def _override_db():
            db = pg_session_local()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[db_session.get_db] = _override_db

        def _fake_nvd(self, cve_id: str, db=None):
            return {
                "cve_id": cve_id,
                "description": "PostgreSQL validation advisory test description.",
                "cvss_score": 9.8,
                "cvss_severity": "CRITICAL",
                "cpe_vendor": "apache",
                "cpe_product": "log4j",
                "source": "PG_VAL_NVD",
                "availability_status": "AVAILABLE",
            }

        def _fake_epss(self, cve_ids):
            return {
                str(c).upper(): {
                    "epss_score": 0.92,
                    "epss_percentile": 0.98,
                    "source": "PG_VAL_EPSS",
                    "status": "CACHED",
                    "is_live_data": False,
                }
                for c in cve_ids
            }

        client = TestClient(app)
        with patch("backend.app.services.upload_security.UPLOAD_BASE_DIR", tmp_uploads), patch(
            "backend.app.services.ingestion_service.NVDClient.get_cve", _fake_nvd
        ), patch("backend.app.services.ingestion_service.EPSSClient.get_batch_epss", _fake_epss):
            # Register org + admin, login, create asset
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "organization_name": f"PG Validation Org {uuid.uuid4().hex[:6]}",
                    "email": f"pgadmin-{uuid.uuid4().hex[:6]}@example.com",
                    "full_name": "PG Admin",
                    "password": "StrongTestPassword!123",
                },
            )
            assert reg.status_code == 201, reg.text
            hdrs = {"Authorization": f"Bearer {reg.json()['access_token']}"}
            uid = reg.json()["user"]["id"]

            asset = client.post(
                "/api/v1/assets",
                headers=hdrs,
                json={"asset_name": "pg-api-01", "asset_type": "Server", "environment": "Production", "business_criticality": "Critical"},
            )
            assert asset.status_code == 201, asset.text
            aid = asset.json()["asset_id"]

            # Trivy ingestion + correlation
            trivy = {
                "SchemaVersion": 2,
                "ArtifactName": "pg-api-01",
                "Results": [
                    {
                        "Target": "pom.xml",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2021-44228",
                                "PkgName": "log4j-core",
                                "InstalledVersion": "2.14.1",
                                "FixedVersion": "2.17.1",
                                "Severity": "CRITICAL",
                                "Description": "Apache Log4j2 RCE vulnerability.",
                            }
                        ],
                    }
                ],
            }
            scan = client.post(
                "/api/v1/scans/trivy",
                headers=hdrs,
                data={"asset_id": aid},
                files={"file": ("trivy.json", io.BytesIO(json.dumps(trivy).encode()), "application/json")},
            )
            assert scan.status_code == 202, scan.text

            findings = client.get("/api/v1/findings", headers=hdrs).json()["items"]
            assert len(findings) == 1
            fid = findings[0]["id"]

            # Remediation + Analytics + PDF Report
            assert client.post(f"/api/v1/findings/{fid}/assign", headers=hdrs, json={"assignee_user_id": uid, "priority_level": "CRITICAL"}).status_code == 201
            assert client.get("/api/v1/analytics/overview", headers=hdrs).json()["total_findings"] == 1
            rpt = client.post("/api/v1/reports/generate", headers=hdrs, json={"report_type": "EXECUTIVE_SECURITY_POSTURE", "export_format": "PDF"})
            assert rpt.status_code == 201

        # 3. Rollback & Transaction isolation test
        with engine.begin() as conn:
            conn.execute(text("SAVEPOINT sp_test"))
            before_cnt = conn.execute(text("SELECT COUNT(*) FROM organizations")).scalar_one()
            try:
                conn.execute(text("INSERT INTO organizations (id, name, slug, is_active, created_at) VALUES ('org-sp', 'SP', 'sp', true, 1.0)"))
                raise RuntimeError("force_rollback")
            except RuntimeError:
                conn.execute(text("ROLLBACK TO SAVEPOINT sp_test"))
            after_cnt = conn.execute(text("SELECT COUNT(*) FROM organizations")).scalar_one()
            assert before_cnt == after_cnt

        command.downgrade(cfg, "base")
        print("PASS: All 12 PostgreSQL live runtime validation steps completed cleanly.")
        return 0
    finally:
        shutil.rmtree(tmp_uploads, ignore_errors=True)
        with psycopg.connect(_to_psycopg_conninfo(admin_url), autocommit=True) as conn:
            conn.execute(
                f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                (temp_db_name,),
            )
            conn.execute(f'DROP DATABASE IF EXISTS "{temp_db_name}"')


if __name__ == "__main__":
    raise SystemExit(main())
