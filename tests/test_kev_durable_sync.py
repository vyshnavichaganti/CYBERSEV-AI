import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import httpx
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, schema as sa_schema
from sqlalchemy.dialects import postgresql

from backend.app.db.models import KEVCatalogEntryRecord, KEVSyncStateRecord
from backend.app.main import app
from backend.app.services.kev_sync_service import (
    hydrate_kev_client_from_db,
    sanitize_kev_error,
    sync_kev_catalog_to_db,
    sync_kev_if_due,
)
from src.threat_intelligence.kev_client import (
    KEVClient,
    override_kev_client,
    reset_kev_client,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class _MockResponse:
    def __init__(self, status_code: int, payload=None, text: str | None = None):
        self.status_code = status_code
        self._payload = payload
        if text is not None:
            self.text = text
        elif payload is not None:
            self.text = json.dumps(payload)
        else:
            self.text = ""

    def json(self):
        return self._payload


def _sample_catalog(
    date_released: str | None = None,
    cves: list[tuple[str, str, str, str]] | None = None,
    version: str = "2027.01.01",
) -> dict:
    released = date_released or datetime.now(timezone.utc).isoformat()
    entries = cves or [
        ("CVE-2021-44228", "Apache", "Log4j2", "Known"),
        ("CVE-2024-3400", "Palo Alto Networks", "PAN-OS", "Known"),
    ]
    return {
        "title": "CISA Known Exploited Vulnerabilities Catalog",
        "catalogVersion": version,
        "dateReleased": released,
        "count": len(entries),
        "vulnerabilities": [
            {
                "cveID": cve_id,
                "vendorProject": vendor,
                "product": product,
                "vulnerabilityName": f"{vendor} {product} KEV",
                "dateAdded": "2024-04-12",
                "shortDescription": "Test KEV catalog record.",
                "requiredAction": "Apply vendor updates per CISA BOD 22-01.",
                "dueDate": "2024-05-03",
                "knownRansomwareCampaignUse": ransomware,
                "notes": "https://nvd.nist.gov/",
            }
            for cve_id, vendor, product, ransomware in entries
        ],
    }


class TestDurableKEVSynchronization(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="cybersev_kev_sync_")
        self.catalog_path = os.path.join(self.temp_dir, "cisa_kev.json")
        reset_kev_client()

    def tearDown(self):
        reset_kev_client()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_01_alembic_0010_upgrade_downgrade_and_postgresql_ddl(self):
        """Migration 0010 cleanly upgrades from 0009, downgrades cleanly, and compiles valid PostgreSQL DDL."""
        repo_root = Path(__file__).resolve().parents[1]
        alembic_ini = repo_root / "alembic.ini"
        db_file = os.path.join(self.temp_dir, "alembic_test.db")
        db_url = f"sqlite:///{db_file}"

        cfg = Config(str(alembic_ini))
        cfg.set_main_option("sqlalchemy.url", db_url)

        prev_db_url = os.environ.get("DATABASE_URL")
        os.environ["DATABASE_URL"] = db_url
        try:
            command.upgrade(cfg, "0009_fm14_remove_epss_server_default")
            command.upgrade(cfg, "head")

            engine = create_engine(db_url)
            insp = inspect(engine)
            tables = set(insp.get_table_names())
            self.assertIn("kev_catalog_entries", tables)
            self.assertIn("kev_sync_state", tables)
            engine.dispose()

            # Verify script revision head points to 0010_cisa_kev_catalog
            script = ScriptDirectory.from_config(cfg)
            self.assertEqual(script.get_current_head(), "0010_cisa_kev_catalog")

            # Verify downgrade cleanly removes only 0010 tables back to 0009
            command.downgrade(cfg, "0009_fm14_remove_epss_server_default")
            engine2 = create_engine(db_url)
            insp2 = inspect(engine2)
            tables2 = set(insp2.get_table_names())
            self.assertNotIn("kev_catalog_entries", tables2)
            self.assertNotIn("kev_sync_state", tables2)
            engine2.dispose()

            # Re-upgrade cleanly
            command.upgrade(cfg, "0010_cisa_kev_catalog")
        finally:
            if prev_db_url is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = prev_db_url

        # Verify PostgreSQL DDL compilation without live DB
        pg_dialect = postgresql.dialect()
        entries_ddl = str(sa_schema.CreateTable(KEVCatalogEntryRecord.__table__).compile(dialect=pg_dialect))
        state_ddl = str(sa_schema.CreateTable(KEVSyncStateRecord.__table__).compile(dialect=pg_dialect))
        self.assertIn("kev_catalog_entries", entries_ddl)
        self.assertIn("kev_sync_state", state_ddl)

    def test_02_sync_persists_db_updates_cache_and_is_idempotent(self):
        """Sync writes normalized KEV entries to DB + local cache and handles duplicate runs cleanly."""
        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        override_kev_client(kev)
        db_ctx = IsolatedTestDatabase(seed_demo_data=False)
        try:
            payload1 = _sample_catalog(version="2027.01.01")
            payload2 = _sample_catalog(
                version="2027.01.02",
                cves=[
                    ("CVE-2021-44228", "Apache", "Log4j2", "Known"),
                    ("CVE-2023-23397", "Microsoft", "Outlook", "Known"),
                ],
            )
            db = db_ctx.SessionLocal()
            try:
                with patch("httpx.Client.get", return_value=_MockResponse(200, payload1)):
                    res1 = sync_kev_catalog_to_db(db, kev_client=kev, force=True)
                self.assertTrue(res1["synced"])
                self.assertIsNone(res1["error"])
                self.assertEqual(db.query(KEVCatalogEntryRecord).count(), 2)
                state = db.query(KEVSyncStateRecord).filter(KEVSyncStateRecord.id == "cisa_kev").first()
                self.assertIsNotNone(state)
                self.assertEqual(state.record_count, 2)
                self.assertEqual(state.sync_status, "SYNCED_LIVE")
                self.assertTrue(os.path.exists(self.catalog_path))

                # Second sync replaces with updated catalog idempotently (no duplicates)
                with patch("httpx.Client.get", return_value=_MockResponse(200, payload2)):
                    res2 = sync_kev_catalog_to_db(db, kev_client=kev, force=True)
                self.assertTrue(res2["synced"])
                self.assertEqual(db.query(KEVCatalogEntryRecord).count(), 2)
                self.assertTrue(kev.lookup("CVE-2023-23397")["is_kev"])
                self.assertFalse(kev.lookup("CVE-2024-3400")["is_kev"])
            finally:
                db.close()
        finally:
            db_ctx.close()
            kev.close()

    def test_03_malformed_empty_and_non_finite_payloads_preserve_existing_db_catalog(self):
        """Invalid/empty/NaN payloads never wipe or corrupt existing DB KEV catalog."""
        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        override_kev_client(kev)
        db_ctx = IsolatedTestDatabase(seed_demo_data=False)
        try:
            valid_payload = _sample_catalog(version="2027.01.01")
            db = db_ctx.SessionLocal()
            try:
                with patch("httpx.Client.get", return_value=_MockResponse(200, valid_payload)):
                    ok = sync_kev_catalog_to_db(db, kev_client=kev, force=True)
                self.assertTrue(ok["synced"])
                prior_synced_at = kev.last_synced_at

                bad_responses = [
                    _MockResponse(200, text="not-valid-json{"),
                    _MockResponse(200, text='{"vulnerabilities": [{"cveID": "CVE-2024-1", "x": NaN}]}'),
                    _MockResponse(200, payload={"vulnerabilities": []}),
                    _MockResponse(200, payload={"unexpected": "shape"}),
                    _MockResponse(200, payload={"vulnerabilities": [{"cveID": "INVALID-ID"}]}),
                ]
                for resp in bad_responses:
                    with patch("httpx.Client.get", return_value=resp):
                        res = sync_kev_catalog_to_db(db, kev_client=kev, force=True)
                    self.assertFalse(res["synced"])
                    self.assertTrue(res["preserved_existing_catalog"])
                    self.assertEqual(res["error"], "INVALID_CATALOG_PAYLOAD")
                    # Prior DB entries remain intact
                    self.assertEqual(db.query(KEVCatalogEntryRecord).count(), 2)
                    self.assertTrue(kev.lookup("CVE-2021-44228")["is_kev"])
                    state = db.query(KEVSyncStateRecord).first()
                    self.assertEqual(state.last_synced_at, prior_synced_at)
            finally:
                db.close()
        finally:
            db_ctx.close()
            kev.close()

    def test_04_network_timeout_and_http_error_preserve_catalog_and_sanitize_errors(self):
        """Timeout / HTTP 503 preserves valid catalog and never leaks URLs or secrets in errors."""
        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        override_kev_client(kev)
        db_ctx = IsolatedTestDatabase(seed_demo_data=False)
        try:
            db = db_ctx.SessionLocal()
            try:
                with patch("httpx.Client.get", return_value=_MockResponse(200, _sample_catalog())):
                    sync_kev_catalog_to_db(db, kev_client=kev, force=True)

                with patch(
                    "httpx.Client.get",
                    side_effect=httpx.TimeoutException("Timed out connecting to https://secret.example.com/kev?token=abc"),
                ):
                    res = sync_kev_catalog_to_db(db, kev_client=kev, force=True)
                self.assertFalse(res["synced"])
                self.assertTrue(res["preserved_existing_catalog"])
                self.assertEqual(res["error"], "TimeoutException")
                self.assertNotIn("secret.example.com", str(res))
                self.assertEqual(db.query(KEVCatalogEntryRecord).count(), 2)
                self.assertTrue(kev.lookup("CVE-2021-44228")["is_kev"])

                with patch("httpx.Client.get", return_value=_MockResponse(503, {})):
                    res_503 = sync_kev_catalog_to_db(db, kev_client=kev, force=True)
                self.assertFalse(res_503["synced"])
                self.assertEqual(res_503["error"], "HTTP_503")
                self.assertTrue(res_503["kev_summary"]["sync_status"].startswith("STALE_CACHE_FALLBACK"))

                # Long error tokens stay within PostgreSQL VARCHAR(64) sync_status bound
                long_err = "X" * 64
                with patch.object(kev, "fetch_and_validate_catalog", return_value=(None, None, long_err)):
                    res_long = sync_kev_catalog_to_db(db, kev_client=kev, force=True)
                self.assertFalse(res_long["synced"])
                state = db.query(KEVSyncStateRecord).filter(KEVSyncStateRecord.id == "cisa_kev").first()
                self.assertLessEqual(len(state.sync_status), 64)
            finally:
                db.close()

            self.assertEqual(
                sanitize_kev_error("ConnectError while hitting https://internal.host/secret?x=1"),
                "ConnectError",
            )
        finally:
            db_ctx.close()
            kev.close()

    def test_05_db_transaction_rollback_preserves_prior_valid_catalog(self):
        """A DB commit error mid-sync rolls back cleanly so prior DB entries remain untouched."""
        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        override_kev_client(kev)
        db_ctx = IsolatedTestDatabase(seed_demo_data=False)
        try:
            db = db_ctx.SessionLocal()
            try:
                with patch("httpx.Client.get", return_value=_MockResponse(200, _sample_catalog(version="v1"))):
                    ok = sync_kev_catalog_to_db(db, kev_client=kev, force=True)
                self.assertTrue(ok["synced"])

                new_payload = _sample_catalog(
                    version="v2",
                    cves=[("CVE-2025-0001", "VendorX", "ProdY", "Unknown")],
                )
                with patch("httpx.Client.get", return_value=_MockResponse(200, new_payload)), patch.object(
                    db, "bulk_insert_mappings", side_effect=RuntimeError("simulated disk full")
                ):
                    res = sync_kev_catalog_to_db(db, kev_client=kev, force=True)

                self.assertFalse(res["synced"])
                self.assertTrue(res["preserved_existing_catalog"])
                self.assertEqual(res["error"], "DATABASE_ERROR")
                # Previous v1 entries survived rollback intact!
                cves = {r.cve_id for r in db.query(KEVCatalogEntryRecord).all()}
                self.assertEqual(cves, {"CVE-2021-44228", "CVE-2024-3400"})
                self.assertTrue(kev.lookup("CVE-2021-44228")["is_kev"])
            finally:
                db.close()
        finally:
            db_ctx.close()
            kev.close()

    def test_06_ephemeral_restart_hydrates_kev_from_db_without_local_file(self):
        """Simulating Render container restart (missing local JSON cache) recovers KEV from DB."""
        kev1 = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        override_kev_client(kev1)
        db_ctx = IsolatedTestDatabase(seed_demo_data=False)
        try:
            db = db_ctx.SessionLocal()
            try:
                with patch("httpx.Client.get", return_value=_MockResponse(200, _sample_catalog())):
                    sync_kev_catalog_to_db(db, kev_client=kev1, force=True)
            finally:
                db.close()
            kev1.close()

            # Simulate ephemeral container wipe: remove local JSON cache & reset in-memory singleton
            for path in (self.catalog_path, self.catalog_path + ".sync_meta.json"):
                if os.path.exists(path):
                    os.remove(path)
            self.assertFalse(os.path.exists(self.catalog_path))

            kev2 = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
            try:
                self.assertFalse(kev2.is_loaded)
                db2 = db_ctx.SessionLocal()
                try:
                    hydrated = hydrate_kev_client_from_db(db2, kev_client=kev2, write_local_cache=True)
                finally:
                    db2.close()
                self.assertTrue(hydrated)
                self.assertTrue(kev2.is_loaded)
                self.assertTrue(os.path.exists(self.catalog_path))
                hit = kev2.lookup("CVE-2021-44228")
                self.assertTrue(hit["is_kev"])
                self.assertEqual(hit["vendor"], "Apache")
                self.assertFalse(kev2.lookup("CVE-2099-0001")["is_kev"])
            finally:
                kev2.close()
        finally:
            db_ctx.close()

    def test_07_concurrent_sync_lock_prevents_duplicate_writes(self):
        """Concurrent sync invocations run safely; only one sync executes while peer skips cleanly."""
        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        override_kev_client(kev)
        db_ctx = IsolatedTestDatabase(seed_demo_data=False)
        try:
            entered = threading.Event()
            release = threading.Event()
            payload = _sample_catalog()

            def slow_get(*args, **kwargs):
                entered.set()
                release.wait(timeout=10.0)
                return _MockResponse(200, payload)

            results = []
            errors = []

            def worker():
                db_w = db_ctx.SessionLocal()
                try:
                    results.append(sync_kev_catalog_to_db(db_w, kev_client=kev, force=True))
                except Exception as exc:  # pragma: no cover - surfaced in assertion
                    errors.append(exc)
                finally:
                    db_w.close()

            with patch("httpx.Client.get", side_effect=slow_get):
                t1 = threading.Thread(target=worker, daemon=True)
                t2 = None
                try:
                    t1.start()
                    self.assertTrue(entered.wait(timeout=10.0))
                    t2 = threading.Thread(target=worker, daemon=True)
                    t2.start()
                    t2.join(timeout=5.0)
                finally:
                    release.set()
                    t1.join(timeout=5.0)
                    if t2 is not None and t2.is_alive():
                        t2.join(timeout=5.0)

            self.assertEqual(errors, [])
            self.assertEqual(len(results), 2)
            synced_count = sum(1 for r in results if r.get("synced"))
            skipped_count = sum(1 for r in results if r.get("skipped") and r.get("reason") == "SYNC_IN_PROGRESS")
            self.assertEqual(synced_count, 1)
            self.assertEqual(skipped_count, 1)
        finally:
            db_ctx.close()
            kev.close()

    def test_08_api_sync_rbac_readiness_overview_and_analyze_integration(self):
        """ADMIN sync updates DB, /ready, /threat-intelligence/overview, lookup & /analyze; non-ADMIN gets 403."""
        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        override_kev_client(kev)
        db_ctx = IsolatedTestDatabase()
        try:
            with TestClient(app) as client:
                # 1. Unauthenticated sync blocked
                unauth = client.post("/api/v1/threat-intelligence/kev/sync")
                self.assertEqual(unauth.status_code, 401)

                # 2. VIEWER blocked (403)
                viewer_headers, _ = create_authenticated_headers(client, role="VIEWER")
                viewer_resp = client.post("/api/v1/threat-intelligence/kev/sync", headers=viewer_headers)
                self.assertEqual(viewer_resp.status_code, 403)

                # 3. ADMIN sync succeeds and populates DB + readiness + overview
                admin_headers, _ = create_authenticated_headers(client, role="ADMIN")
                with patch("httpx.Client.get", return_value=_MockResponse(200, _sample_catalog())):
                    sync_resp = client.post("/api/v1/threat-intelligence/kev/sync", headers=admin_headers)
                self.assertEqual(sync_resp.status_code, 200)
                sync_body = sync_resp.json()
                self.assertTrue(sync_body["synced"])
                self.assertEqual(sync_body["kev_summary"]["total_records"], 2)
                self.assertEqual(sync_body["kev_summary"]["sync_status"], "SYNCED_LIVE")

                ready_resp = client.get("/api/v1/ready")
                self.assertEqual(ready_resp.status_code, 200)
                ti = ready_resp.json()["details"]["threat_intelligence"]
                self.assertTrue(ti["kev_loaded"])
                self.assertFalse(ti["kev_is_stale"])
                self.assertEqual(ti["kev_sync_status"], "SYNCED_LIVE")

                ov_resp = client.get("/api/v1/threat-intelligence/overview", headers=admin_headers)
                self.assertEqual(ov_resp.status_code, 200)
                kev_feed = next(f for f in ov_resp.json()["feeds"] if f["feed"] == "CISA KEV Catalog")
                self.assertEqual(kev_feed["status"], "LIVE")
                self.assertEqual(kev_feed["record_count"], 2)

                # 4. Lookup + Analyze reflect KEV vs unlisted accurately
                with patch("src.threat_intelligence.epss_client.EPSSClient.get_score", return_value={
                    "cve_id": "CVE-2021-44228",
                    "epss_score": 0.94,
                    "epss_percentile": 0.99,
                    "source": "FIRST_EPSS_API",
                    "status": "AVAILABLE",
                    "is_live_data": False,
                    "is_stale": False,
                }):
                    listed = client.get("/api/v1/threat-intelligence/CVE-2021-44228", headers=admin_headers)
                    unlisted = client.get("/api/v1/threat-intelligence/CVE-2099-12345", headers=admin_headers)
                self.assertEqual(listed.status_code, 200)
                self.assertTrue(listed.json()["cisa_kev"]["is_kev"])
                self.assertEqual(unlisted.status_code, 200)
                self.assertFalse(unlisted.json()["cisa_kev"]["is_kev"])

                # 5. Startup if-due skips re-sync when DB catalog is fresh
                with patch("httpx.Client.get", side_effect=AssertionError("Should not re-fetch when fresh")):
                    due_res = sync_kev_if_due(session_factory=db_ctx.SessionLocal, kev_client=kev, max_sync_age_hours=12)
                self.assertTrue(due_res["synced"])
                self.assertTrue(due_res["skipped"])
                self.assertEqual(due_res["reason"], "ALREADY_FRESH")
        finally:
            db_ctx.close()
            kev.close()

    def test_09_frontend_intelligence_page_admin_only_sync_contract(self):
        """Frontend /intelligence restricts Sync CISA KEV action to ADMIN role."""
        repo_root = Path(__file__).resolve().parents[1]
        page_src = (repo_root / "frontend" / "src" / "app" / "intelligence" / "page.tsx").read_text(
            encoding="utf-8"
        )
        self.assertIn("user?.role === 'ADMIN'", page_src)
        self.assertIn("syncKevCatalog", page_src)
        self.assertIn("Sync CISA KEV", page_src)


if __name__ == "__main__":
    unittest.main()
