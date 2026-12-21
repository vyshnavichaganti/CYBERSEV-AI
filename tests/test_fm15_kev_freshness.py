import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.main import app
from src.threat_intelligence.kev_client import (
    KEVClient,
    _parse_utc_timestamp,
    override_kev_client,
    reset_kev_client,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class _MockResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


def _sample_catalog(date_released, cve_id: str = "CVE-2024-99999") -> dict:
    payload = {
        "title": "CISA Known Exploited Vulnerabilities Catalog",
        "catalogVersion": "2026.12.19",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": cve_id,
                "vendorProject": "Acme",
                "product": "Gateway",
                "vulnerabilityName": "Acme Gateway RCE",
                "dateAdded": "2024-01-10",
                "shortDescription": "Test KEV entry.",
                "requiredAction": "Apply vendor patch.",
                "dueDate": "2024-01-31",
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "",
            }
        ],
    }
    if date_released is not _OMIT:
        payload["dateReleased"] = date_released
    return payload


_OMIT = object()


class TestFM15KEVFreshness(unittest.TestCase):
    def setUp(self):
        reset_kev_client()
        self.tmpdir = tempfile.mkdtemp(prefix="cybersev_fm15_")
        self.catalog_path = os.path.join(self.tmpdir, "cisa_kev.json")

    def tearDown(self):
        reset_kev_client()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_01_old_catalog_with_recent_successful_sync(self):
        """Old upstream dateReleased must mark catalog stale even when recently synced and recently touched."""
        old_release = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        payload = _sample_catalog(old_release)

        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        try:
            with patch("httpx.Client.get", return_value=_MockResponse(200, payload)):
                ok = kev.sync_catalog(force=True)
            self.assertTrue(ok)
            self.assertTrue(kev.is_loaded)
            # Touch catalog mtime to now to confirm mtime never makes an old catalog look fresh
            now_ts = datetime.now(timezone.utc).timestamp()
            os.utime(self.catalog_path, (now_ts, now_ts))

            kev._compute_staleness()
            self.assertEqual(kev.catalog_date_status, "VALID")
            self.assertTrue(kev.catalog_is_stale)
            self.assertFalse(kev.sync_is_stale)
            self.assertTrue(kev.is_stale)
            self.assertEqual(kev.last_sync_status, "SYNCED_LIVE")
            self.assertIsNotNone(kev.last_synced_at)
            self.assertIsNotNone(kev.catalog_age_seconds)
            self.assertGreaterEqual(kev.catalog_age_seconds, 29 * 86400.0)
            self.assertIsNotNone(kev.sync_age_seconds)
            self.assertLess(kev.sync_age_seconds, 60.0)

            hit = kev.lookup("CVE-2024-99999")
            self.assertTrue(hit["is_kev"])
            self.assertTrue(hit["is_stale"])
            self.assertTrue(hit["catalog_is_stale"])
            self.assertFalse(hit["sync_is_stale"])
            self.assertEqual(hit["catalog_last_synced_at"], kev.last_synced_at)
        finally:
            kev.close()

    def test_02_recent_catalog_with_old_sync_metadata(self):
        """Recent dateReleased paired with stale last_synced_at must mark sync_is_stale and overall is_stale."""
        recent_release = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        with open(self.catalog_path, "w", encoding="utf-8") as f:
            json.dump(_sample_catalog(recent_release), f)

        old_sync = (datetime.now(timezone.utc) - timedelta(days=14)).isoformat()
        with open(f"{self.catalog_path}.sync_meta.json", "w", encoding="utf-8") as f:
            json.dump({"last_synced_at": old_sync, "last_sync_status": "SYNCED_LIVE"}, f)

        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        try:
            self.assertTrue(kev.is_loaded)
            self.assertEqual(kev.catalog_date_status, "VALID")
            self.assertFalse(kev.catalog_is_stale)
            self.assertTrue(kev.sync_is_stale)
            self.assertEqual(kev.sync_freshness_status, "STALE")
            self.assertTrue(kev.is_stale)
            self.assertGreaterEqual(kev.sync_age_seconds, 13 * 86400.0)

            # sync_catalog(force=False) should NOT skip sync when sync_is_stale is True
            fresh_payload = _sample_catalog(datetime.now(timezone.utc).isoformat())
            with patch("httpx.Client.get", return_value=_MockResponse(200, fresh_payload)) as mock_get:
                ok = kev.sync_catalog(force=False)
            self.assertTrue(ok)
            self.assertEqual(mock_get.call_count, 1)
            self.assertFalse(kev.sync_is_stale)
            self.assertFalse(kev.catalog_is_stale)
            self.assertFalse(kev.is_stale)
        finally:
            kev.close()

    def test_03_missing_date_released(self):
        """Missing dateReleased must not appear current even if synced just now."""
        payload = _sample_catalog(_OMIT)
        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        try:
            with patch("httpx.Client.get", return_value=_MockResponse(200, payload)):
                ok = kev.sync_catalog(force=True)
            self.assertTrue(ok)
            self.assertEqual(kev.catalog_date_status, "MISSING")
            self.assertIsNone(kev.catalog_released_at)
            self.assertIsNone(kev.catalog_age_seconds)
            self.assertTrue(kev.catalog_is_stale)
            self.assertFalse(kev.sync_is_stale)
            self.assertTrue(kev.is_stale)
        finally:
            kev.close()

    def test_04_malformed_date_released(self):
        """Malformed dateReleased values must fail closed to MALFORMED + stale."""
        for bad_val in ("not-a-timestamp", "2026-02-30", 1234567890):
            with self.subTest(bad_val=bad_val):
                path = os.path.join(self.tmpdir, f"kev_{abs(hash(str(bad_val)))}.json")
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(_sample_catalog(bad_val), f)
                kev = KEVClient(catalog_path=path, max_age_days=7.0)
                try:
                    self.assertTrue(kev.is_loaded)
                    self.assertEqual(kev.catalog_date_status, "MALFORMED")
                    self.assertIsNone(kev.catalog_released_at)
                    self.assertIsNone(kev.catalog_age_seconds)
                    self.assertTrue(kev.catalog_is_stale)
                    self.assertTrue(kev.is_stale)
                finally:
                    kev.close()

    def test_05_future_dated_timestamp(self):
        """Future-dated timestamps beyond clock-skew tolerance must be flagged FUTURE_DATED and stale."""
        future_release = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
        payload = _sample_catalog(future_release)
        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        try:
            with patch("httpx.Client.get", return_value=_MockResponse(200, payload)):
                kev.sync_catalog(force=True)
            self.assertEqual(kev.catalog_date_status, "FUTURE_DATED")
            self.assertIsNotNone(kev.catalog_released_at)
            self.assertIsNone(kev.catalog_age_seconds)
            self.assertTrue(kev.catalog_is_stale)
            self.assertTrue(kev.is_stale)

            # Small skew inside 300s tolerance remains valid and clamped to 0.0
            now_dt = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
            norm_iso, age_s, status = _parse_utc_timestamp("2026-12-19T12:02:00Z", now_dt=now_dt)
            self.assertEqual(status, "VALID")
            self.assertEqual(age_s, 0.0)
            self.assertEqual(norm_iso, "2026-12-19T12:02:00+00:00")
        finally:
            kev.close()

    def test_06_timezone_normalization(self):
        """Z, explicit offsets, naive ISO timestamps, and date-only strings must normalize to UTC."""
        ref_now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)

        # +05:30 offset (17:30+05:30 == 12:00:00Z -> age 0)
        iso_off, age_off, st_off = _parse_utc_timestamp("2026-12-19T17:30:00+05:30", now_dt=ref_now)
        self.assertEqual(st_off, "VALID")
        self.assertEqual(iso_off, "2026-12-19T12:00:00+00:00")
        self.assertAlmostEqual(age_off, 0.0, places=3)

        # Z suffix
        iso_z, age_z, st_z = _parse_utc_timestamp("2026-12-19T10:00:00.5000Z", now_dt=ref_now)
        self.assertEqual(st_z, "VALID")
        self.assertEqual(iso_z, "2026-12-19T10:00:00.500000+00:00")
        self.assertAlmostEqual(age_z, 7199.5, places=3)

        # Naive ISO timestamp assumed UTC
        iso_naive, age_naive, st_naive = _parse_utc_timestamp("2026-12-19T11:00:00", now_dt=ref_now)
        self.assertEqual(st_naive, "VALID")
        self.assertEqual(iso_naive, "2026-12-19T11:00:00+00:00")
        self.assertAlmostEqual(age_naive, 3600.0, places=3)

        # Date-only normalized to 00:00:00 UTC
        iso_d, age_d, st_d = _parse_utc_timestamp("2026-12-19", now_dt=ref_now)
        self.assertEqual(st_d, "VALID")
        self.assertEqual(iso_d, "2026-12-19T00:00:00+00:00")
        self.assertAlmostEqual(age_d, 43200.0, places=3)

    def test_07_missing_catalog(self):
        """Missing catalog file reports unloaded + unavailable + stale without fabricating sync time."""
        missing_path = os.path.join(self.tmpdir, "does_not_exist_kev.json")
        kev = KEVClient(catalog_path=missing_path, max_age_days=7.0)
        try:
            summary = kev.get_summary()
            self.assertFalse(summary["is_loaded"])
            self.assertEqual(summary["total_records"], 0)
            self.assertEqual(summary["catalog_date_status"], "UNAVAILABLE")
            self.assertTrue(summary["catalog_is_stale"])
            self.assertTrue(summary["sync_is_stale"])
            self.assertEqual(summary["sync_freshness_status"], "UNSYNCED")
            self.assertIsNone(summary["last_synced_at"])
            self.assertTrue(summary["is_stale"])

            miss_lookup = kev.lookup("CVE-2024-99999")
            self.assertEqual(miss_lookup["status"], "CATALOG_UNAVAILABLE")
            self.assertTrue(miss_lookup["is_stale"])
        finally:
            kev.close()

    def test_08_failed_sync_preserves_prior_sync_and_catalog(self):
        """Failed sync must not overwrite prior last_synced_at and must report explicit error status."""
        recent_release = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        payload = _sample_catalog(recent_release)
        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        try:
            with patch("httpx.Client.get", return_value=_MockResponse(200, payload)):
                self.assertTrue(kev.sync_catalog(force=True))
            first_synced_at = kev.last_synced_at
            self.assertIsNotNone(first_synced_at)

            with patch("httpx.Client.get", return_value=_MockResponse(503, {})):
                ok = kev.sync_catalog(force=True)
            self.assertTrue(ok)
            self.assertEqual(kev.last_synced_at, first_synced_at)
            self.assertEqual(kev.last_sync_error, "HTTP_503")
            self.assertEqual(kev.last_sync_status, "STALE_CACHE_FALLBACK (HTTP_503)")
            self.assertTrue(kev.is_loaded)

            # Without any local catalog, failed sync returns False and UNAVAILABLE
            no_cat_kev = KEVClient(
                catalog_path=os.path.join(self.tmpdir, "absent_kev.json"),
                max_age_days=7.0,
                max_retries=0,
            )
            try:
                with patch("httpx.Client.get", side_effect=RuntimeError("network down")):
                    ok_missing = no_cat_kev.sync_catalog(force=True)
                self.assertFalse(ok_missing)
                self.assertFalse(no_cat_kev.is_loaded)
                self.assertEqual(no_cat_kev.last_sync_error, "RuntimeError")
                self.assertEqual(no_cat_kev.last_sync_status, "UNAVAILABLE (RuntimeError)")
                self.assertIsNone(no_cat_kev.last_synced_at)
            finally:
                no_cat_kev.close()
        finally:
            kev.close()

    def test_09_existing_cached_catalog_without_sync_meta_compatibility(self):
        """Pre-existing catalog without .sync_meta.json loads records cleanly and does not use file mtime as sync time."""
        recent_release = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        with open(self.catalog_path, "w", encoding="utf-8") as f:
            json.dump(_sample_catalog(recent_release), f)
        # Ensure mtime is right now, while sync_meta sidecar does not exist
        now_ts = datetime.now(timezone.utc).timestamp()
        os.utime(self.catalog_path, (now_ts, now_ts))

        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0)
        try:
            self.assertTrue(kev.is_loaded)
            self.assertEqual(kev.catalog_date_status, "VALID")
            self.assertFalse(kev.catalog_is_stale)
            self.assertIsNone(kev.last_synced_at)
            self.assertTrue(kev.sync_is_stale)
            self.assertEqual(kev.sync_freshness_status, "UNSYNCED")
            self.assertEqual(kev.last_sync_status, "CACHED_UNSYNCED")
            self.assertTrue(kev.is_stale)

            hit = kev.lookup("CVE-2024-99999")
            self.assertTrue(hit["is_kev"])
            self.assertIsNone(hit["catalog_last_synced_at"])
        finally:
            kev.close()

    def test_10_readiness_and_threat_intel_overview_accuracy(self):
        """/api/v1/ready and /api/v1/threat-intelligence/overview distinguish catalog staleness from sync state."""
        old_release = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
        kev = KEVClient(catalog_path=self.catalog_path, max_age_days=7.0, max_retries=0)
        try:
            with patch("httpx.Client.get", return_value=_MockResponse(200, _sample_catalog(old_release))):
                kev.sync_catalog(force=True)
            # Trigger a subsequent failed sync attempt while keeping old cached catalog
            with patch("httpx.Client.get", return_value=_MockResponse(503, {})):
                kev.sync_catalog(force=True)

            override_kev_client(kev)
            db_ctx = IsolatedTestDatabase()
            try:
                with TestClient(app) as client:
                    ready_resp = client.get("/api/v1/ready")
                    self.assertEqual(ready_resp.status_code, 200)
                    ready_body = ready_resp.json()
                    ti = ready_body["details"]["threat_intelligence"]
                    self.assertTrue(ti["kev_loaded"])
                    self.assertTrue(ti["kev_is_stale"])
                    self.assertTrue(ti["kev_catalog_is_stale"])
                    self.assertFalse(ti["kev_sync_is_stale"])
                    self.assertEqual(ti["kev_catalog_date_status"], "VALID")
                    self.assertEqual(ti["kev_sync_status"], "STALE_CACHE_FALLBACK (HTTP_503)")
                    self.assertEqual(ti["kev_last_sync_error"], "HTTP_503")
                    self.assertEqual(ti["kev_last_synced_at"], kev.last_synced_at)

                    headers, _ = create_authenticated_headers(client)
                    ov_resp = client.get("/api/v1/threat-intelligence/overview", headers=headers)
                    self.assertEqual(ov_resp.status_code, 200)
                    ov_body = ov_resp.json()
                    kev_feed = next(f for f in ov_body["feeds"] if f["feed"] == "CISA KEV Catalog")
                    self.assertEqual(kev_feed["status"], "STALE")
                    self.assertTrue(kev_feed["catalog_is_stale"])
                    self.assertFalse(kev_feed["sync_is_stale"])
                    self.assertEqual(kev_feed["last_synced_at"], kev.last_synced_at)
                    self.assertEqual(kev_feed["sync_status"], "STALE_CACHE_FALLBACK (HTTP_503)")
                    self.assertEqual(kev_feed["last_sync_error"], "HTTP_503")
            finally:
                db_ctx.close()
        finally:
            kev.close()


if __name__ == "__main__":
    unittest.main()
