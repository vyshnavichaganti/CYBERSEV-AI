import asyncio
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from backend.app.main import app
from src.threat_intelligence import (
    EPSSClient,
    KEVClient,
    NVDClient,
    get_epss_client,
    get_kev_client,
    get_nvd_client,
    override_epss_client,
    override_kev_client,
    override_nvd_client,
    reset_all_threat_intel_clients,
    reset_nvd_rate_limit_state,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class _FakeResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


class TestFM12ThreatIntelligenceConcurrency(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        reset_all_threat_intel_clients()
        cls.test_db.close()

    def setUp(self):
        reset_all_threat_intel_clients()

    def tearDown(self):
        reset_all_threat_intel_clients()

    def test_01_concurrent_singleton_initialization_and_http_client_reuse(self):
        barrier = threading.Barrier(12)
        nvd_ids, epss_ids, kev_ids = [], [], []
        lock = threading.Lock()

        def _worker():
            barrier.wait()
            n = get_nvd_client()
            e = get_epss_client()
            k = get_kev_client()
            with lock:
                nvd_ids.append(id(n))
                epss_ids.append(id(e))
                kev_ids.append(id(k))

        threads = [threading.Thread(target=_worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)

        self.assertEqual(len(set(nvd_ids)), 1)
        self.assertEqual(len(set(epss_ids)), 1)
        self.assertEqual(len(set(kev_ids)), 1)

        # HTTP client is reused across calls rather than recreated on every request
        nvd = get_nvd_client()
        http_a = nvd._get_http_client()
        http_b = nvd._get_http_client()
        self.assertIs(http_a, http_b)
        self.assertFalse(http_a.is_closed)

        reset_all_threat_intel_clients()
        self.assertTrue(http_a.is_closed)
        self.assertNotEqual(id(get_nvd_client()), nvd_ids[0])

    def test_02_client_override_isolation_and_cross_route_cache_consistency(self):
        tmp_dir = tempfile.mkdtemp(prefix="fm12_override_")
        try:
            epss_path = os.path.join(tmp_dir, "epss.json")
            kev_path = os.path.join(tmp_dir, "kev.json")
            with open(kev_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "title": "CISA KEV",
                        "catalogVersion": "2026.12.19",
                        "dateReleased": "2026-12-19",
                        "count": 1,
                        "vulnerabilities": [
                            {
                                "cveID": "CVE-2025-4001",
                                "vendorProject": "Acme",
                                "product": "Gateway",
                                "vulnerabilityName": "Acme Gateway RCE",
                                "dateAdded": "2026-12-18",
                                "dueDate": "2027-01-01",
                                "knownRansomwareCampaignUse": "Known",
                            }
                        ],
                    },
                    f,
                )

            iso_nvd = NVDClient(api_key="k", min_interval_seconds=0.0, max_retries=0)
            iso_epss = EPSSClient(cache_path=epss_path, max_retries=0)
            iso_kev = KEVClient(catalog_path=kev_path)
            override_nvd_client(iso_nvd)
            override_epss_client(iso_epss)
            override_kev_client(iso_kev)

            hdrs, _ = create_authenticated_headers(self.client, org_name="FM12 Isolation Org", role="ADMIN")

            nvd_payload = {
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2025-4001",
                            "descriptions": [{"lang": "en", "value": "Acme Gateway remote code execution vulnerability."}],
                            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
                            "configurations": [],
                        }
                    }
                ],
            }
            epss_payload = {"data": [{"cve": "CVE-2025-4001", "epss": "0.73", "percentile": "0.97", "date": "2026-12-19"}]}

            def _route_get(url, **kwargs):
                if "nvd" in url:
                    return _FakeResponse(200, nvd_payload)
                return _FakeResponse(200, epss_payload)

            with patch.object(iso_nvd._get_http_client(), "get", side_effect=_route_get), patch.object(
                iso_epss._get_http_client(), "get", side_effect=_route_get
            ):
                cve_res = self.client.get("/api/v1/cve/CVE-2025-4001", headers=hdrs)
            self.assertEqual(cve_res.status_code, 200, cve_res.text)
            self.assertEqual(cve_res.json()["operational_enrichment"]["epss"]["epss_score"], 0.73)
            self.assertTrue(cve_res.json()["operational_enrichment"]["cisa_kev"]["is_kev"])

            # Sibling route (/threat-intelligence, /analyze) immediately shares the exact cached EPSS & KEV state
            ti_res = self.client.get("/api/v1/threat-intelligence/CVE-2025-4001", headers=hdrs)
            self.assertEqual(ti_res.status_code, 200)
            self.assertEqual(ti_res.json()["epss"]["status"], "CACHED")
            self.assertEqual(ti_res.json()["epss"]["epss_score"], 0.73)

            an_res = self.client.post(
                "/api/v1/analyze",
                headers=hdrs,
                json={"cve_id": "CVE-2025-4001", "description": "Acme Gateway remote code execution vulnerability."},
            )
            self.assertEqual(an_res.status_code, 200)
            self.assertEqual(an_res.json()["exploitation_signals"]["epss_score"], 0.73)
            self.assertTrue(an_res.json()["exploitation_signals"]["cisa_kev"]["is_kev"])
        finally:
            reset_all_threat_intel_clients()
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_03_concurrent_epss_and_kev_atomic_writes_never_corrupt_or_drop_keys(self):
        tmp_dir = tempfile.mkdtemp(prefix="fm12_atomic_")
        try:
            epss_path = os.path.join(tmp_dir, "epss_cache.json")
            kev_path = os.path.join(tmp_dir, "cisa_kev.json")

            def _mock_http_get(self_client, url, **kwargs):
                if "cve=" in url:
                    cve_id = url.split("cve=")[-1].split("&")[0]
                    return _FakeResponse(200, {"data": [{"cve": cve_id, "epss": "0.55", "percentile": "0.88", "date": "2026-12-19"}]})
                return _FakeResponse(
                    200,
                    {
                        "title": "CISA KEV",
                        "catalogVersion": "2026.12.19",
                        "dateReleased": "2026-12-19",
                        "count": 1,
                        "vulnerabilities": [{"cveID": "CVE-2026-1001", "vendorProject": "V", "product": "P"}],
                    },
                )

            barrier = threading.Barrier(8)
            errors = []

            def _epss_writer(idx: int):
                try:
                    # Deliberately create independent EPSSClient instances targeting the same cache_path
                    client = EPSSClient(cache_path=epss_path, max_retries=0)
                    barrier.wait()
                    res = client.get_epss(f"CVE-2026-{2000 + idx}")
                    assert res["status"] == "SUCCESS"
                    client.close()
                except Exception as exc:
                    errors.append(exc)

            with patch("httpx.Client.get", new=_mock_http_get):
                threads = [threading.Thread(target=_epss_writer, args=(i,)) for i in range(8)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=15.0)

            self.assertEqual(errors, [], f"Concurrent EPSS write errors: {errors}")
            with open(epss_path, "r", encoding="utf-8") as f:
                final_cache = json.load(f)
            for i in range(8):
                self.assertIn(f"CVE-2026-{2000 + i}", final_cache)

            # Concurrent KEV sync & lookup workers leave valid JSON and no temp files
            kev_barrier = threading.Barrier(6)
            kev_errors = []
            shared_kev = KEVClient(catalog_path=kev_path, max_retries=0)

            def _kev_worker(idx: int):
                try:
                    kev_barrier.wait()
                    if idx % 2 == 0:
                        ok = shared_kev.sync_catalog(force=True)
                        assert ok
                    else:
                        lk = shared_kev.lookup("CVE-2026-1001")
                        assert isinstance(lk["is_kev"], bool)
                except Exception as exc:
                    kev_errors.append(exc)

            with patch("httpx.Client.get", new=_mock_http_get):
                kthreads = [threading.Thread(target=_kev_worker, args=(i,)) for i in range(6)]
                for t in kthreads:
                    t.start()
                for t in kthreads:
                    t.join(timeout=15.0)
            shared_kev.close()

            self.assertEqual(kev_errors, [], f"Concurrent KEV errors: {kev_errors}")
            self.assertEqual([f for f in os.listdir(tmp_dir) if f.endswith(".tmp")], [])
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_04_atomic_replace_failure_cleans_temp_files_and_preserves_cache(self):
        tmp_dir = tempfile.mkdtemp(prefix="fm12_fail_")
        try:
            epss_path = os.path.join(tmp_dir, "epss_cache.json")
            orig_data = {"CVE-2024-0001": {"cached_timestamp": time.time(), "data": {"cve_id": "CVE-2024-0001", "epss_score": 0.12}}}
            with open(epss_path, "w", encoding="utf-8") as f:
                json.dump(orig_data, f)

            epss = EPSSClient(cache_path=epss_path, max_retries=0)
            with patch("httpx.Client.get", return_value=_FakeResponse(200, {"data": [{"cve": "CVE-2024-9999", "epss": "0.91", "percentile": "0.99", "date": "2026-12-19"}]})), patch(
                "src.threat_intelligence._io_utils.os.replace",
                side_effect=PermissionError("Simulated atomic replace failure"),
            ):
                live = epss.get_epss("CVE-2024-9999")
            epss.close()

            self.assertEqual(live["epss_score"], 0.91)
            with open(epss_path, "r", encoding="utf-8") as f:
                preserved = json.load(f)
            self.assertEqual(list(preserved.keys()), ["CVE-2024-0001"])
            self.assertEqual([fn for fn in os.listdir(tmp_dir) if fn.endswith(".tmp")], [])

            kev_path = os.path.join(tmp_dir, "cisa_kev.json")
            orig_kev = {"title": "Orig KEV", "dateReleased": "2026-12-18", "vulnerabilities": [{"cveID": "CVE-2024-0001"}]}
            with open(kev_path, "w", encoding="utf-8") as f:
                json.dump(orig_kev, f)

            kev = KEVClient(catalog_path=kev_path, max_retries=0)
            with patch("httpx.Client.get", return_value=_FakeResponse(200, {"vulnerabilities": [{"cveID": "CVE-2025-NEW"}]})), patch(
                "src.threat_intelligence._io_utils.os.replace",
                side_effect=PermissionError("Simulated atomic replace failure"),
            ):
                kev.sync_catalog(force=True)
            kev.close()

            with open(kev_path, "r", encoding="utf-8") as f:
                self.assertEqual(json.load(f), orig_kev)
            self.assertEqual([fn for fn in os.listdir(tmp_dir) if fn.endswith(".tmp")], [])
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_05_nvd_rate_limit_synchronization_and_api_key_tiers(self):
        # 1. Preserve API-key (0.65s) vs no-API-key (6.0s) default delays
        with patch.dict(os.environ, {"NVD_API_KEY": ""}, clear=False):
            no_key = NVDClient(api_key="")
            with_key = NVDClient(api_key="my-nvd-key")
        self.assertEqual(no_key.min_interval_seconds, 6.0)
        self.assertEqual(with_key.min_interval_seconds, 0.65)
        no_key.close()
        with_key.close()

        # 2. Simultaneous requests across separate NVDClient instances share synchronized rate limit
        reset_nvd_rate_limit_state()
        call_times = []
        tlock = threading.Lock()
        barrier = threading.Barrier(4)

        def _timed_get(self_client, url, **kwargs):
            with tlock:
                call_times.append(time.monotonic())
            return _FakeResponse(200, {"totalResults": 0, "vulnerabilities": []})

        def _worker(idx: int):
            c = NVDClient(api_key="", min_interval_seconds=0.12, max_retries=0)
            barrier.wait()
            c.get_cve(f"CVE-2025-700{idx}")
            c.close()

        with patch("httpx.Client.get", new=_timed_get):
            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15.0)

        call_times.sort()
        self.assertEqual(len(call_times), 4)
        gaps = [call_times[i] - call_times[i - 1] for i in range(1, len(call_times))]
        self.assertTrue(all(g >= 0.09 for g in gaps), f"Concurrent NVD requests bypassed rate limit delay: gaps={gaps}")

    def test_06_async_event_loop_not_blocked_by_slow_nvd_and_retries(self):
        hdrs, _ = create_authenticated_headers(self.client, org_name="FM12 Async NonBlock", role="ADMIN")
        iso_nvd = NVDClient(api_key="k", min_interval_seconds=0.0, max_retries=1, backoff_base_seconds=0.05)
        iso_epss = EPSSClient(max_retries=1, backoff_base_seconds=0.02)
        override_nvd_client(iso_nvd)
        override_epss_client(iso_epss)

        attempt_counter = {"nvd": 0}

        def _slow_flaky_get(url, **kwargs):
            if "nvd" in url:
                attempt_counter["nvd"] += 1
                time.sleep(0.60)  # Blocking sleep executed in threadpool, never event loop
                if attempt_counter["nvd"] == 1:
                    return _FakeResponse(503, {})
                return _FakeResponse(
                    200,
                    {
                        "totalResults": 1,
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": "CVE-2025-8801",
                                    "descriptions": [{"lang": "en", "value": "Slow retry recovery test flaw."}],
                                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
                                    "weaknesses": [],
                                    "configurations": [],
                                }
                            }
                        ],
                    },
                )
            return _FakeResponse(200, {"data": [{"cve": "CVE-2025-8801", "epss": "0.33", "percentile": "0.70", "date": "2026-12-19"}]})

        async def _probe_non_blocking():
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as aclient:
                # Warm up ML pipeline singleton before timing concurrent event-loop responsiveness
                warm = await aclient.get("/api/v1/health")
                self.assertEqual(warm.status_code, 200)

                slow_task = asyncio.create_task(aclient.get("/api/v1/cve/CVE-2025-8801", headers=hdrs))
                await asyncio.sleep(0.05)
                t0 = time.monotonic()
                health_res = await aclient.get("/api/v1/health")
                health_elapsed = time.monotonic() - t0
                cve_res = await slow_task
                return health_res, health_elapsed, cve_res

        with patch.object(iso_nvd._get_http_client(), "get", side_effect=_slow_flaky_get), patch.object(
            iso_epss._get_http_client(), "get", side_effect=_slow_flaky_get
        ):
            health_res, health_elapsed, cve_res = asyncio.run(_probe_non_blocking())

        self.assertEqual(health_res.status_code, 200)
        self.assertLess(health_elapsed, 0.25, f"Event loop blocked by /cve request: health took {health_elapsed:.3f}s")
        self.assertEqual(cve_res.status_code, 200)
        self.assertEqual(cve_res.json()["nvd_source"]["availability_status"], "FETCHED")
        self.assertEqual(attempt_counter["nvd"], 2)


if __name__ == "__main__":
    unittest.main()
