import json
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.db.models import VulnerabilityRecord
from backend.app.main import app
from src.ingestion.correlation import (
    extract_cpe_ranges_from_vuln,
    match_sbom_component_to_vulnerabilities,
)
from src.threat_intelligence.kev_client import KEVClient
from src.threat_intelligence.nvd_client import (
    NVDClient,
    override_nvd_client,
    reset_nvd_client,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class _MockResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def _wrap_cve_payload(cve_id: str, configurations: list, description: str = "Test multi-CPE vulnerability.") -> dict:
    return {
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "published": "2026-01-15T00:00:00.000",
                    "lastModified": "2026-02-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": description}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"type": "Primary", "cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}
                        ]
                    },
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79"}]}],
                    "configurations": configurations,
                }
            }
        ],
    }


class TestFM13NVDCPEAndSeedCache(unittest.TestCase):
    def setUp(self):
        reset_nvd_client()
        self.test_db = IsolatedTestDatabase(seed_demo_data=False)

    def tearDown(self):
        reset_nvd_client()
        self.test_db.close()

    def test_01_more_than_50_cpes_and_bounded_ceiling(self):
        """CVEs with >50 CPEs must retain all entries beyond index 50, while bounding pathological sizes."""
        matches = [
            {
                "vulnerable": True,
                "criteria": f"cpe:2.3:a:vendor{i // 10}:pkg_{i:03d}:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "1.0.0",
                "versionEndExcluding": "1.5.0",
            }
            for i in range(85)
        ]
        payload = _wrap_cve_payload(
            "CVE-2026-13001",
            [{"nodes": [{"operator": "OR", "cpeMatch": matches}]}],
        )

        db = self.test_db.SessionLocal()
        client = NVDClient(api_key="k", min_interval_seconds=0.0, max_retries=0)
        try:
            with patch("httpx.Client.get", return_value=_MockResponse(200, payload)):
                live = client.get_cve("CVE-2026-13001", db=db)

            self.assertEqual(live["availability_status"], "FETCHED")
            self.assertEqual(len(live["affected_cpes"]), 85)
            self.assertEqual(len(live["cpe_version_ranges"]), 85)
            self.assertEqual(live["cpe_total_count"], 85)
            self.assertFalse(live["cpe_truncated"])
            self.assertIn("cpe:2.3:a:vendor8:pkg_084:*:*:*:*:*:*:*:*", live["affected_cpes"])

            # Verify cached DB read retains all 85 entries too
            cached = client.get_cve("CVE-2026-13001", db=db)
            self.assertEqual(cached["availability_status"], "CACHED")
            self.assertEqual(len(cached["affected_cpes"]), 85)
            self.assertEqual(len(cached["cpe_version_ranges"]), 85)
            self.assertEqual(cached["cpe_total_count"], 85)
            self.assertFalse(cached["cpe_truncated"])

            # Verify SBOM correlation matches a component at index 84 (past the old [:50] limit)
            kev = KEVClient(catalog_path=self.test_db.db_path + ".missing_kev.json")
            try:
                corr = match_sbom_component_to_vulnerabilities(
                    db,
                    {
                        "name": "pkg_084",
                        "vendor": "vendor8",
                        "version": "1.2.0",
                        "purl": "pkg:pypi/pkg_084@1.2.0",
                    },
                    kev,
                )
                matched_ids = [m["cve_id"] for m in corr["matched_cves"]]
                self.assertIn("CVE-2026-13001", matched_ids)
            finally:
                kev.close()

            # Verify bounded ceiling triggers cpe_truncated cleanly on massive lists
            bounded_client = NVDClient(api_key="k", min_interval_seconds=0.0, max_cpe_entries=60)
            try:
                bounded_parsed = NVDClient._parse_nvd_cve_item(
                    payload["vulnerabilities"][0],
                    max_cpe_entries=bounded_client.max_cpe_entries,
                )
                self.assertEqual(len(bounded_parsed["affected_cpes"]), 60)
                self.assertEqual(bounded_parsed["cpe_total_count"], 85)
                self.assertTrue(bounded_parsed["cpe_truncated"])
            finally:
                bounded_client.close()
        finally:
            client.close()
            db.close()

    def test_02_multiple_vendors_and_products_preserved(self):
        """Multiple vendors and products across CPE matches must all be preserved alongside primary scalars."""
        payload = _wrap_cve_payload(
            "CVE-2026-13002",
            [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.4.60"},
                                {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.25.4"},
                                {"vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionEndExcluding": "3.2.1"},
                            ]
                        }
                    ]
                }
            ],
        )
        db = self.test_db.SessionLocal()
        client = NVDClient(api_key="k", min_interval_seconds=0.0, max_retries=0)
        try:
            with patch("httpx.Client.get", return_value=_MockResponse(200, payload)):
                res = client.get_cve("CVE-2026-13002", db=db)

            self.assertEqual(res["cpe_vendor"], "apache")
            self.assertEqual(res["cpe_product"], "http_server")
            self.assertEqual(res["affected_vendors"], ["apache", "f5", "openssl"])
            self.assertEqual(res["affected_products"], ["http_server", "nginx", "openssl"])

            cached = client.get_cve("CVE-2026-13002", db=db)
            self.assertEqual(cached["affected_vendors"], ["apache", "f5", "openssl"])
            self.assertEqual(cached["affected_products"], ["http_server", "nginx", "openssl"])
        finally:
            client.close()
            db.close()

    def test_03_nested_configurations_and_negation(self):
        """Nested nodes/children must be traversed recursively, respecting negate=True."""
        payload = _wrap_cve_payload(
            "CVE-2026-13003",
            [
                {
                    "operator": "AND",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:topvendor:topapp:1.0:*:*:*:*:*:*:*"}
                            ],
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {"vulnerable": True, "criteria": "cpe:2.3:a:nestedvendor:nestedlib:2.1:*:*:*:*:*:*:*"}
                                    ],
                                    "children": [
                                        {
                                            "negate": True,
                                            "cpeMatch": [
                                                {"vulnerable": True, "criteria": "cpe:2.3:a:excluded:negated_pkg:9.0:*:*:*:*:*:*:*"}
                                            ],
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ],
        )
        parsed = NVDClient._parse_nvd_cve_item(payload["vulnerabilities"][0])
        self.assertIn("cpe:2.3:a:topvendor:topapp:1.0:*:*:*:*:*:*:*", parsed["affected_cpes"])
        self.assertIn("cpe:2.3:a:nestedvendor:nestedlib:2.1:*:*:*:*:*:*:*", parsed["affected_cpes"])
        self.assertNotIn("cpe:2.3:a:excluded:negated_pkg:9.0:*:*:*:*:*:*:*", parsed["affected_cpes"])
        self.assertIn("cpe:2.3:a:excluded:negated_pkg:9.0:*:*:*:*:*:*:*", parsed["non_vulnerable_cpes"])

    def test_04_inclusive_and_exclusive_version_boundaries(self):
        """Multiple versionStartIncluding/Excluding and versionEndIncluding/Excluding bounds must remain distinct."""
        payload = _wrap_cve_payload(
            "CVE-2026-13004",
            [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:urllib3:urllib3:*:*:*:*:*:*:*:*",
                                    "versionStartIncluding": "1.25.0",
                                    "versionEndExcluding": "1.26.18",
                                },
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:urllib3:urllib3:*:*:*:*:*:*:*:*",
                                    "versionStartExcluding": "2.0.0",
                                    "versionEndIncluding": "2.0.6",
                                },
                            ]
                        }
                    ]
                }
            ],
        )
        parsed = NVDClient._parse_nvd_cve_item(payload["vulnerabilities"][0])
        self.assertEqual(len(parsed["affected_cpes"]), 1)
        self.assertEqual(len(parsed["cpe_version_ranges"]), 2)
        first, second = parsed["cpe_version_ranges"]
        self.assertEqual(first["versionStartIncluding"], "1.25.0")
        self.assertEqual(first["versionEndExcluding"], "1.26.18")
        self.assertEqual(second["versionStartExcluding"], "2.0.0")
        self.assertEqual(second["versionEndIncluding"], "2.0.6")

    def test_05_vulnerable_false_criteria_preserved_separately_and_never_correlated(self):
        """vulnerable=false entries must be separated from affected CPEs and never produce SBOM findings."""
        payload = _wrap_cve_payload(
            "CVE-2026-13005",
            [
                {
                    "operator": "AND",
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:acme:connector:*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "3.0.0",
                                },
                                {
                                    "vulnerable": False,
                                    "criteria": "cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*",
                                },
                            ]
                        }
                    ],
                }
            ],
        )
        db = self.test_db.SessionLocal()
        client = NVDClient(api_key="k", min_interval_seconds=0.0, max_retries=0)
        try:
            with patch("httpx.Client.get", return_value=_MockResponse(200, payload)):
                res = client.get_cve("CVE-2026-13005", db=db)

            self.assertEqual(res["affected_cpes"], ["cpe:2.3:a:acme:connector:*:*:*:*:*:*:*:*"])
            self.assertEqual(res["affected_vendors"], ["acme"])
            self.assertEqual(res["affected_products"], ["connector"])
            self.assertEqual(res["non_vulnerable_cpes"], ["cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*"])
            self.assertEqual(len(res["non_vulnerable_cpe_ranges"]), 1)
            self.assertFalse(res["non_vulnerable_cpe_ranges"][0]["vulnerable"])

            # Verify DB persistence & correlation exclude non-vulnerable platform CPE
            vuln_row = db.query(VulnerabilityRecord).filter_by(cve_id="CVE-2026-13005").first()
            cpes, ranges = extract_cpe_ranges_from_vuln(vuln_row)
            self.assertEqual(len(cpes), 1)
            self.assertTrue(all(r.get("vulnerable", True) for r in ranges))

            kev = KEVClient(catalog_path=self.test_db.db_path + ".missing_kev.json")
            try:
                non_vuln_comp = match_sbom_component_to_vulnerabilities(
                    db,
                    {
                        "name": "windows_11",
                        "vendor": "microsoft",
                        "version": "23H2",
                        "cpe": "cpe:2.3:o:microsoft:windows_11:23H2:*:*:*:*:*:*:*",
                    },
                    kev,
                )
                self.assertEqual(non_vuln_comp["matched_cves"], [])
            finally:
                kev.close()
        finally:
            client.close()
            db.close()

    def test_06_wildcard_vendor_and_product_handling(self):
        """Wildcard * and - attributes must not poison scalar vendor/product or block later non-wildcard matches."""
        payload = _wrap_cve_payload(
            "CVE-2026-13006",
            [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:*:*:1.0:*:*:*:*:*:*:*"},
                                {"vulnerable": True, "criteria": "cpe:2.3:a:onlyvendor:*:1.0:*:*:*:*:*:*:*"},
                                {"vulnerable": True, "criteria": "cpe:2.3:a:-:foundproduct:2.0:*:*:*:*:*:*:*"},
                            ]
                        }
                    ]
                }
            ],
        )
        parsed = NVDClient._parse_nvd_cve_item(payload["vulnerabilities"][0])
        self.assertEqual(parsed["cpe_vendor"], "onlyvendor")
        self.assertEqual(parsed["cpe_product"], "foundproduct")
        self.assertEqual(parsed["affected_vendors"], ["onlyvendor"])
        self.assertEqual(parsed["affected_products"], ["foundproduct"])
        self.assertIsNone(parsed["cpe_version_ranges"][0]["vendor"])
        self.assertIsNone(parsed["cpe_version_ranges"][0]["product"])

    def test_07_missing_and_malformed_cpe_data(self):
        """Missing or malformed configurations/criteria must not raise errors."""
        malformed_payload = _wrap_cve_payload(
            "CVE-2026-13007",
            [
                "not-a-dict",
                {
                    "nodes": [
                        "invalid-node",
                        {
                            "cpeMatch": [
                                None,
                                {"vulnerable": True, "criteria": ""},
                                {"vulnerable": True, "criteria": "not-a-cpe-string"},
                                {"vulnerable": True, "criteria": "cpe:2.3:a:short"},
                                {"vulnerable": True, "criteria": "cpe:2.3:a:valid_vendor:valid_pkg:1.0:*:*:*:*:*:*:*"},
                            ]
                        },
                    ]
                },
            ],
        )
        parsed = NVDClient._parse_nvd_cve_item(malformed_payload["vulnerabilities"][0])
        self.assertEqual(parsed["cpe_vendor"], "valid_vendor")
        self.assertEqual(parsed["cpe_product"], "valid_pkg")
        self.assertEqual(
            parsed["affected_cpes"],
            ["cpe:2.3:a:valid_vendor:valid_pkg:1.0:*:*:*:*:*:*:*"],
        )

        # Missing configurations altogether
        no_cfg = _wrap_cve_payload("CVE-2026-13008", [])
        no_cfg["vulnerabilities"][0]["cve"].pop("configurations", None)
        parsed_empty = NVDClient._parse_nvd_cve_item(no_cfg["vulnerabilities"][0])
        self.assertEqual(parsed_empty["affected_cpes"], [])
        self.assertEqual(parsed_empty["cpe_vendor"], "unknown")
        self.assertEqual(parsed_empty["cpe_product"], "unknown")

    def test_08_and_09_seed_cache_no_expiry_and_repeated_requests_and_cooldown(self):
        """
        Fresh SEED records without expiry serve directly from DB with 0 network retries;
        expired SEED records retry at most once within cooldown when upstream fails.
        """
        db = self.test_db.SessionLocal()
        now_ts = time.time()
        try:
            db.add(
                VulnerabilityRecord(
                    cve_id="CVE-2024-3094",
                    description="Seeded XZ Utils backdoor.",
                    vendor="tukaani",
                    product="xz",
                    cvss_score=10.0,
                    cvss_severity="CRITICAL",
                    cwe_id="CWE-506",
                    source="SEED",
                    status="FETCHED",
                    last_updated_at=now_ts,
                    cache_expires_at=None,
                )
            )
            db.add(
                VulnerabilityRecord(
                    cve_id="CVE-2021-44228",
                    description="Expired Seed Log4j2.",
                    vendor="apache",
                    product="log4j2",
                    cvss_score=10.0,
                    cvss_severity="CRITICAL",
                    cwe_id="CWE-502",
                    source="SEED",
                    status="FETCHED",
                    last_updated_at=now_ts - (48 * 3600.0),
                    cache_expires_at=None,
                    created_at=now_ts - (48 * 3600.0),
                )
            )
            db.commit()

            client = NVDClient(
                api_key="k",
                min_interval_seconds=0.0,
                seed_ttl_hours=24.0,
                refresh_cooldown_seconds=300.0,
                max_retries=0,
            )
            try:
                # 1. Repeated calls against fresh SEED record -> ZERO network calls
                with patch("httpx.Client.get", side_effect=RuntimeError("should not be called")) as mock_get:
                    r1 = client.get_cve("CVE-2024-3094", db=db)
                    r2 = client.get_cve("CVE-2024-3094", db=db)
                self.assertEqual(mock_get.call_count, 0)
                for res in (r1, r2):
                    self.assertEqual(res["availability_status"], "CACHED_SEED")
                    self.assertEqual(res["source"], "SEED")
                    self.assertEqual(res["cache_origin"], "SEED")
                    self.assertEqual(res["freshness_status"], "SEED_WITHIN_TTL")
                    self.assertFalse(res["is_live_data"])
                    self.assertFalse(res["is_stale"])

                # 2. Repeated calls against expired SEED record while offline -> only 1 HTTP attempt due to cooldown
                with patch("httpx.Client.get", return_value=_MockResponse(503, {})) as mock_fail:
                    e1 = client.get_cve("CVE-2021-44228", db=db)
                    e2 = client.get_cve("CVE-2021-44228", db=db)
                    e3 = client.get_cve("CVE-2021-44228", db=db)
                self.assertEqual(mock_fail.call_count, 1)
                self.assertEqual(e1["availability_status"], "CACHED_SEED")
                self.assertEqual(e1["source"], "SEED")
                self.assertEqual(e1["cache_origin"], "SEED")
                self.assertEqual(e1["freshness_status"], "SEED_REFRESH_FAILED")
                self.assertEqual(e1["refresh_error"], "HTTP_503")
                self.assertTrue(e1["is_stale"])
                self.assertEqual(e2["freshness_status"], "SEED_EXPIRED")
                self.assertEqual(e3["availability_status"], "CACHED_SEED")
                self.assertIn("refresh_deferred_until", e2)
            finally:
                client.close()
        finally:
            db.close()

    def test_10_successful_and_failed_seed_refresh_preserves_valid_data(self):
        """Failed refresh must preserve existing seed data; successful force_refresh upgrades provenance & expiry."""
        db = self.test_db.SessionLocal()
        now_ts = time.time()
        try:
            db.add(
                VulnerabilityRecord(
                    cve_id="CVE-2024-21626",
                    description="Valid initial seed description.",
                    vendor="opencontainers",
                    product="runc",
                    cvss_score=8.6,
                    cvss_severity="HIGH",
                    cwe_id="CWE-403",
                    source="SEED",
                    status="FETCHED",
                    last_updated_at=now_ts,
                    cache_expires_at=None,
                )
            )
            db.commit()

            client = NVDClient(api_key="k", min_interval_seconds=0.0, max_retries=0)
            try:
                # Failed force_refresh must keep seed record completely intact
                with patch("httpx.Client.get", side_effect=RuntimeError("timeout")):
                    fail_res = client.get_cve("CVE-2024-21626", db=db, force_refresh=True)
                self.assertEqual(fail_res["availability_status"], "CACHED_SEED")
                self.assertEqual(fail_res["source"], "SEED")
                self.assertEqual(fail_res["cache_origin"], "SEED")
                self.assertEqual(fail_res["description"], "Valid initial seed description.")
                self.assertTrue(fail_res["is_stale"])

                row_after_fail = db.query(VulnerabilityRecord).filter_by(cve_id="CVE-2024-21626").first()
                self.assertEqual(row_after_fail.source, "SEED")
                self.assertIsNone(row_after_fail.cache_expires_at)
                self.assertEqual(row_after_fail.description, "Valid initial seed description.")

                # Successful force_refresh upgrades to NVD_API_2.0 with explicit expiry
                live_payload = _wrap_cve_payload(
                    "CVE-2024-21626",
                    [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:linuxfoundation:runc:*:*:*:*:*:*:*:*",
                                            "versionEndExcluding": "1.1.12",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                    description="Updated NVD API 2.0 description.",
                )
                with patch("httpx.Client.get", return_value=_MockResponse(200, live_payload)):
                    ok_res = client.get_cve("CVE-2024-21626", db=db, force_refresh=True)
                self.assertEqual(ok_res["availability_status"], "FETCHED")
                self.assertEqual(ok_res["source"], "NVD_API_2.0")
                self.assertTrue(ok_res["is_live_data"])
                self.assertFalse(ok_res["is_stale"])
                self.assertIsNotNone(ok_res["cache_expires_at"])

                row_after_ok = db.query(VulnerabilityRecord).filter_by(cve_id="CVE-2024-21626").first()
                self.assertEqual(row_after_ok.source, "NVD_API_2.0")
                self.assertIsNotNone(row_after_ok.cache_expires_at)
                self.assertEqual(row_after_ok.description, "Updated NVD API 2.0 description.")
            finally:
                client.close()
        finally:
            db.close()

    def test_11_concurrent_cache_access_handles_parallel_insert_and_lookup(self):
        """Concurrent threads resolving an uncached CVE must not fail on DB insert races."""
        cpes = [
            {"vulnerable": True, "criteria": f"cpe:2.3:a:concurrent:pkg_{i}:1.0:*:*:*:*:*:*:*"}
            for i in range(65)
        ]
        payload = _wrap_cve_payload(
            "CVE-2026-13011",
            [{"nodes": [{"cpeMatch": cpes}]}],
        )
        client = NVDClient(api_key="k", min_interval_seconds=0.0, max_retries=0)
        barrier = threading.Barrier(6)

        def _worker(_idx: int):
            sess = self.test_db.SessionLocal()
            try:
                barrier.wait(timeout=5.0)
                return client.get_cve("CVE-2026-13011", db=sess)
            finally:
                sess.close()

        try:
            with patch("httpx.Client.get", return_value=_MockResponse(200, payload)):
                with ThreadPoolExecutor(max_workers=6) as pool:
                    results = list(pool.map(_worker, range(6)))

            self.assertEqual(len(results), 6)
            for res in results:
                self.assertEqual(len(res["affected_cpes"]), 65)
                self.assertIn(res["availability_status"], {"FETCHED", "CACHED"})

            verify_sess = self.test_db.SessionLocal()
            try:
                rows = verify_sess.query(VulnerabilityRecord).filter_by(cve_id="CVE-2026-13011").all()
                self.assertEqual(len(rows), 1)
                cpes_loaded, _ = extract_cpe_ranges_from_vuln(rows[0])
                self.assertEqual(len(cpes_loaded), 65)
            finally:
                verify_sess.close()
        finally:
            client.close()

    def test_12_cve_api_endpoint_exposes_full_multi_vendor_cpes_and_seed_provenance(self):
        """GET /api/v1/cves/{cve_id} exposes full multi-vendor CPE lists and distinct provenance/freshness."""
        db = self.test_db.SessionLocal()
        try:
            db.add(
                VulnerabilityRecord(
                    cve_id="CVE-2026-13012",
                    description="Multi-vendor API route test CVE.",
                    vendor="alpha",
                    product="svc_a",
                    cvss_score=7.5,
                    cvss_severity="HIGH",
                    cwe_id="CWE-20",
                    affected_cpes_json=json.dumps(
                        {
                            "cpes": [
                                f"cpe:2.3:a:{'alpha' if i % 2 == 0 else 'beta'}:svc_{i}:*:*:*:*:*:*:*:*"
                                for i in range(60)
                            ],
                            "ranges": [],
                            "vendors": ["alpha", "beta"],
                            "products": [f"svc_{i}" for i in range(60)],
                            "non_vulnerable_cpes": ["cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*"],
                            "non_vulnerable_ranges": [],
                            "cpe_total_count": 60,
                            "cpe_truncated": False,
                        }
                    ),
                    source="SEED",
                    status="FETCHED",
                    last_updated_at=time.time(),
                    cache_expires_at=None,
                )
            )
            db.commit()
        finally:
            db.close()

        client_nvd = NVDClient(api_key="k", min_interval_seconds=0.0, max_retries=0)
        override_nvd_client(client_nvd)
        try:
            with TestClient(app) as http_client:
                headers, _ = create_authenticated_headers(http_client)
                with (
                    patch.object(
                        client_nvd,
                        "_request_with_retry",
                        side_effect=RuntimeError("NVD network should not be called for fresh seed"),
                    ),
                    patch(
                        "src.threat_intelligence.epss_client.EPSSClient.get_score",
                        return_value={"cve_id": "CVE-2026-13012", "epss_score": None, "status": "UNAVAILABLE"},
                    ),
                ):
                    resp = http_client.get("/api/v1/cves/CVE-2026-13012", headers=headers)
                self.assertEqual(resp.status_code, 200)
                body = resp.json()
                self.assertEqual(len(body["affected_cpes"]), 60)
                self.assertEqual(body["affected_vendors"], ["alpha", "beta"])
                self.assertEqual(len(body["affected_products"]), 60)
                self.assertEqual(
                    body["non_vulnerable_cpes"],
                    ["cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*"],
                )
                self.assertEqual(body["cpe_total_count"], 60)
                self.assertFalse(body["cpe_truncated"])
                self.assertEqual(body["nvd_source"]["source"], "SEED")
                self.assertEqual(body["nvd_source"]["cache_origin"], "SEED")
                self.assertEqual(body["nvd_source"]["availability_status"], "CACHED_SEED")
                self.assertEqual(body["nvd_source"]["freshness_status"], "SEED_WITHIN_TTL")
                self.assertFalse(body["nvd_source"]["is_stale"])
        finally:
            client_nvd.close()


if __name__ == "__main__":
    unittest.main()
