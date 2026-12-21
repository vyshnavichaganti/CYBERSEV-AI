import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.db.models import (
    AssetRecord,
    FindingRecord,
    ThreatIntelRecord,
    VulnerabilityAssetMapping,
    VulnerabilityRecord,
)
from backend.app.main import app
from backend.app.services.analytics_service import (
    get_overview_kpis,
    get_prioritization_analytics,
    get_threat_intelligence_analytics,
)
from src.asset_context.asset_model import AssetContext
from src.explainability.ranking_explainer import PrioritizationExplainer
from src.risk_engine.prioritization_engine import (
    PrioritizationEngine,
    determine_remediation_urgency,
    generate_delayed_remediation_impact,
)
from src.risk_engine.recommendations import RecommendationEngine
from src.risk_engine.risk_score import calculate_contextual_risk
from src.risk_engine.ssvc import determine_ssvc_priority
from src.threat_intelligence.epss_client import (
    EPSSClient,
    override_epss_client,
    reset_epss_client,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class _MockResponse:
    def __init__(self, status_code: int, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


class TestFM14EPSSMissingSemantics(unittest.TestCase):
    def setUp(self):
        reset_epss_client()
        self.tmpdir = tempfile.mkdtemp(prefix="cybersev_fm14_")
        self.cache_path = os.path.join(self.tmpdir, "epss_cache.json")

    def tearDown(self):
        reset_epss_client()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_01_and_02_valid_0_01_and_0_0_scores_preserved(self):
        """Genuine 0.01 and 0.0 scores must be preserved faithfully as AVAILABLE floats."""
        client = EPSSClient(cache_path=self.cache_path, max_retries=0)
        try:
            resp_001 = _MockResponse(
                200,
                {"data": [{"cve": "CVE-2026-14001", "epss": "0.01", "percentile": "0.50", "date": "2026-12-19"}]},
            )
            with patch("httpx.Client.get", return_value=resp_001):
                r1 = client.get_epss("CVE-2026-14001")
            self.assertEqual(r1["epss_score"], 0.01)
            self.assertTrue(r1["epss_available"])
            self.assertEqual(r1["availability_status"], "AVAILABLE")
            self.assertEqual(r1["status"], "SUCCESS")

            resp_00 = _MockResponse(
                200,
                {"data": [{"cve": "CVE-2026-14002", "epss": "0.0", "percentile": "0.0", "date": "2026-12-19"}]},
            )
            with patch("httpx.Client.get", return_value=resp_00):
                r2 = client.get_epss("CVE-2026-14002")
            self.assertEqual(r2["epss_score"], 0.0)
            self.assertIsNotNone(r2["epss_score"])
            self.assertTrue(r2["epss_available"])
            self.assertEqual(r2["availability_status"], "AVAILABLE")
            self.assertEqual(r2["epss_percentile"], 0.0)
        finally:
            client.close()

    def test_03_invalid_cve_input_returns_null_without_http(self):
        """Invalid CVE formats must fail fast as INVALID_INPUT with epss_score=None and 0 HTTP calls."""
        client = EPSSClient(cache_path=self.cache_path, max_retries=0)
        try:
            with patch("httpx.Client.get", side_effect=RuntimeError("should not call HTTP")) as mock_get:
                for bad in ("NOT-A-CVE", "", "   ", "CVE-25-1"):
                    res = client.get_epss(bad)
                    self.assertIsNone(res["epss_score"])
                    self.assertIsNone(res["epss_percentile"])
                    self.assertFalse(res["epss_available"])
                    self.assertEqual(res["availability_status"], "INVALID_INPUT")
                    self.assertEqual(res["status"], "INVALID_CVE_ID")
            self.assertEqual(mock_get.call_count, 0)
        finally:
            client.close()

    def test_04_batch_omitted_cve_classified_as_not_found_not_unavailable(self):
        """CVEs absent from a successful HTTP 200 batch response must be marked NOT_FOUND with null score."""
        client = EPSSClient(cache_path=self.cache_path, max_retries=0)
        try:
            batch_resp = _MockResponse(
                200,
                {
                    "data": [
                        {"cve": "CVE-2026-14010", "epss": "0.625", "percentile": "0.94", "date": "2026-12-19"}
                    ]
                },
            )
            with patch("httpx.Client.get", return_value=batch_resp):
                out = client.get_batch_epss(["CVE-2026-14010", "CVE-2026-14999", "BAD-ID"])

            found = out["CVE-2026-14010"]
            self.assertEqual(found["epss_score"], 0.625)
            self.assertTrue(found["epss_available"])
            self.assertEqual(found["availability_status"], "AVAILABLE")
            self.assertEqual(found["status"], "SUCCESS")

            omitted = out["CVE-2026-14999"]
            self.assertIsNone(omitted["epss_score"])
            self.assertIsNone(omitted["epss_percentile"])
            self.assertFalse(omitted["epss_available"])
            self.assertEqual(omitted["availability_status"], "NOT_FOUND")
            self.assertEqual(omitted["status"], "NOT_FOUND")
            self.assertEqual(omitted["source"], "FIRST_EPSS_NOT_FOUND")
            self.assertTrue(omitted["is_live_data"])

            invalid = out["BAD-ID"]
            self.assertIsNone(invalid["epss_score"])
            self.assertEqual(invalid["availability_status"], "INVALID_INPUT")
        finally:
            client.close()

    def test_05_and_06_unavailable_and_malformed_responses_return_null(self):
        """Service unavailability and malformed payloads must never inject 0.01."""
        client = EPSSClient(cache_path=self.cache_path, max_retries=0)
        try:
            with patch("httpx.Client.get", side_effect=TimeoutError("timeout")):
                unavail = client.get_epss("CVE-2026-14020")
            self.assertIsNone(unavail["epss_score"])
            self.assertFalse(unavail["epss_available"])
            self.assertEqual(unavail["availability_status"], "UNAVAILABLE")
            self.assertEqual(unavail["status"], "UNAVAILABLE")

            for bad_payload in (
                {"unexpected": []},
                {"data": "not-a-list"},
                {"data": [{"cve": "CVE-2026-14021", "epss": "not-a-float"}]},
                {"data": [{"cve": "CVE-2026-14021", "epss": "NaN"}]},
                {"data": [{"cve": "CVE-2026-14021", "epss": 1.75}]},
                {"data": [{"cve": "CVE-2026-14021"}]},
            ):
                with self.subTest(bad_payload=bad_payload):
                    with patch("httpx.Client.get", return_value=_MockResponse(200, bad_payload)):
                        res = client.get_epss("CVE-2026-14021")
                    self.assertIsNone(res["epss_score"])
                    self.assertFalse(res["epss_available"])
                    self.assertEqual(res["availability_status"], "UNAVAILABLE")
        finally:
            client.close()

    def test_07_and_08_expired_and_valid_cached_scores_during_failed_refresh(self):
        """Valid and expired cached EPSS scores are preserved as STALE_CACHE when live refresh fails."""
        with open(self.cache_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "CVE-2026-14030": {
                        "cached_timestamp": time.time() - (100 * 3600.0),
                        "data": {"cve_id": "CVE-2026-14030", "epss_score": 0.42, "epss_percentile": 0.88},
                    },
                    "CVE-2026-14031": {
                        "cached_timestamp": time.time() - 60.0,
                        "data": {"cve_id": "CVE-2026-14031", "epss_score": 0.91, "epss_percentile": 0.99},
                    },
                },
                f,
            )

        client = EPSSClient(cache_path=self.cache_path, cache_ttl_hours=72.0, max_retries=0)
        try:
            with patch("httpx.Client.get", return_value=_MockResponse(503, {})):
                expired_res = client.get_epss("CVE-2026-14030")
                forced_res = client.get_epss("CVE-2026-14031", force_refresh=True)

            self.assertEqual(expired_res["epss_score"], 0.42)
            self.assertTrue(expired_res["epss_available"])
            self.assertEqual(expired_res["availability_status"], "STALE_CACHE")
            self.assertEqual(expired_res["status"], "STALE_CACHE_FALLBACK")
            self.assertTrue(expired_res["is_stale"])

            self.assertEqual(forced_res["epss_score"], 0.91)
            self.assertTrue(forced_res["epss_available"])
            self.assertEqual(forced_res["availability_status"], "STALE_CACHE")
            self.assertTrue(forced_res["is_stale"])
        finally:
            client.close()

    def test_09_risk_engine_handles_missing_epss_explicitly(self):
        """Missing EPSS values must never be replaced by 0.01 in risk, SSVC, urgency, explainer, or recommendations."""
        ctx = AssetContext(
            asset_id="A-1",
            asset_name="Core API",
            asset_type="Server",
            environment="Production",
            criticality=0.80,
            internet_facing=True,
            contains_sensitive_data=True,
            business_criticality="High",
            patch_available=True,
        )

        # Without KEV: weights renormalized over Severity + Asset Impact; exploitation_component is None
        no_epss = calculate_contextual_risk("CRITICAL", epss_score=None, asset_context=ctx, is_kev=False)
        self.assertIsNone(no_epss["exploitation_component"])
        self.assertFalse(no_epss["epss_available"])
        self.assertEqual(no_epss["epss_handling"], "EXCLUDED_UNAVAILABLE_RENORMALIZED")
        self.assertEqual(no_epss["missing_signals"], ["EPSS"])
        self.assertEqual(no_epss["effective_weights"]["w_threat"], 0.0)

        # Compare explicitly with a real EPSS=0.01 score: they must remain distinguishable
        real_001 = calculate_contextual_risk("CRITICAL", epss_score=0.01, asset_context=ctx, is_kev=False)
        self.assertEqual(real_001["exploitation_component"], 0.01)
        self.assertTrue(real_001["epss_available"])
        self.assertNotEqual(no_epss["risk_score"], real_001["risk_score"])

        # With KEV and missing EPSS: KEV drives threat likelihood without fabricating EPSS
        kev_no_epss = calculate_contextual_risk("HIGH", epss_score=None, asset_context=ctx, is_kev=True)
        self.assertIsNone(kev_no_epss["exploitation_component"])
        self.assertFalse(kev_no_epss["epss_available"])
        self.assertEqual(kev_no_epss["epss_handling"], "KEV_CONFIRMED_NO_EPSS")
        self.assertEqual(kev_no_epss["threat_likelihood"], 1.0)

        ssvc = determine_ssvc_priority(no_epss["risk_score"], "CRITICAL", None, False, ctx.criticality)
        self.assertFalse(ssvc["epss_available"])

        urgency = determine_remediation_urgency(no_epss["risk_score"], "CRITICAL", None, False, ctx)
        self.assertIn(urgency["urgency"], {"Immediate", "Urgent", "High", "Medium", "Planned"})

        delayed = generate_delayed_remediation_impact("CVE-2026-14040", "CRITICAL", None, False, urgency["urgency"], ctx)
        self.assertTrue(any("unavailable" in pt.lower() for pt in delayed["exposure_factors"]))

        exp = PrioritizationExplainer().explain_priority(no_epss["risk_score"], "CRITICAL", None, False, ctx)
        self.assertTrue(any("Unavailable" in m["factor"] for m in exp["mitigating_factors"]))

        rec = RecommendationEngine.generate_recommendations("CVE-2026-14040", "CRITICAL", None, False, urgency["urgency"], asset_context=ctx)
        self.assertEqual(rec["threat_alert_level"], "STANDARD")

        engine = PrioritizationEngine()
        ranked = engine.rank_queue(
            [
                {"cve_id": "CVE-2026-14041", "predicted_severity": "MEDIUM", "epss_score": None, "is_kev": False, "asset": ctx},
                {"cve_id": "CVE-2026-14042", "predicted_severity": "MEDIUM", "epss_score": 0.0, "is_kev": False, "asset": ctx},
            ]
        )
        by_cve = {item["cve_id"]: item for item in ranked}
        self.assertIsNone(by_cve["CVE-2026-14041"]["epss_score"])
        self.assertFalse(by_cve["CVE-2026-14041"]["epss_available"])
        self.assertEqual(by_cve["CVE-2026-14042"]["epss_score"], 0.0)
        self.assertTrue(by_cve["CVE-2026-14042"]["epss_available"])

    def test_10_and_11_api_null_serialization_and_analytics_aggregation(self):
        """API routes serialize null EPSS cleanly and analytics exclude null EPSS from high-EPSS counts."""
        db_ctx = IsolatedTestDatabase(seed_demo_data=False)
        try:
            iso_epss = EPSSClient(cache_path=self.cache_path, max_retries=0)
            override_epss_client(iso_epss)

            with TestClient(app) as http_client:
                headers, user_info = create_authenticated_headers(http_client)
                target_org_id = user_info["org_id"]

                sess = db_ctx.SessionLocal()
                try:
                    now_ts = time.time()
                    sess.add(
                        VulnerabilityRecord(
                            cve_id="CVE-2026-14050",
                            description="Zero-day not yet scored by EPSS.",
                            vendor="acme",
                            product="gateway",
                            cvss_score=8.5,
                            cvss_severity="HIGH",
                            source="NVD_API_2.0",
                            status="FETCHED",
                            last_updated_at=now_ts,
                            cache_expires_at=now_ts + 3600.0,
                        )
                    )
                    sess.add(
                        AssetRecord(
                            asset_id="AST-FM14-1",
                            org_id=target_org_id,
                            asset_name="FM14 Gateway",
                            asset_type="Server",
                            environment="Production",
                            criticality=0.80,
                            status="ACTIVE",
                        )
                    )
                    sess.add(
                        VulnerabilityAssetMapping(
                            org_id=target_org_id,
                            cve_id="CVE-2026-14050",
                            asset_id="AST-FM14-1",
                        )
                    )
                    sess.add(
                        FindingRecord(
                            id="FND-FM14-NULL",
                            org_id=target_org_id,
                            asset_id="AST-FM14-1",
                            correlation_key=f"{target_org_id}::AST-FM14-1::CVE-2026-14050",
                            cve_id="CVE-2026-14050",
                            package_name="gateway",
                            scanner_source="TRIVY",
                            title="Missing EPSS Finding",
                            status="DISCOVERED",
                            contextual_risk_score=0.72,
                            contextual_risk_band="HIGH",
                            epss_score=None,
                            is_kev=False,
                            first_seen_at=now_ts,
                            last_seen_at=now_ts,
                            provenance_json=json.dumps({"nvd_status": "AVAILABLE", "epss_status": "NOT_FOUND"}),
                        )
                    )
                    sess.add(
                        FindingRecord(
                            id="FND-FM14-ZERO",
                            org_id=target_org_id,
                            asset_id="AST-FM14-1",
                            correlation_key=f"{target_org_id}::AST-FM14-1::CVE-2026-14051",
                            cve_id="CVE-2026-14051",
                            package_name="gateway",
                            scanner_source="TRIVY",
                            title="Zero EPSS Finding",
                            status="DISCOVERED",
                            contextual_risk_score=0.72,
                            contextual_risk_band="HIGH",
                            epss_score=0.0,
                            is_kev=False,
                            first_seen_at=now_ts,
                            last_seen_at=now_ts,
                            provenance_json=json.dumps({"nvd_status": "AVAILABLE", "epss_status": "CACHED"}),
                        )
                    )
                    sess.commit()
                finally:
                    sess.close()

                # 1. GET /threat-intelligence/{cve_id} when NOT_FOUND -> null score persisted & returned
                with patch.object(
                    EPSSClient,
                    "_request_with_retry",
                    return_value={"ok": True, "payload": {"data": []}},
                ):
                    ti_resp = http_client.get("/api/v1/threat-intelligence/CVE-2026-14050", headers=headers)
                self.assertEqual(ti_resp.status_code, 200)
                epss_body = ti_resp.json()["epss"]
                self.assertIsNone(epss_body["epss_score"])
                self.assertFalse(epss_body["epss_available"])
                self.assertEqual(epss_body["availability_status"], "NOT_FOUND")
                self.assertEqual(epss_body["status"], "NOT_FOUND")

                # Confirm DB ThreatIntelRecord persisted SQL NULL, not 0.01
                verify_sess = db_ctx.SessionLocal()
                try:
                    ti_row = verify_sess.query(ThreatIntelRecord).filter_by(cve_id="CVE-2026-14050").first()
                    self.assertIsNotNone(ti_row)
                    self.assertIsNone(ti_row.epss_score)
                    self.assertEqual(ti_row.status, "NOT_FOUND")
                finally:
                    verify_sess.close()

                # 2. POST /risk without epss_score -> null external_epss_score, explicit missing handling
                risk_resp = http_client.post(
                    "/api/v1/risk",
                    headers=headers,
                    json={"predicted_severity": "HIGH", "asset_criticality": 0.80},
                )
                self.assertEqual(risk_resp.status_code, 200)
                rb = risk_resp.json()
                self.assertIsNone(rb["external_epss_score"])
                self.assertFalse(rb["epss_available"])
                self.assertIsNone(rb["risk_components"]["exploitation_component"])
                self.assertEqual(rb["risk_components"]["epss_handling"], "EXCLUDED_UNAVAILABLE_RENORMALIZED")

                # 3. POST /analyze when EPSS unavailable -> null score in exploitation_signals
                with patch.object(
                    EPSSClient,
                    "_request_with_retry",
                    return_value={"ok": False, "reason": "API_ERROR: TimeoutError"},
                ):
                    an_resp = http_client.post(
                        "/api/v1/analyze",
                        headers=headers,
                        json={
                            "cve_id": "CVE-2026-14059",
                            "description": "Remote buffer overflow in network daemon parsing packets.",
                            "cpe_vendor": "acme",
                            "cpe_product": "daemon",
                        },
                    )
                self.assertEqual(an_resp.status_code, 200)
                an_body = an_resp.json()
                self.assertIsNone(an_body["exploitation_signals"]["epss_score"])
                self.assertFalse(an_body["exploitation_signals"]["epss_available"])
                self.assertEqual(an_body["exploitation_signals"]["epss_availability_status"], "UNAVAILABLE")
                self.assertIsNone(an_body["contextual_risk"]["exploitation_component"])

                # 4. GET /queue includes mapping with null EPSS cleanly
                q_resp = http_client.get("/api/v1/queue", headers=headers)
                self.assertEqual(q_resp.status_code, 200)
                q_items = q_resp.json()["items"]
                q_match = next(it for it in q_items if it["cve_id"] == "CVE-2026-14050")
                self.assertIsNone(q_match["epss_score"])
                self.assertFalse(q_match["epss_available"])

            # 5. Analytics aggregation with null vs 0.0 scores
            an_sess = db_ctx.SessionLocal()
            try:
                overview = get_overview_kpis(an_sess, target_org_id)
                self.assertEqual(overview["high_epss_findings"], 0)
                ti_analytics = get_threat_intelligence_analytics(an_sess, target_org_id)
                self.assertEqual(ti_analytics["epss_distribution"]["unavailable"], 1)
                self.assertEqual(ti_analytics["epss_distribution"]["low_lt_0_1"], 1)

                top = get_prioritization_analytics(an_sess, target_org_id)
                ids_in_order = [item["cve_id"] for item in top["ranked_findings"]]
                self.assertEqual(ids_in_order, ["CVE-2026-14051", "CVE-2026-14050"])
            finally:
                an_sess.close()
        finally:
            db_ctx.close()

    def test_12_concurrent_requests_and_cache_updates_never_poison_with_null(self):
        """Concurrent single + batch lookups preserve valid numeric cache entries atomically."""
        client = EPSSClient(cache_path=self.cache_path, max_retries=0)
        barrier = threading.Barrier(6)

        def _fake_get(url, timeout=None):
            if "CVE-2026-14101" in url and "CVE-2026-14102" in url:
                return _MockResponse(
                    200,
                    {"data": [{"cve": "CVE-2026-14101", "epss": "0.01", "percentile": "0.45", "date": "2026-12-19"}]},
                )
            if "CVE-2026-14103" in url:
                return _MockResponse(
                    200,
                    {"data": [{"cve": "CVE-2026-14103", "epss": "0.73", "percentile": "0.97", "date": "2026-12-19"}]},
                )
            return _MockResponse(503, {})

        def _worker(idx: int):
            barrier.wait(timeout=5.0)
            if idx % 2 == 0:
                return client.get_batch_epss(["CVE-2026-14101", "CVE-2026-14102"])
            return client.get_epss("CVE-2026-14103")

        try:
            with patch("httpx.Client.get", side_effect=_fake_get):
                with ThreadPoolExecutor(max_workers=6) as pool:
                    outs = list(pool.map(_worker, range(6)))

            self.assertEqual(len(outs), 6)
            for idx, out in enumerate(outs):
                if idx % 2 == 0:
                    self.assertEqual(out["CVE-2026-14101"]["epss_score"], 0.01)
                    self.assertIsNone(out["CVE-2026-14102"]["epss_score"])
                    self.assertEqual(out["CVE-2026-14102"]["availability_status"], "NOT_FOUND")
                else:
                    self.assertEqual(out["epss_score"], 0.73)

            with open(self.cache_path, "r", encoding="utf-8") as f:
                persisted = json.load(f)
            self.assertIn("CVE-2026-14101", persisted)
            self.assertIn("CVE-2026-14103", persisted)
            self.assertNotIn("CVE-2026-14102", persisted)
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
