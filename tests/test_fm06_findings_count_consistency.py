import time
import unittest

from fastapi.testclient import TestClient

from backend.app.db.models import (
    FindingRecord,
    RemediationActivityRecord,
    VerificationRecord,
    VulnerabilityAssetMapping,
    VulnerabilityRecord,
)
from backend.app.main import app
from backend.app.services.sla_service import (
    ACTIVE_FINDING_STATUSES,
    CLOSED_FINDING_STATUSES,
    EXEMPT_TERMINAL_STATUSES,
    RESOLVED_FINDING_STATUSES,
    is_active_finding_status,
    is_closed_finding_status,
    is_resolved_finding_status,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class TestFM06FindingsCountConsistency(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()

    def _create_asset(self, headers: dict, name: str) -> str:
        res = self.client.post(
            "/api/v1/assets",
            headers=headers,
            json={
                "asset_name": name,
                "asset_type": "Server",
                "environment": "Production",
                "business_criticality": "High",
            },
        )
        self.assertEqual(res.status_code, 201, res.text)
        return res.json()["asset_id"]

    def test_01_shared_lifecycle_classification_constants(self):
        # All 9 active states + legacy OPEN -> active; VERIFIED, CLOSED, ACCEPTED_RISK, FALSE_POSITIVE -> non-active
        for st in list(ACTIVE_FINDING_STATUSES) + ["OPEN", " discovered "]:
            self.assertTrue(is_active_finding_status(st), st)
            self.assertFalse(is_resolved_finding_status(st), st)
            self.assertFalse(is_closed_finding_status(st), st)

        for st in RESOLVED_FINDING_STATUSES:
            self.assertFalse(is_active_finding_status(st), st)
            self.assertTrue(is_resolved_finding_status(st), st)

        self.assertTrue(is_closed_finding_status("CLOSED"))
        self.assertFalse(is_closed_finding_status("VERIFIED"))

        for st in EXEMPT_TERMINAL_STATUSES:
            self.assertFalse(is_active_finding_status(st), st)
            self.assertFalse(is_resolved_finding_status(st), st)
            self.assertFalse(is_closed_finding_status(st), st)

    def test_02_repro_and_cross_endpoint_consistency_across_all_lifecycle_states(self):
        """
        Reproduces the FM-06 asset-vs-analytics discrepancy where DISCOVERED/TRIAGED/ASSIGNED/etc.
        were omitted from asset open_findings_count while analytics counted all non-terminal states.
        """
        hdrs_a, user_a = create_authenticated_headers(
            self.client, org_name="FM06 Tenant A", role="ADMIN"
        )
        hdrs_b, user_b = create_authenticated_headers(
            self.client, org_name="FM06 Tenant B", role="ADMIN"
        )
        ast_a1 = self._create_asset(hdrs_a, "fm06-asset-a1")
        ast_a2 = self._create_asset(hdrs_a, "fm06-asset-a2")
        ast_b1 = self._create_asset(hdrs_b, "fm06-asset-b1")

        now_ts = time.time()
        # Asset A1: 7 active findings (DISCOVERED, TRIAGED, ASSIGNED, IN_PROGRESS, FIX_SUBMITTED, VERIFICATION_PENDING, REOPENED)
        #           + 2 terminal (VERIFIED, CLOSED) = 9 findings total, 7 active, 2 resolved, 1 closed, 2 overdue
        a1_specs = [
            # (status, due_offset_sec, paused_at, breached)
            ("DISCOVERED", -3600, None, False),          # active + overdue (will be marked breached on eval)
            ("TRIAGED", 86400, None, False),              # active
            ("ASSIGNED", -7200, None, False),             # active + overdue
            ("IN_PROGRESS", 86400, None, False),          # active
            ("FIX_SUBMITTED", 86400, None, False),        # active
            ("VERIFICATION_PENDING", 86400, None, False), # active
            ("REOPENED", 86400, None, False),             # active
            ("VERIFIED", 86400, None, False),             # resolved, NOT active, NOT closed, NOT overdue
            ("CLOSED", -3600, None, False),               # closed & resolved, NOT active, NOT breached -> NOT overdue
        ]
        # Asset A2: 3 active findings (OPEN, BLOCKED, DEFERRED[paused]) + 2 exempt (ACCEPTED_RISK, FALSE_POSITIVE)
        #           = 5 findings total, 3 active, 0 resolved, 0 closed, 1 overdue (OPEN past due)
        a2_specs = [
            ("OPEN", -1800, None, False),                 # active (legacy OPEN -> DISCOVERED) + overdue
            ("BLOCKED", 86400, None, False),              # active
            ("DEFERRED", -1800, now_ts - 3600, False),    # active, paused -> NOT overdue
            ("ACCEPTED_RISK", -1800, None, False),        # exempt terminal -> NOT active, NOT overdue
            ("FALSE_POSITIVE", -1800, None, False),       # exempt terminal -> NOT active, NOT overdue
        ]

        db = self.test_db.SessionLocal()
        try:
            idx = 0
            for asset_id, specs in ((ast_a1, a1_specs), (ast_a2, a2_specs)):
                for st, due_off, paused_at, breached in specs:
                    idx += 1
                    fid = f"fnd-fm06a-{idx}"
                    f = FindingRecord(
                        id=fid,
                        org_id=user_a["org_id"],
                        asset_id=asset_id,
                        cve_id=f"CVE-2024-{7000 + idx}",
                        advisory_id=f"CVE-2024-{7000 + idx}",
                        package_name=f"pkg-{idx}",
                        package_ecosystem="python",
                        installed_version="1.0.0",
                        scanner_source="Trivy",
                        cvss_score=7.5,
                        cvss_severity="HIGH",
                        contextual_risk_score=0.70,
                        contextual_risk_band="HIGH",
                        correlation_key=f"fm06-key-a-{idx}",
                        status=st,
                        first_seen_at=now_ts - 86400,
                        last_seen_at=now_ts,
                        sla_due_at=now_ts + due_off,
                        sla_paused_at=paused_at,
                        sla_breached=breached,
                        verified_at=now_ts - 600 if st in ("VERIFIED", "CLOSED") else None,
                        closed_at=now_ts - 300 if st == "CLOSED" else None,
                    )
                    db.add(f)
                    db.flush()
                    # Add child VerificationRecord + RemediationActivityRecord rows to verify no join duplicate inflation
                    for child_i in range(3):
                        db.add(
                            RemediationActivityRecord(
                                id=f"act-fm06-{idx}-{child_i}",
                                org_id=user_a["org_id"],
                                finding_id=fid,
                                activity_type="COMMENT",
                                summary=f"Child activity {child_i}",
                            )
                        )
                        db.add(
                            VerificationRecord(
                                id=f"ver-fm06-{idx}-{child_i}",
                                org_id=user_a["org_id"],
                                finding_id=fid,
                                method="MANUAL",
                                outcome="INSUFFICIENT_EVIDENCE",
                                note="Child verification row",
                            )
                        )

            # Tenant B finding must remain completely isolated
            db.add(
                FindingRecord(
                    id="fnd-fm06b-1",
                    org_id=user_b["org_id"],
                    asset_id=ast_b1,
                    cve_id="CVE-2024-8999",
                    advisory_id="CVE-2024-8999",
                    package_name="tenant-b-pkg",
                    scanner_source="Trivy",
                    cvss_score=9.8,
                    cvss_severity="CRITICAL",
                    correlation_key="fm06-key-b-1",
                    status="DISCOVERED",
                    sla_due_at=now_ts - 5000,
                )
            )
            db.commit()
        finally:
            db.close()

        # Verify Tenant A overview KPIs, asset summary, asset exposure analytics, remediation analytics, and overdue query ALL agree!
        overview_a = self.client.get("/api/v1/analytics/overview", headers=hdrs_a).json()
        remed_a = self.client.get("/api/v1/analytics/remediation", headers=hdrs_a).json()
        assets_exp_a = self.client.get("/api/v1/analytics/assets", headers=hdrs_a).json()
        asset_list_a = self.client.get("/api/v1/assets", headers=hdrs_a).json()
        a1_detail = self.client.get(f"/api/v1/assets/{ast_a1}", headers=hdrs_a).json()
        a2_detail = self.client.get(f"/api/v1/assets/{ast_a2}", headers=hdrs_a).json()
        overdue_list_a = self.client.get("/api/v1/findings?overdue_only=true", headers=hdrs_a).json()

        # Refresh overview after SLA evaluation ticked breaches consistently
        overview_a = self.client.get("/api/v1/analytics/overview", headers=hdrs_a).json()

        # Asset A1: 7 active (not just IN_PROGRESS=1!), 2 resolved, 1 closed, 2 overdue
        self.assertEqual(a1_detail["vulnerability_count"], 9)
        self.assertEqual(a1_detail["open_findings_count"], 7)
        self.assertEqual(a1_detail["resolved_findings_count"], 2)
        self.assertEqual(a1_detail["closed_findings_count"], 1)
        self.assertEqual(a1_detail["overdue_findings_count"], 2)

        # Asset A2: 3 active (OPEN, BLOCKED, DEFERRED), 0 resolved, 0 closed, 1 overdue
        self.assertEqual(a2_detail["vulnerability_count"], 5)
        self.assertEqual(a2_detail["open_findings_count"], 3)
        self.assertEqual(a2_detail["resolved_findings_count"], 0)
        self.assertEqual(a2_detail["closed_findings_count"], 0)
        self.assertEqual(a2_detail["overdue_findings_count"], 1)

        # Sum of asset open_findings_count == overview open_findings == remediation total_open_findings (10)
        asset_list_open_sum = sum(a["open_findings_count"] for a in asset_list_a)
        ranking_by_id = {r["asset_id"]: r for r in assets_exp_a["asset_exposure_ranking"]}
        self.assertEqual(asset_list_open_sum, 10)
        self.assertEqual(ranking_by_id[ast_a1]["open_findings"], 7)
        self.assertEqual(ranking_by_id[ast_a2]["open_findings"], 3)
        self.assertEqual(overview_a["total_findings"], 14)
        self.assertEqual(overview_a["open_findings"], 10)
        self.assertEqual(overview_a["unresolved_findings"], 10)
        self.assertEqual(remed_a["total_findings"], 14)
        self.assertEqual(remed_a["total_open_findings"], 10)

        # Resolved & Closed counts match across overview, remediation, and asset sums
        self.assertEqual(overview_a["resolved_findings"], 2)
        self.assertEqual(overview_a["verified_fixes"], 2)
        self.assertEqual(remed_a["verified_fixes_count"], 2)
        self.assertEqual(overview_a["closed_findings"], 1)
        self.assertEqual(sum(a["resolved_findings_count"] for a in asset_list_a), 2)
        self.assertEqual(sum(a["closed_findings_count"] for a in asset_list_a), 1)

        # Overdue count (3) matches across overview, remediation, asset sums, and /findings?overdue_only=true
        self.assertEqual(overview_a["overdue_remediation_items"], 3)
        self.assertEqual(remed_a["overdue_findings"], 3)
        self.assertEqual(sum(a["overdue_findings_count"] for a in asset_list_a), 3)
        self.assertEqual(overdue_list_a["total"], 3)

        # Tenant B isolation: only sees its 1 finding, never Tenant A's 14
        overview_b = self.client.get("/api/v1/analytics/overview", headers=hdrs_b).json()
        b1_detail = self.client.get(f"/api/v1/assets/{ast_b1}", headers=hdrs_b).json()
        self.assertEqual(overview_b["total_findings"], 1)
        self.assertEqual(overview_b["open_findings"], 1)
        self.assertEqual(b1_detail["open_findings_count"], 1)

    def test_03_legacy_mapping_dedup_and_active_counts_consistent(self):
        hdrs, user = create_authenticated_headers(
            self.client, org_name="FM06 Legacy Map Org", role="ADMIN"
        )
        ast_id = self._create_asset(hdrs, "fm06-legacy-asset")

        db = self.test_db.SessionLocal()
        try:
            for cid in ("CVE-2024-8101", "CVE-2024-8102", "CVE-2024-8103"):
                if not db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == cid).first():
                    db.add(VulnerabilityRecord(cve_id=cid, description="Legacy count test CVE."))
            db.flush()

            # 1 normalized FindingRecord (TRIAGED -> active) for CVE-2024-8101
            db.add(
                FindingRecord(
                    id="fnd-fm06-leg1",
                    org_id=user["org_id"],
                    asset_id=ast_id,
                    cve_id="CVE-2024-8101",
                    advisory_id="CVE-2024-8101",
                    package_name="openssl",
                    scanner_source="Trivy",
                    correlation_key="fm06-leg-k1",
                    status="TRIAGED",
                )
            )
            # Duplicate legacy mapping for CVE-2024-8101 -> MUST NOT double count
            db.add(
                VulnerabilityAssetMapping(
                    org_id=user["org_id"],
                    cve_id="CVE-2024-8101",
                    asset_id=ast_id,
                    status="OPEN",
                )
            )
            # Extra legacy active mapping (ASSIGNED) -> counted open
            db.add(
                VulnerabilityAssetMapping(
                    org_id=user["org_id"],
                    cve_id="CVE-2024-8102",
                    asset_id=ast_id,
                    status="ASSIGNED",
                )
            )
            # Extra legacy remediated mapping (REMEDIATED) -> NOT counted open
            db.add(
                VulnerabilityAssetMapping(
                    org_id=user["org_id"],
                    cve_id="CVE-2024-8103",
                    asset_id=ast_id,
                    status="REMEDIATED",
                )
            )
            db.commit()
        finally:
            db.close()

        detail = self.client.get(f"/api/v1/assets/{ast_id}", headers=hdrs).json()
        self.assertEqual(detail["vulnerability_count"], 3)
        self.assertEqual(detail["open_findings_count"], 2)


if __name__ == "__main__":
    unittest.main()
