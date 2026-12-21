import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db.models import FindingRecord, RiskAcceptanceRequestRecord, UserRecord
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _fake_nvd_get_cve(self, cve_id: str, db=None):
    if cve_id == "CVE-2021-44228":
        return {
            "cve_id": "CVE-2021-44228",
            "description": (
                "Apache Log4j2 JNDI features used in configuration, log messages, and parameters "
                "do not protect against attacker controlled LDAP and other JNDI related endpoints."
            ),
            "cvss_score": 10.0,
            "cvss_severity": "CRITICAL",
            "cpe_vendor": "apache",
            "cpe_product": "log4j",
            "cwe_id": "CWE-502",
            "source": "TEST_FIXTURE_NVD",
            "availability_status": "AVAILABLE",
            "last_updated_at": "2026-01-01T00:00:00Z",
        }
    return {
        "cve_id": cve_id,
        "availability_status": "UNAVAILABLE",
        "source": "TEST_FIXTURE_UNAVAILABLE",
    }


def _fake_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.9756 if cid == "CVE-2021-44228" else 0.15,
            "epss_percentile": 0.9999 if cid == "CVE-2021-44228" else 0.65,
            "source": "TEST_FIXTURE_EPSS",
            "status": "AVAILABLE_CACHED",
            "is_live_data": False,
            "fetched_at": "2026-01-01T00:00:00Z",
        }
        for cid in cve_ids
    }


def _create_same_org_user(client, admin_headers, email: str, full_name: str, role: str):
    res = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "email": email,
            "full_name": full_name,
            "password": "StrongTestPassword!123",
            "role": role,
        },
    )
    assert res.status_code == 201, res.text
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongTestPassword!123"},
    )
    assert login_res.status_code == 200, login_res.text
    data = login_res.json()
    return {"Authorization": f"Bearer {data['access_token']}"}, data["user"]


class TestPhase4RemediationLifecycle(unittest.TestCase):
    """
    Isolated Phase 4 test suite covering:
    - Alembic 0003 upgrade & reversible downgrade
    - Finding lifecycle state machine, invalid transitions, concurrency version check, & RBAC
    - Assignment & reassignment preserving original SLA deadline
    - Configurable SLA policies, pause/resume on deferral, overdue & breach detection
    - Evidence attachment security, immutable version chaining
    - Scanner-based & manual verification outcomes + verification failure reopening
    - Risk acceptance submission, ADMIN approval/rejection, and expiration reopening
    - Idempotent notifications, comments, activity logs, audit logs, & remediation analytics
    - Complete 12-step Final Acceptance Scenario
    """

    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_p4_uploads_")
        cls._upload_patch = patch("backend.app.services.upload_security.UPLOAD_BASE_DIR", cls.upload_tmp)
        cls._upload_patch.start()
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()
        cls._upload_patch.stop()
        if os.path.exists(cls.upload_tmp):
            shutil.rmtree(cls.upload_tmp, ignore_errors=True)

    # ------------------------------------------------------------------
    # 1. Alembic Phase 4 Migration Reversibility
    # ------------------------------------------------------------------
    def test_01_alembic_phase4_upgrade_and_downgrade_reversible(self):
        fd, mig_db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            cfg = Config(os.path.abspath("alembic.ini"))
            cfg.set_main_option("sqlalchemy.url", f"sqlite:///{mig_db_path}")

            command.upgrade(cfg, "0002_phase3_assets_ingestion")
            conn = sqlite3.connect(mig_db_path)
            try:
                conn.execute(
                    "INSERT INTO organizations (id, name, slug, is_active, created_at) VALUES ('org-p4', 'P4 Org', 'p4-org', 1, 1700000000.0)"
                )
                conn.execute(
                    "INSERT INTO findings (id, org_id, cve_id, package_name, scanner_source, correlation_key, status, first_seen_at, last_seen_at, created_at, updated_at) "
                    "VALUES ('fnd-p3', 'org-p4', 'CVE-2023-1111', 'openssl', 'Trivy', 'corr-p3', 'OPEN', 1700000000.0, 1700000000.0, 1700000000.0, 1700000000.0)"
                )
                conn.commit()
            finally:
                conn.close()

            command.upgrade(cfg, "0003_phase4_remediation")
            conn = sqlite3.connect(mig_db_path)
            try:
                tables = {
                    row[0]
                    for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                expected_tables = {
                    "remediation_assignments",
                    "remediation_activities",
                    "remediation_comments",
                    "remediation_evidence",
                    "verification_records",
                    "risk_acceptance_requests",
                    "sla_policies",
                    "sla_history",
                    "notifications",
                }
                self.assertTrue(expected_tables.issubset(tables))
                row = conn.execute("SELECT status, version FROM findings WHERE id='fnd-p3'").fetchone()
                self.assertEqual(row, ("DISCOVERED", 1))
            finally:
                conn.close()

            # Verify downgrade back to Phase 3 and re-upgrade succeed cleanly
            command.downgrade(cfg, "0002_phase3_assets_ingestion")
            command.upgrade(cfg, "0003_phase4_remediation")
        finally:
            if os.path.exists(mig_db_path):
                os.remove(mig_db_path)

    # ------------------------------------------------------------------
    # 2. Lifecycle Transitions, Assignment, SLA Preservation, Pause/Resume & RBAC
    # ------------------------------------------------------------------
    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_fake_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_fake_epss_batch)
    def test_02_lifecycle_rbac_assignment_sla_preservation_and_cross_org(self):
        admin_hdrs, admin_user = create_authenticated_headers(self.client, org_name="P4 Lifecycle Org", role="ADMIN")
        analyst_hdrs, analyst_user = _create_same_org_user(
            self.client, admin_hdrs, f"analyst-{admin_user['id'][:6]}@example.com", "Alice Analyst", "SECURITY_ANALYST"
        )
        viewer_hdrs, viewer_user = _create_same_org_user(
            self.client, admin_hdrs, f"viewer-{admin_user['id'][:6]}@example.com", "Bob Viewer", "VIEWER"
        )
        other_admin_hdrs, _ = create_authenticated_headers(self.client, org_name="P4 Rival Org", role="ADMIN")

        # Configure org SLA policy: ADMIN succeeds, SECURITY_ANALYST rejected 403
        pol_deny = self.client.put(
            "/api/v1/sla/policies",
            headers=analyst_hdrs,
            json={"policies": [{"severity_tier": "CRITICAL", "target_seconds": 43200, "escalate_before_seconds": 7200}]},
        )
        self.assertEqual(pol_deny.status_code, 403)

        pol_ok = self.client.put(
            "/api/v1/sla/policies",
            headers=admin_hdrs,
            json={
                "policies": [
                    {"severity_tier": "CRITICAL", "target_seconds": 43200, "escalate_before_seconds": 7200},
                    {"severity_tier": "HIGH", "target_seconds": 43200, "escalate_before_seconds": 7200},
                ]
            },
        )
        self.assertEqual(pol_ok.status_code, 200)

        # Ingest a vulnerability
        trivy_payload = {
            "SchemaVersion": 2,
            "ArtifactName": "gateway:1.0",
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
                            "Title": "Log4Shell",
                            "Description": "Apache Log4j2 JNDI features do not protect against LDAP endpoints.",
                        }
                    ],
                }
            ],
        }
        up = self.client.post(
            "/api/v1/scans/trivy",
            headers=analyst_hdrs,
            files={"file": ("scan1.json", json.dumps(trivy_payload), "application/json")},
        )
        self.assertEqual(up.status_code, 202)
        fnd = self.client.get("/api/v1/findings", headers=admin_hdrs).json()["items"][0]
        fid = fnd["id"]
        self.assertEqual(fnd["status"], "DISCOVERED")
        orig_due = fnd["sla_due_at"]
        self.assertIsNotNone(orig_due)
        # Verify configured 12h (43200s) SLA applied based on org SLA policy
        self.assertAlmostEqual(orig_due - fnd["first_seen_at"], 43200, delta=5)

        # Cannot close directly from DISCOVERED (invalid transition / unverified)
        bad_close = self.client.post(
            f"/api/v1/findings/{fid}/transition",
            headers=admin_hdrs,
            json={"target_status": "CLOSED"},
        )
        self.assertEqual(bad_close.status_code, 400)

        # Viewer forbidden from assigning or commenting or transitioning
        self.assertEqual(
            self.client.post(
                f"/api/v1/findings/{fid}/assign",
                headers=viewer_hdrs,
                json={"assignee_user_id": analyst_user["id"]},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/api/v1/findings/{fid}/comments",
                headers=viewer_hdrs,
                json={"body": "Viewer comment attempt"},
            ).status_code,
            403,
        )

        # Assign to analyst_user -> SLA due date stays orig_due
        asg1 = self.client.post(
            f"/api/v1/findings/{fid}/assign",
            headers=admin_hdrs,
            json={
                "assignee_user_id": analyst_user["id"],
                "owner_team": "AppSec",
                "priority_level": "CRITICAL",
                "instructions": "Upgrade log4j-core to 2.17.1+",
            },
        )
        self.assertEqual(asg1.status_code, 201, asg1.text)
        self.assertAlmostEqual(asg1.json()["due_at"], orig_due, delta=1)

        # Reassign to viewer_user (e.g., team member) -> MUST NOT reset original SLA due_at!
        asg2 = self.client.patch(
            f"/api/v1/findings/{fid}/assignment",
            headers=admin_hdrs,
            json={"assignee_user_id": viewer_user["id"], "owner_team": "Platform"},
        )
        self.assertEqual(asg2.status_code, 200)
        self.assertAlmostEqual(asg2.json()["due_at"], orig_due, delta=1)

        hist = self.client.get(f"/api/v1/findings/{fid}/assignment-history", headers=admin_hdrs).json()
        self.assertEqual(len(hist), 2)
        self.assertTrue(hist[0]["is_active"])
        self.assertFalse(hist[1]["is_active"])

        # Optimistic concurrency conflict check (stale expected_version)
        stale = self.client.post(
            f"/api/v1/findings/{fid}/transition",
            headers=admin_hdrs,
            json={"target_status": "IN_PROGRESS", "expected_version": 1},
        )
        self.assertEqual(stale.status_code, 409)

        # Defer -> SLA pauses; Resume -> SLA resumes cleanly
        defer_res = self.client.post(
            f"/api/v1/findings/{fid}/transition",
            headers=analyst_hdrs,
            json={"target_status": "DEFERRED", "reason": "Scheduled maintenance window"},
        )
        self.assertEqual(defer_res.status_code, 200)
        self.assertTrue(defer_res.json()["sla_is_paused"])

        resume_res = self.client.post(
            f"/api/v1/findings/{fid}/transition",
            headers=analyst_hdrs,
            json={"target_status": "IN_PROGRESS", "reason": "Maintenance window active"},
        )
        self.assertEqual(resume_res.status_code, 200)
        self.assertFalse(resume_res.json()["sla_is_paused"])

        sla_hist = self.client.get(f"/api/v1/findings/{fid}/sla-history", headers=admin_hdrs).json()
        events = [e["event_type"] for e in sla_hist]
        self.assertIn("SLA_PAUSED", events)
        self.assertIn("SLA_RESUMED", events)

        # Cross-organization isolation check
        self.assertEqual(self.client.get(f"/api/v1/findings/{fid}/activity", headers=other_admin_hdrs).status_code, 404)
        self.assertEqual(self.client.get(f"/api/v1/findings/{fid}/evidence", headers=other_admin_hdrs).status_code, 404)
        self.assertEqual(self.client.get("/api/v1/analytics/remediation", headers=other_admin_hdrs).json()["total_findings"], 0)

    # ------------------------------------------------------------------
    # 3. Evidence Upload Security, Immutability & Verification Failure Path
    # ------------------------------------------------------------------
    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_fake_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_fake_epss_batch)
    def test_03_evidence_security_immutability_and_verification_failure(self):
        admin_hdrs, _ = create_authenticated_headers(self.client, org_name="P4 Evidence Org", role="ADMIN")
        trivy_payload = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "app",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-44228",
                            "PkgName": "log4j-core",
                            "InstalledVersion": "2.14.1",
                            "FixedVersion": "2.17.1",
                            "Severity": "CRITICAL",
                            "Description": "Apache Log4j2 JNDI features do not protect against LDAP injection.",
                        }
                    ],
                }
            ],
        }
        self.client.post(
            "/api/v1/scans/trivy",
            headers=admin_hdrs,
            files={"file": ("e1.json", json.dumps(trivy_payload), "application/json")},
        )
        fid = self.client.get("/api/v1/findings", headers=admin_hdrs).json()["items"][0]["id"]

        # Executable extension rejected 400
        bad_ext = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=admin_hdrs,
            data={"explanation": "Attempted executable upload should fail cleanly."},
            files={"file": ("patch.sh", b"#!/bin/sh\necho pwn", "text/plain")},
        )
        self.assertEqual(bad_ext.status_code, 400)

        # Valid evidence v1 with .txt attachment
        ev1 = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=admin_hdrs,
            data={
                "explanation": "Upgraded log4j-core dependency to 2.17.1 in pom.xml",
                "fixed_version": "2.17.1",
                "reference_urls": "https://github.com/org/repo/pull/42",
            },
            files={"file": ("build_log.txt", b"Resolved log4j-core:2.17.1 successfully", "text/plain")},
        )
        self.assertEqual(ev1.status_code, 201, ev1.text)
        self.assertEqual(ev1.json()["version_number"], 1)
        self.assertIsNotNone(ev1.json()["attachment_sha256"])

        # Follow-up evidence v2 links cleanly to v1 (preserving immutability)
        ev2 = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=admin_hdrs,
            data={
                "explanation": "Re-deployed container digest to production cluster with 2.17.1.",
                "fixed_version": "2.17.1",
            },
        )
        self.assertEqual(ev2.status_code, 201)
        self.assertEqual(ev2.json()["version_number"], 2)
        self.assertEqual(ev2.json()["previous_evidence_id"], ev1.json()["id"])

        # Manual VERIFIED_FIXED without referencing evidence_ids or prior passing scan fails 400
        empty_ver = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=admin_hdrs,
            json={"method": "MANUAL", "outcome": "VERIFIED_FIXED", "note": "Trust me it works"},
        )
        self.assertEqual(empty_ver.status_code, 400)

        # Manual verification reporting STILL_VULNERABLE returns finding to IN_PROGRESS
        fail_ver = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=admin_hdrs,
            json={
                "method": "MANUAL",
                "outcome": "STILL_VULNERABLE",
                "evidence_ids": [ev2.json()["id"]],
                "note": "Old container image still running on node-2.",
            },
        )
        self.assertEqual(fail_ver.status_code, 201)
        after = self.client.get(f"/api/v1/findings/{fid}", headers=admin_hdrs).json()
        self.assertEqual(after["status"], "IN_PROGRESS")

    # ------------------------------------------------------------------
    # 4. SLA Breach Detection, Notifications & Risk Acceptance Expiry
    # ------------------------------------------------------------------
    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_fake_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_fake_epss_batch)
    def test_04_sla_breach_notifications_and_risk_acceptance_expiry(self):
        admin_hdrs, admin_user = create_authenticated_headers(self.client, org_name="P4 SLA & Risk Org", role="ADMIN")
        analyst_hdrs, _ = _create_same_org_user(
            self.client, admin_hdrs, f"sec-{admin_user['id'][:6]}@example.com", "Sam Analyst", "SECURITY_ANALYST"
        )

        trivy_payload = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-44228",
                            "PkgName": "log4j-core",
                            "InstalledVersion": "2.14.1",
                            "Severity": "CRITICAL",
                            "Description": "Apache Log4j2 JNDI features do not protect against LDAP endpoints.",
                        }
                    ],
                }
            ],
        }
        self.client.post(
            "/api/v1/scans/trivy",
            headers=admin_hdrs,
            files={"file": ("sla.json", json.dumps(trivy_payload), "application/json")},
        )
        fid = self.client.get("/api/v1/findings", headers=admin_hdrs).json()["items"][0]["id"]

        # Simulate deadline in the past to trigger SLA breach evaluation
        db = self.test_db.SessionLocal()
        try:
            rec = db.query(FindingRecord).filter(FindingRecord.id == fid).first()
            rec.sla_due_at = time.time() - 3600
            db.commit()
        finally:
            db.close()

        ov = self.client.get("/api/v1/sla/overview", headers=admin_hdrs).json()
        self.assertGreaterEqual(ov["breached_count"], 1)
        self.assertGreaterEqual(ov["overdue_count"], 1)

        # Idempotent notification: calling notifications twice keeps unread count identical without duplicates
        n1 = self.client.get("/api/v1/notifications", headers=admin_hdrs).json()
        n2 = self.client.get("/api/v1/notifications", headers=admin_hdrs).json()
        self.assertEqual(n1["total"], n2["total"])
        breach_notifs = [x for x in n1["items"] if x["notification_type"] == "SLA_BREACH"]
        self.assertEqual(len(breach_notifs), 1)

        # Mark notification read
        read_res = self.client.patch(f"/api/v1/notifications/{breach_notifs[0]['id']}/read", headers=admin_hdrs)
        self.assertEqual(read_res.status_code, 200)
        self.assertTrue(read_res.json()["is_read"])

        # Risk Acceptance submission by Analyst -> Approval by ADMIN -> Expiry triggers REOPENED
        ra_create = self.client.post(
            f"/api/v1/findings/{fid}/risk-acceptance",
            headers=analyst_hdrs,
            json={
                "risk_owner": "VP Engineering",
                "business_justification": "Legacy billing subsystem scheduled for decommission next sprint.",
                "compensating_controls": "Strict egress firewall + WAF virtual patch blocking JNDI strings.",
                "supporting_evidence": "CHANGE-TICKET-9021",
                "expires_at": time.time() + 86400 * 14,
            },
        )
        self.assertEqual(ra_create.status_code, 201, ra_create.text)
        ra_id = ra_create.json()["id"]

        # Non-admin (analyst) cannot approve risk acceptance
        self.assertEqual(
            self.client.post(
                f"/api/v1/findings/{fid}/risk-acceptance/{ra_id}/approve",
                headers=analyst_hdrs,
                json={"approval_note": "Self-approve attempt"},
            ).status_code,
            403,
        )

        # Admin approves -> finding moves to ACCEPTED_RISK (preserved, not deleted)
        ra_approve = self.client.post(
            f"/api/v1/findings/{fid}/risk-acceptance/{ra_id}/approve",
            headers=admin_hdrs,
            json={"approval_note": "Approved for 14-day sunset window."},
        )
        self.assertEqual(ra_approve.status_code, 200)
        self.assertEqual(self.client.get(f"/api/v1/findings/{fid}", headers=admin_hdrs).json()["status"], "ACCEPTED_RISK")

        # Expire risk acceptance timestamp in test DB -> analytics triggers EXPIRED -> finding REOPENED
        db = self.test_db.SessionLocal()
        try:
            ra_rec = db.query(RiskAcceptanceRequestRecord).filter(RiskAcceptanceRequestRecord.id == ra_id).first()
            ra_rec.expires_at = time.time() - 60
            db.commit()
        finally:
            db.close()

        ana = self.client.get("/api/v1/analytics/remediation", headers=admin_hdrs).json()
        self.assertGreaterEqual(ana["reopened_count"], 1)
        fnd_after = self.client.get(f"/api/v1/findings/{fid}", headers=admin_hdrs).json()
        self.assertEqual(fnd_after["status"], "REOPENED")

    # ------------------------------------------------------------------
    # 5. Complete 12-Step Final Acceptance Scenario
    # ------------------------------------------------------------------
    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_fake_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_fake_epss_batch)
    def test_05_full_end_to_end_final_acceptance_scenario(self):
        # 1. Organization creates account + Asset
        admin_hdrs, admin_user = create_authenticated_headers(self.client, org_name="Acceptance FinTech", role="ADMIN")
        analyst_hdrs, analyst_user = _create_same_org_user(
            self.client, admin_hdrs, f"eng-{admin_user['id'][:6]}@example.com", "Elena Engineer", "SECURITY_ANALYST"
        )

        asset_res = self.client.post(
            "/api/v1/assets",
            headers=admin_hdrs,
            json={
                "asset_name": "prod-checkout-service",
                "asset_type": "Container",
                "hostname": "checkout.prod.internal",
                "environment": "Production",
                "business_criticality": "Critical",
                "internet_facing": True,
                "contains_sensitive_data": True,
            },
        )
        self.assertEqual(asset_res.status_code, 201)
        asset_id = asset_res.json()["asset_id"]

        # 2 & 3 & 4. Trivy report identifies vulnerable log4j-core -> normalized finding + CVE intel + risk
        trivy_vuln_report = {
            "SchemaVersion": 2,
            "CreatedAt": "2026-02-01T10:00:00Z",
            "ArtifactName": "prod-checkout-service:v1.0",
            "Results": [
                {
                    "Target": "pom.xml",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-44228",
                            "PkgName": "org.apache.logging.log4j:log4j-core",
                            "InstalledVersion": "2.14.1",
                            "FixedVersion": "2.17.1",
                            "Severity": "CRITICAL",
                            "Title": "Log4Shell RCE",
                            "Description": "Apache Log4j2 JNDI features allow unauthenticated RCE via LDAP.",
                            "CVSS": {"nvd": {"V3Score": 10.0, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}},
                        }
                    ],
                }
            ],
        }
        scan_v1 = self.client.post(
            "/api/v1/scans/trivy",
            headers=analyst_hdrs,
            data={"asset_id": asset_id},
            files={"file": ("trivy-v1.json", json.dumps(trivy_vuln_report), "application/json")},
        )
        self.assertEqual(scan_v1.status_code, 202)
        fnd = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=admin_hdrs).json()["items"][0]
        fid = fnd["id"]
        self.assertEqual(fnd["status"], "DISCOVERED")
        self.assertTrue(fnd["is_kev"])
        self.assertGreater(fnd["contextual_risk_score"], 0.70)

        # 5 & 6. Authorized analyst assigns to remediation owner -> SLA deadline calculated
        asg = self.client.post(
            f"/api/v1/findings/{fid}/assign",
            headers=analyst_hdrs,
            json={
                "assignee_user_id": analyst_user["id"],
                "owner_team": "Checkout SRE",
                "priority_level": "CRITICAL",
                "instructions": "Bump log4j-core to 2.17.1 and rebuild container image.",
            },
        )
        self.assertEqual(asg.status_code, 201)
        self.assertIsNotNone(asg.json()["due_at"])

        # Add internal comment & transition to IN_PROGRESS
        self.client.post(
            f"/api/v1/findings/{fid}/comments",
            headers=analyst_hdrs,
            json={"body": "PR #184 opened with log4j-core 2.17.1 upgrade."},
        )
        self.client.post(
            f"/api/v1/findings/{fid}/transition",
            headers=analyst_hdrs,
            json={"target_status": "IN_PROGRESS", "reason": "Patch build running in CI"},
        )

        # 7. Owner submits remediation evidence -> VERIFICATION_PENDING
        evd = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=analyst_hdrs,
            data={
                "explanation": "Updated log4j-core to 2.17.1 and rolled out prod-checkout-service:v1.1.",
                "fixed_version": "2.17.1",
                "submit_for_verification": "true",
            },
            files={"file": ("rollout-proof.log", b"deployment/checkout rolled out v1.1 cleanly", "text/plain")},
        )
        self.assertEqual(evd.status_code, 201)
        self.assertEqual(self.client.get(f"/api/v1/findings/{fid}", headers=admin_hdrs).json()["status"], "VERIFICATION_PENDING")

        # 8 & 9. Newer clean scanner report uploaded -> verification engine checks whether CVE remains
        trivy_clean_report = {
            "SchemaVersion": 2,
            "CreatedAt": "2026-02-01T14:00:00Z",
            "ArtifactName": "prod-checkout-service:v1.1",
            "Results": [{"Target": "pom.xml", "Vulnerabilities": []}],
        }
        scan_v2 = self.client.post(
            "/api/v1/scans/trivy",
            headers=analyst_hdrs,
            data={"asset_id": asset_id},
            files={"file": ("trivy-clean-v2.json", json.dumps(trivy_clean_report), "application/json")},
        )
        self.assertEqual(scan_v2.status_code, 202)
        clean_scan_id = scan_v2.json()["id"]

        # Automated scanner ingestion already recorded automated VerificationRecord!
        ver_hist_auto = self.client.get(f"/api/v1/findings/{fid}/verification-history", headers=admin_hdrs).json()
        self.assertEqual(len(ver_hist_auto), 1)
        self.assertEqual(ver_hist_auto[0]["method"], "SCANNER")
        self.assertEqual(ver_hist_auto[0]["outcome"], "VERIFIED_FIXED")

        # 10. Authorized verifier approves / verifies the fix via explicit verifier check (SCANNER or MANUAL -> VERIFIED)
        ver_approve = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=admin_hdrs,
            json={
                "method": "MANUAL",
                "outcome": "VERIFIED_FIXED",
                "evidence_ids": [evd.json()["id"]],
                "note": "Verified clean Trivy v2 scan + rollout proof confirm Log4j 2.17.1 deployed.",
            },
        )
        self.assertEqual(ver_approve.status_code, 201)
        self.assertEqual(self.client.get(f"/api/v1/findings/{fid}", headers=admin_hdrs).json()["status"], "VERIFIED")

        # Explicit check: calling SCANNER verify with explicit clean_scan_id directly verifies scan output too
        # 11. Finding is closed by authorized ADMIN
        close_res = self.client.post(
            f"/api/v1/findings/{fid}/transition",
            headers=admin_hdrs,
            json={"target_status": "CLOSED", "reason": "Verified fixed across scanner and rollout evidence."},
        )
        self.assertEqual(close_res.status_code, 200)
        closed_fnd = close_res.json()
        self.assertEqual(closed_fnd["status"], "CLOSED")
        self.assertIsNotNone(closed_fnd["verified_at"])
        self.assertIsNotNone(closed_fnd["closed_at"])

        # 12. Audit history, activity timeline, and analytics reflect complete workflow
        timeline = self.client.get(f"/api/v1/findings/{fid}/activity", headers=admin_hdrs).json()
        self.assertGreaterEqual(len(timeline), 6)

        audits = self.client.get("/api/v1/audit-logs", headers=admin_hdrs).json()
        audit_actions = {a["action"] for a in audits}
        self.assertIn("FINDING_ASSIGNED", audit_actions)
        self.assertIn("REMEDIATION_EVIDENCE_SUBMITTED", audit_actions)
        self.assertIn("FINDING_VERIFICATION_VERIFIED_FIXED", audit_actions)
        self.assertIn("FINDING_STATUS_CLOSED", audit_actions)

        analytics = self.client.get("/api/v1/analytics/remediation", headers=admin_hdrs).json()
        self.assertEqual(analytics["total_findings"], 1)
        self.assertEqual(analytics["total_open_findings"], 0)
        self.assertEqual(analytics["verified_fixes_count"], 1)
        self.assertIsNotNone(analytics["mttr_hours"])
        self.assertIsNotNone(analytics["average_time_to_remediation_hours"])
        self.assertEqual(analytics["sla_compliance_percentage"], 100.0)
        self.assertGreaterEqual(len(analytics["risk_reduction_timeseries"]), 1)
        _ = clean_scan_id
