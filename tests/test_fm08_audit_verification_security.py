import hashlib
import json
import os
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from backend.app.core.config import Settings
from backend.app.db.models import (
    AuditCertificateRecord,
    AuditLogRecord,
    RiskEvaluationRecord,
)
from backend.app.main import app
from backend.app.services.audit_service import (
    record_audit_event,
    verify_org_audit_log_chain,
)
from backend.app.services.pqc_service import PQCSubsystem
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _mock_epss_score(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "epss_score": 0.45,
        "epss_percentile": 0.85,
        "source": "FM08_TEST_FIXTURE",
        "status": "AVAILABLE_CACHED",
        "is_live_data": False,
        "fetched_at": "2026-12-10T00:00:00Z",
    }


def _legacy_forged_signature(report_hash: str) -> str:
    sig_hex = hashlib.sha512(f"CYBERSEV-INTEGRITY-TAG:{report_hash}".encode("utf-8")).hexdigest()
    return f"SHA512-INTEGRITY-TAG:{sig_hex[:32]}...{sig_hex[-32:]}"


class TestFM08AuditVerificationSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()

    def _run_analyze(self, headers: dict, cve_id: str = "CVE-2024-5001") -> dict:
        res = self.client.post(
            "/api/v1/analyze",
            headers=headers,
            json={
                "cve_id": cve_id,
                "description": "Remote heap buffer overflow in HTTP parser allows arbitrary code execution.",
                "cpe_vendor": "apache",
                "cpe_product": "http_server",
                "epss_score": 0.65,
                "asset_criticality": 0.85,
            },
        )
        self.assertEqual(res.status_code, 200, res.text)
        return res.json()

    def test_01_alembic_0006_upgrade_and_downgrade_preserves_history(self):
        fd, mig_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            cfg = Config(os.path.abspath("alembic.ini"))
            cfg.set_main_option("sqlalchemy.url", f"sqlite:///{mig_db}")
            command.upgrade(cfg, "0005_stage1a_advisory_sbom_fixes")

            conn = sqlite3.connect(mig_db)
            conn.execute(
                "INSERT INTO organizations (id, name, slug, is_active, created_at) "
                "VALUES ('org-hist', 'Hist Org', 'hist-org', 1, 1700000000.0)"
            )
            conn.execute(
                "INSERT INTO risk_evaluations (org_id, cve_id, predicted_severity, confidence, risk_score, risk_band, priority, created_at) "
                "VALUES ('org-hist', 'CVE-2023-1111', 'HIGH', 0.9, 0.72, 'HIGH', 'ATTEND', 1700000000.0)"
            )
            conn.commit()
            conn.close()

            command.upgrade(cfg, "head")
            conn = sqlite3.connect(mig_db)
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            self.assertIn("audit_certificates", tables)
            hist_cnt = conn.execute("SELECT COUNT(*) FROM risk_evaluations WHERE org_id='org-hist'").fetchone()[0]
            self.assertEqual(hist_cnt, 1)
            conn.close()

            command.downgrade(cfg, "0005_stage1a_advisory_sbom_fixes")
            conn = sqlite3.connect(mig_db)
            tables_after = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            self.assertNotIn("audit_certificates", tables_after)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM risk_evaluations WHERE org_id='org-hist'").fetchone()[0],
                1,
            )
            conn.close()
        finally:
            if os.path.exists(mig_db):
                os.unlink(mig_db)

    @patch("src.threat_intelligence.epss_client.EPSSClient.get_score", new=_mock_epss_score)
    def test_02_static_prefix_forgery_rejected_and_real_certificate_verified(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM08 Verify Org", role="ADMIN")

        # 1) Legacy static prefix forgery must ALWAYS fail
        forged_hash = hashlib.sha256(b'{"tampered": true}').hexdigest()
        forged_sig = _legacy_forged_signature(forged_hash)
        bad_res = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={"canonical_report_hash": forged_hash, "digital_signature": forged_sig},
        )
        self.assertEqual(bad_res.status_code, 200)
        self.assertFalse(bad_res.json()["verified"])
        self.assertEqual(bad_res.json()["status"], "TAMPER_DETECTED")

        # Legacy ML-DSA-65 prefix must also fail
        mldsa_hex = hashlib.sha512(f"ML-DSA-65-SECRET-KEY:{forged_hash}".encode("utf-8")).hexdigest()
        bad_mldsa = PQCSubsystem().verify_audit_certificate(
            forged_hash, f"ML-DSA-65-SIG:{mldsa_hex[:32]}...{mldsa_hex[-32:]}"
        )
        self.assertFalse(bad_mldsa["verified"])
        self.assertEqual(bad_mldsa["status"], "TAMPER_DETECTED")

        # 2) Valid /analyze issues non-PQC HMAC-SHA512 certificate bound to DB record
        analysis = self._run_analyze(hdrs, cve_id="CVE-2024-5001")
        cert = analysis["pqc_audit_certificate"]
        self.assertFalse(cert["is_post_quantum_signature"])
        self.assertIn("HMAC-SHA512", cert["pqc_signature_algorithm"])
        self.assertNotIn("ML-DSA", cert["pqc_signature_algorithm"])
        self.assertTrue(cert["digital_signature"].startswith("HMAC-SHA512:v3:"))
        self.assertEqual(cert["canonicalization_version"], "rfc8785-jcs-v1")
        mac_hex = cert["digital_signature"].split(":")[-1]
        self.assertEqual(len(mac_hex), 128)  # full 512-bit MAC, not truncated
        self.assertIsNotNone(cert["evaluation_id"])

        ok_res = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert["canonical_report_hash"],
                "digital_signature": cert["digital_signature"],
                "cve_id": "CVE-2024-5001",
                "evaluation_id": cert["evaluation_id"],
                "report_payload": analysis,
            },
        )
        self.assertEqual(ok_res.status_code, 200)
        body = ok_res.json()
        self.assertTrue(body["verified"], ok_res.text)
        self.assertEqual(body["status"], "INTEGRITY_VERIFIED")
        self.assertEqual(body["evaluation_id"], cert["evaluation_id"])
        self.assertEqual(body["key_id"], cert["key_id"])

    @patch("src.threat_intelligence.epss_client.EPSSClient.get_score", new=_mock_epss_score)
    def test_03_tampering_payload_mismatch_replay_and_deleted_record_fail(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM08 Tamper Org", role="ADMIN")
        analysis_a = self._run_analyze(hdrs, cve_id="CVE-2024-6001")
        analysis_b = self._run_analyze(hdrs, cve_id="CVE-2024-6002")
        cert_a = analysis_a["pqc_audit_certificate"]
        cert_b = analysis_b["pqc_audit_certificate"]

        # A) Signature bit flip -> TAMPER_DETECTED
        flipped = cert_a["digital_signature"][:-1] + ("0" if cert_a["digital_signature"][-1] != "0" else "1")
        r_flip = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={"canonical_report_hash": cert_a["canonical_report_hash"], "digital_signature": flipped},
        )
        self.assertFalse(r_flip.json()["verified"])
        self.assertEqual(r_flip.json()["status"], "TAMPER_DETECTED")

        # B) Mismatched CVE ID -> PAYLOAD_MISMATCH
        r_cve = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert_a["canonical_report_hash"],
                "digital_signature": cert_a["digital_signature"],
                "cve_id": "CVE-2024-9999",
            },
        )
        self.assertFalse(r_cve.json()["verified"])
        self.assertEqual(r_cve.json()["status"], "PAYLOAD_MISMATCH")

        # C) Tampered report_payload -> PAYLOAD_MISMATCH
        tampered_payload = dict(analysis_a)
        tampered_payload["contextual_risk"] = dict(analysis_a["contextual_risk"], risk_score=0.05)
        r_pay = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert_a["canonical_report_hash"],
                "digital_signature": cert_a["digital_signature"],
                "report_payload": tampered_payload,
            },
        )
        self.assertFalse(r_pay.json()["verified"])
        self.assertEqual(r_pay.json()["status"], "PAYLOAD_MISMATCH")

        # D) Replay certificate A against evaluation B -> RECORD_NOT_FOUND
        r_rep = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert_a["canonical_report_hash"],
                "digital_signature": cert_a["digital_signature"],
                "evaluation_id": cert_b["evaluation_id"],
            },
        )
        self.assertFalse(r_rep.json()["verified"])
        self.assertEqual(r_rep.json()["status"], "RECORD_NOT_FOUND")

        # E) Unpersisted direct HMAC certificate rejected by API DB check
        direct_cert = PQCSubsystem().generate_signed_audit_certificate({"cve_id": "CVE-2024-FAKE", "score": 0.9})
        r_unpersisted = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": direct_cert["canonical_report_hash"],
                "digital_signature": direct_cert["digital_signature"],
            },
        )
        self.assertFalse(r_unpersisted.json()["verified"])
        self.assertEqual(r_unpersisted.json()["status"], "RECORD_NOT_FOUND")

        # F) Direct DB row tampering on RiskEvaluationRecord.risk_score caught via evaluation_fingerprint
        db = self.test_db.SessionLocal()
        try:
            ev_b = db.query(RiskEvaluationRecord).filter(RiskEvaluationRecord.id == cert_b["evaluation_id"]).first()
            orig_score = ev_b.risk_score
            ev_b.risk_score = 0.01
            db.commit()
        finally:
            db.close()

        r_db_tamper = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert_b["canonical_report_hash"],
                "digital_signature": cert_b["digital_signature"],
            },
        )
        self.assertFalse(r_db_tamper.json()["verified"])
        self.assertEqual(r_db_tamper.json()["status"], "TAMPER_DETECTED")

        # G) Deleting persisted AuditCertificateRecord fails closed (RECORD_NOT_FOUND)
        db = self.test_db.SessionLocal()
        try:
            ev_b = db.query(RiskEvaluationRecord).filter(RiskEvaluationRecord.id == cert_b["evaluation_id"]).first()
            ev_b.risk_score = orig_score
            db.query(AuditCertificateRecord).filter(
                AuditCertificateRecord.evaluation_id == cert_a["evaluation_id"]
            ).delete()
            db.commit()
        finally:
            db.close()

        r_del = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert_a["canonical_report_hash"],
                "digital_signature": cert_a["digital_signature"],
            },
        )
        self.assertFalse(r_del.json()["verified"])
        self.assertEqual(r_del.json()["status"], "RECORD_NOT_FOUND")

    @patch("src.threat_intelligence.epss_client.EPSSClient.get_score", new=_mock_epss_score)
    def test_04_cross_tenant_verification_is_blocked(self):
        hdrs_a, _ = create_authenticated_headers(self.client, org_name="FM08 Tenant A", role="ADMIN")
        hdrs_b, _ = create_authenticated_headers(self.client, org_name="FM08 Tenant B", role="ADMIN")

        cert_a = self._run_analyze(hdrs_a, cve_id="CVE-2024-7001")["pqc_audit_certificate"]

        # Org B submitting Org A's genuinely signed hash & MAC must fail
        cross_res = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs_b,
            json={
                "canonical_report_hash": cert_a["canonical_report_hash"],
                "digital_signature": cert_a["digital_signature"],
                "cve_id": "CVE-2024-7001",
                "evaluation_id": cert_a["evaluation_id"],
            },
        )
        self.assertEqual(cross_res.status_code, 200)
        self.assertFalse(cross_res.json()["verified"])
        self.assertEqual(cross_res.json()["status"], "RECORD_NOT_FOUND")

    @patch("src.threat_intelligence.epss_client.EPSSClient.get_score", new=_mock_epss_score)
    def test_05_key_rotation_wrong_key_and_production_key_validation(self):
        k1_secret = "k1-very-strong-audit-hmac-key-for-testing-0001"
        k2_secret = "k2-rotated-strong-audit-hmac-key-for-testing-0002"
        wrong_secret = "wrong-key-different-secret-32chars-minimum-0003"

        hdrs, _ = create_authenticated_headers(self.client, org_name="FM08 KeyRot Org", role="ADMIN")

        # Issue under active key k1
        with patch.dict(
            os.environ,
            {
                "AUDIT_HMAC_KEY_ID": "k1",
                "AUDIT_HMAC_KEY": k1_secret,
                "AUDIT_HMAC_PREVIOUS_KEYS": "",
            },
            clear=False,
        ):
            cert_k1 = self._run_analyze(hdrs, cve_id="CVE-2024-8001")["pqc_audit_certificate"]
            self.assertEqual(cert_k1["key_id"], "k1")

        # Rotate to k2 while retaining k1 in AUDIT_HMAC_PREVIOUS_KEYS -> both k1 & k2 verify
        with patch.dict(
            os.environ,
            {
                "AUDIT_HMAC_KEY_ID": "k2",
                "AUDIT_HMAC_KEY": k2_secret,
                "AUDIT_HMAC_PREVIOUS_KEYS": json.dumps({"k1": k1_secret}),
            },
            clear=False,
        ):
            cert_k2 = self._run_analyze(hdrs, cve_id="CVE-2024-8002")["pqc_audit_certificate"]
            self.assertEqual(cert_k2["key_id"], "k2")

            res_k1 = self.client.post(
                "/api/v1/verify-audit",
                headers=hdrs,
                json={
                    "canonical_report_hash": cert_k1["canonical_report_hash"],
                    "digital_signature": cert_k1["digital_signature"],
                },
            )
            self.assertTrue(res_k1.json()["verified"])
            self.assertEqual(res_k1.json()["key_id"], "k1")

            res_k2 = self.client.post(
                "/api/v1/verify-audit",
                headers=hdrs,
                json={
                    "canonical_report_hash": cert_k2["canonical_report_hash"],
                    "digital_signature": cert_k2["digital_signature"],
                },
            )
            self.assertTrue(res_k2.json()["verified"])
            self.assertEqual(res_k2.json()["key_id"], "k2")

        # Retire k1 without listing in PREVIOUS_KEYS -> KEY_NOT_FOUND
        with patch.dict(
            os.environ,
            {
                "AUDIT_HMAC_KEY_ID": "k2",
                "AUDIT_HMAC_KEY": k2_secret,
                "AUDIT_HMAC_PREVIOUS_KEYS": "",
            },
            clear=False,
        ):
            res_missing = self.client.post(
                "/api/v1/verify-audit",
                headers=hdrs,
                json={
                    "canonical_report_hash": cert_k1["canonical_report_hash"],
                    "digital_signature": cert_k1["digital_signature"],
                },
            )
            self.assertFalse(res_missing.json()["verified"])
            self.assertEqual(res_missing.json()["status"], "KEY_NOT_FOUND")

        # Wrong key bound to k1 -> TAMPER_DETECTED
        with patch.dict(
            os.environ,
            {
                "AUDIT_HMAC_KEY_ID": "k1",
                "AUDIT_HMAC_KEY": wrong_secret,
                "AUDIT_HMAC_PREVIOUS_KEYS": "",
            },
            clear=False,
        ):
            res_wrong = self.client.post(
                "/api/v1/verify-audit",
                headers=hdrs,
                json={
                    "canonical_report_hash": cert_k1["canonical_report_hash"],
                    "digital_signature": cert_k1["digital_signature"],
                },
            )
            self.assertFalse(res_wrong.json()["verified"])
            self.assertEqual(res_wrong.json()["status"], "TAMPER_DETECTED")

        # Explicit short/weak AUDIT_HMAC_KEY rejected in production
        with patch.dict(
            os.environ,
            {
                "ENVIRONMENT": "production",
                "ALLOW_INSECURE_DEV_DEFAULTS": "false",
                "JWT_SECRET_KEY": "a-very-strong-production-secret-key-with-more-than-32-chars",
                "AUDIT_HMAC_KEY": "short-bad-key",
                "CORS_ALLOWED_ORIGINS": "https://app.cybersev.example",
            },
            clear=False,
        ):
            with self.assertRaises(ValueError):
                Settings.from_env().validate_configuration()

    def test_06_audit_log_chain_verification_preserves_legacy_and_detects_tamper_and_delete(self):
        hdrs_admin, user_admin = create_authenticated_headers(self.client, org_name="FM08 Chain Org", role="ADMIN")
        hdrs_other, _ = create_authenticated_headers(self.client, org_name="FM08 Chain Other", role="ADMIN")
        org_id = user_admin["org_id"]

        # Create analyst to verify RBAC on /audit-logs/verify
        reg_analyst = self.client.post(
            "/api/v1/auth/users",
            headers=hdrs_admin,
            json={
                "email": "fm08-analyst@example.com",
                "password": "StrongPassword123!",
                "full_name": "FM08 Analyst",
                "role": "SECURITY_ANALYST",
            },
        )
        self.assertEqual(reg_analyst.status_code, 201, reg_analyst.text)
        tok_analyst = self.client.post(
            "/api/v1/auth/login",
            json={"email": "fm08-analyst@example.com", "password": "StrongPassword123!"},
        ).json()["access_token"]
        self.assertEqual(
            self.client.get(
                "/api/v1/audit-logs/verify",
                headers={"Authorization": f"Bearer {tok_analyst}"},
            ).status_code,
            403,
        )

        # Verify historical legacy rows placed BEFORE signed entries remain preserved cleanly
        db = self.test_db.SessionLocal()
        try:
            legacy_org = "org-fm08-legacy-hist"
            from backend.app.db.models import OrganizationRecord

            if db.query(OrganizationRecord).filter(OrganizationRecord.id == legacy_org).first() is None:
                db.add(
                    OrganizationRecord(
                        id=legacy_org,
                        name="FM08 Legacy Hist Org",
                        slug="fm08-legacy-hist",
                        is_active=True,
                        created_at=time.time(),
                    )
                )
                db.flush()
            db.add(
                AuditLogRecord(
                    org_id=legacy_org,
                    action="LEGACY_IMPORT",
                    resource_type="system",
                    resource_id="hist-1",
                    metadata_json='{"note": "historical pre-FM08 record"}',
                    event_type="LEGACY_IMPORT",
                    details_json='{"note": "historical pre-FM08 record"}',
                    timestamp=1700000000.0,
                )
            )
            db.commit()

            legacy_res = verify_org_audit_log_chain(db, legacy_org)
            self.assertTrue(legacy_res["verified"])
            self.assertEqual(legacy_res["status"], "LEGACY_ONLY")
            self.assertEqual(legacy_res["legacy_unsigned_records"], 1)

            # Appending new chained V2 audit records after legacy boundary verifies cleanly
            r1 = record_audit_event(db, legacy_org, "EVENT_ONE", "finding", "f-1", metadata={"step": 1})
            r2 = record_audit_event(db, legacy_org, "EVENT_TWO", "finding", "f-2", metadata={"step": 2})
            r3 = record_audit_event(db, legacy_org, "EVENT_THREE", "finding", "f-3", metadata={"step": 3})

            ok_chain = verify_org_audit_log_chain(db, legacy_org)
            self.assertTrue(ok_chain["verified"])
            self.assertEqual(ok_chain["status"], "CHAIN_VERIFIED")
            self.assertEqual(ok_chain["legacy_unsigned_records"], 1)
            self.assertEqual(ok_chain["signed_records_checked"], 3)

            # Tamper r1's action directly -> TAMPER_DETECTED
            orig_action = r1.action
            r1.action = "TAMPERED_ACTION"
            db.commit()
            tamper_res = verify_org_audit_log_chain(db, legacy_org)
            self.assertFalse(tamper_res["verified"])
            self.assertEqual(tamper_res["status"], "TAMPER_DETECTED")
            self.assertIn(r1.id, tamper_res["tampered_record_ids"])

            # Restore r1, delete middle r2 -> broken chain detected on r3
            r1.action = orig_action
            db.delete(r2)
            db.commit()
            del_res = verify_org_audit_log_chain(db, legacy_org)
            self.assertFalse(del_res["verified"])
            self.assertEqual(del_res["status"], "TAMPER_DETECTED")
            self.assertIn(r3.id, del_res["broken_chain_record_ids"])
        finally:
            db.close()

        # Verify live org's audit chain via HTTP endpoint
        chain_http = self.client.get("/api/v1/audit-logs/verify", headers=hdrs_admin)
        self.assertEqual(chain_http.status_code, 200)
        self.assertTrue(chain_http.json()["verified"])
        self.assertEqual(chain_http.json()["org_id"], org_id)
        self.assertGreaterEqual(chain_http.json()["signed_records_checked"], 1)

        # Other org's verification is strictly scoped to other org
        other_http = self.client.get("/api/v1/audit-logs/verify", headers=hdrs_other)
        self.assertEqual(other_http.status_code, 200)
        self.assertNotEqual(other_http.json()["org_id"], org_id)

    def test_07_postgresql_float_precision_loss_reproduction_and_canonical_timestamps(self):
        from sqlalchemy.dialects import postgresql
        from sqlalchemy.schema import CreateTable
        from backend.app.db.models import OrganizationRecord
        from backend.app.services.audit_service import (
            _compute_audit_entry_hash,
            canonical_audit_timestamp,
        )

        # 1) DDL compiles timestamp columns to 64-bit IEEE-754 FLOAT(53) on PostgreSQL
        pg_log_ddl = str(CreateTable(AuditLogRecord.__table__).compile(dialect=postgresql.dialect()))
        pg_cert_ddl = str(CreateTable(AuditCertificateRecord.__table__).compile(dialect=postgresql.dialect()))
        self.assertIn("FLOAT(53)", pg_log_ddl)
        self.assertIn("signed_at_timestamp FLOAT(53)", pg_cert_ddl)

        # 2) Reproduce the exact PostgreSQL 15-significant-digit truncation defect for 6-decimal timestamps
        raw_6dec = 1798784236.126634  # 16 significant digits (like production epoch timestamps)
        pg_15_roundtrip = float(f"{raw_6dec:.15g}")
        self.assertNotEqual(round(pg_15_roundtrip, 6), raw_6dec)
        self.assertNotEqual(f"{pg_15_roundtrip:.6f}", f"{raw_6dec:.6f}")

        # 3) Canonical millisecond timestamps remain 100% identical across PostgreSQL 15-digit round-tripping
        db = self.test_db.SessionLocal()
        org_pg = "org-fm08-pg-precision"
        try:
            if db.query(OrganizationRecord).filter(OrganizationRecord.id == org_pg).first() is None:
                db.add(
                    OrganizationRecord(
                        id=org_pg,
                        name="FM08 PG Precision Org",
                        slug="fm08-pg-precision",
                        is_active=True,
                        created_at=time.time(),
                    )
                )
                db.commit()

            created_rows = []
            for idx in range(25):
                simulated_now = 1798784236.0 + idx * 0.137459
                with patch("backend.app.services.audit_service.time.time", return_value=simulated_now):
                    row = record_audit_event(
                        db,
                        org_pg,
                        f"PG_EVENT_{idx}",
                        "finding",
                        f"f-{idx}",
                        metadata={"step": idx},
                    )
                    self.assertIsNotNone(row)
                    created_rows.append(row.id)

            # Simulate PostgreSQL extra_float_digits=0 (15 significant decimal digits) on every stored row
            for row in db.query(AuditLogRecord).filter(AuditLogRecord.org_id == org_pg).all():
                row.timestamp = float(f"{float(row.timestamp):.15g}")
            db.commit()

            pg_chain = verify_org_audit_log_chain(db, org_pg)
            self.assertTrue(pg_chain["verified"], pg_chain)
            self.assertEqual(pg_chain["status"], "CHAIN_VERIFIED")
            self.assertEqual(pg_chain["signed_records_checked"], 25)
            self.assertEqual(pg_chain["tampered_record_ids"], [])
            self.assertEqual(pg_chain["broken_chain_record_ids"], [])
        finally:
            db.close()

        # 4) Verify /analyze + AuditCertificateRecord survives PostgreSQL 15-digit round-tripping
        hdrs_pg, _ = create_authenticated_headers(self.client, org_name="FM08 PG Cert Org", role="ADMIN")
        with patch("src.threat_intelligence.epss_client.EPSSClient.get_score", new=_mock_epss_score):
            for idx in range(3):
                simulated_now = 1798784300.0 + idx * 0.456789
                with patch("backend.app.services.audit_service.time.time", return_value=simulated_now), patch(
                    "backend.app.services.pqc_service.time.time", return_value=simulated_now
                ):
                    analysis = self._run_analyze(hdrs_pg, cve_id=f"CVE-2024-910{idx}")
                cert = analysis["pqc_audit_certificate"]
                self.assertEqual(cert["signed_at_timestamp"], canonical_audit_timestamp(simulated_now))

                db = self.test_db.SessionLocal()
                try:
                    cert_rec = (
                        db.query(AuditCertificateRecord)
                        .filter(AuditCertificateRecord.id == cert["certificate_id"])
                        .first()
                    )
                    cert_rec.signed_at_timestamp = float(f"{float(cert_rec.signed_at_timestamp):.15g}")
                    db.commit()
                finally:
                    db.close()

                ok_res = self.client.post(
                    "/api/v1/verify-audit",
                    headers=hdrs_pg,
                    json={
                        "canonical_report_hash": cert["canonical_report_hash"],
                        "digital_signature": cert["digital_signature"],
                        "cve_id": f"CVE-2024-910{idx}",
                        "evaluation_id": cert["evaluation_id"],
                        "report_payload": analysis,
                        "verification_mode": "full_report",
                    },
                ).json()
                self.assertTrue(ok_res["verified"], ok_res)
                self.assertEqual(ok_res["status"], "INTEGRITY_VERIFIED")

                # Confirm tampered payload and fabricated sig still fail strictly
                tampered_pay = dict(analysis)
                tampered_pay["ml_severity_prediction"] = dict(
                    analysis["ml_severity_prediction"], predicted_severity="LOW"
                )
                tamper_res = self.client.post(
                    "/api/v1/verify-audit",
                    headers=hdrs_pg,
                    json={
                        "canonical_report_hash": cert["canonical_report_hash"],
                        "digital_signature": cert["digital_signature"],
                        "report_payload": tampered_pay,
                        "verification_mode": "full_report",
                    },
                ).json()
                self.assertFalse(tamper_res["verified"])
                self.assertEqual(tamper_res["status"], "PAYLOAD_MISMATCH")

                fake_res = self.client.post(
                    "/api/v1/verify-audit",
                    headers=hdrs_pg,
                    json={
                        "canonical_report_hash": "a" * 64,
                        "digital_signature": f"HMAC-SHA512:v3:k1:{'b' * 128}",
                        "verification_mode": "certificate_only",
                    },
                ).json()
                self.assertFalse(fake_res["verified"])
                self.assertEqual(fake_res["status"], "RECORD_NOT_FOUND")

        # Sanity-check _compute_audit_entry_hash stays deterministic for canonical timestamps
        self.assertEqual(
            _compute_audit_entry_hash(
                org_id="o1",
                user_id="u1",
                action="A",
                resource_type="r",
                resource_id="1",
                cve_id=None,
                asset_id=None,
                ip_address=None,
                metadata_json="{}",
                timestamp=canonical_audit_timestamp(1798784236.126634),
                prev_chain_hash="GENESIS",
            ),
            _compute_audit_entry_hash(
                org_id="o1",
                user_id="u1",
                action="A",
                resource_type="r",
                resource_id="1",
                cve_id=None,
                asset_id=None,
                ip_address=None,
                metadata_json="{}",
                timestamp=float(f"{canonical_audit_timestamp(1798784236.126634):.15g}"),
                prev_chain_hash="GENESIS",
            ),
        )

    @patch("src.threat_intelligence.epss_client.EPSSClient.get_score", new=_mock_epss_score)
    def test_08_canonical_timestamps_preserve_historical_and_detect_millisecond_tamper(self):
        from backend.app.core.config import resolve_runtime_audit_keys
        from backend.app.db.models import OrganizationRecord
        from backend.app.services.audit_service import _compute_audit_entry_hash, _compute_audit_log_hmac

        # 1) Historical pre-fix 6-decimal SQLite audit log row remains valid
        db = self.test_db.SessionLocal()
        org_hist6 = "org-fm08-hist-6dec"
        try:
            if db.query(OrganizationRecord).filter(OrganizationRecord.id == org_hist6).first() is None:
                db.add(
                    OrganizationRecord(
                        id=org_hist6,
                        name="FM08 Hist 6Dec",
                        slug="fm08-hist-6dec",
                        is_active=True,
                        created_at=time.time(),
                    )
                )
                db.commit()

            key_id, secret, _ = resolve_runtime_audit_keys()
            hist_ts = 1700000123.456789
            meta_str = '{"legacy_6dec": true}'
            eh = _compute_audit_entry_hash(
                org_id=org_hist6,
                user_id=None,
                action="HIST_6DEC",
                resource_type="system",
                resource_id="h6",
                cve_id=None,
                asset_id=None,
                ip_address=None,
                metadata_json=meta_str,
                timestamp=hist_ts,
                prev_chain_hash="GENESIS",
            )
            rh = _compute_audit_log_hmac(secret, key_id, "GENESIS", eh)
            db.add(
                AuditLogRecord(
                    org_id=org_hist6,
                    action="HIST_6DEC",
                    resource_type="system",
                    resource_id="h6",
                    metadata_json=meta_str,
                    event_type="HIST_6DEC",
                    details_json=json.dumps(
                        {
                            "metadata": {"legacy_6dec": True},
                            "integrity": {
                                "version": 2,
                                "alg": "HMAC-SHA512",
                                "key_id": key_id,
                                "prev_chain_hash": "GENESIS",
                                "entry_hash": eh,
                                "hmac": rh,
                            },
                        }
                    ),
                    timestamp=hist_ts,
                )
            )
            db.commit()

            # Appending a new millisecond-precision row on top verifies cleanly
            new_row = record_audit_event(db, org_hist6, "NEW_EVENT", "system", "n1")
            res_ok = verify_org_audit_log_chain(db, org_hist6)
            self.assertTrue(res_ok["verified"], res_ok)
            self.assertEqual(res_ok["signed_records_checked"], 2)

            # Tampering new_row.timestamp by just 1ms (0.001s) must be caught
            new_row.timestamp = round(float(new_row.timestamp) + 0.001, 3)
            db.commit()
            res_tamper = verify_org_audit_log_chain(db, org_hist6)
            self.assertFalse(res_tamper["verified"])
            self.assertEqual(res_tamper["status"], "TAMPER_DETECTED")
            self.assertIn(new_row.id, res_tamper["tampered_record_ids"])
        finally:
            db.close()

        # 2) Tampering AuditCertificateRecord.signed_at_timestamp by 1ms fails with TAMPER_DETECTED
        hdrs, _ = create_authenticated_headers(self.client, org_name="FM08 Cert MS Tamper", role="ADMIN")
        analysis = self._run_analyze(hdrs, cve_id="CVE-2024-9201")
        cert = analysis["pqc_audit_certificate"]

        db = self.test_db.SessionLocal()
        try:
            cert_rec = (
                db.query(AuditCertificateRecord)
                .filter(AuditCertificateRecord.id == cert["certificate_id"])
                .first()
            )
            cert_rec.signed_at_timestamp = round(float(cert_rec.signed_at_timestamp) + 0.001, 3)
            db.commit()
        finally:
            db.close()

        r_cert_tamper = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert["canonical_report_hash"],
                "digital_signature": cert["digital_signature"],
            },
        ).json()
        self.assertFalse(r_cert_tamper["verified"])
        self.assertEqual(r_cert_tamper["status"], "TAMPER_DETECTED")


if __name__ == "__main__":
    unittest.main()
