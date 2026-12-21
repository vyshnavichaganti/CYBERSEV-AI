import copy
import datetime
import decimal
import hashlib
import hmac
import json
import os
import sqlite3
import subprocess
import tempfile
import uuid
from unittest.mock import patch
import unittest

import rfc8785
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from backend.app.core.config import resolve_runtime_audit_keys
from backend.app.db.models import AuditCertificateRecord, RiskEvaluationRecord
from backend.app.main import app
from backend.app.services.pqc_service import (
    CANONICALIZATION_VERSION_JCS,
    CANONICALIZATION_VERSION_LEGACY,
    PQCSubsystem,
    compute_canonical_report_hash,
    compute_evaluation_fingerprint,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _mock_epss_score(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "epss_score": 0.0,
        "epss_percentile": 0.0,
        "source": "FM08B_TEST_FIXTURE",
        "status": "AVAILABLE_CACHED",
        "is_live_data": False,
        "fetched_at": "2026-12-10T00:00:00Z",
    }


def _hmac_sha512_hex(secret: str, message: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha512).hexdigest()


class TestFM08BCanonicalization(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()

    def test_01_alembic_0008_labels_existing_certs_as_legacy_and_downgrades_cleanly(self):
        fd, mig_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            cfg = Config(os.path.abspath("alembic.ini"))
            cfg.set_main_option("sqlalchemy.url", f"sqlite:///{mig_db}")
            command.upgrade(cfg, "0007_fm16_tenant_asset_uniqueness")

            conn = sqlite3.connect(mig_db)
            conn.execute(
                "INSERT INTO organizations (id, name, slug, is_active, created_at) "
                "VALUES ('org-leg', 'Legacy Org', 'leg-org', 1, 1700000000.0)"
            )
            conn.execute(
                "INSERT INTO risk_evaluations (id, org_id, cve_id, predicted_severity, confidence, risk_score, risk_band, priority, created_at) "
                "VALUES (77, 'org-leg', 'CVE-2023-1000', 'HIGH', 0.9, 0.7, 'HIGH', 'ATTEND', 1700000000.0)"
            )
            conn.execute(
                "INSERT INTO audit_certificates (id, org_id, evaluation_id, cve_id, canonical_report_hash, digital_signature, key_id, algorithm, signed_at_timestamp, is_post_quantum_signature, status, created_at) "
                "VALUES ('cert-leg-1', 'org-leg', 77, 'CVE-2023-1000', '" + "a" * 64 + "', 'HMAC-SHA512:v2:k1:" + "b" * 128 + "', 'k1', 'HMAC-SHA512', 1700000000.0, 0, 'VALID_AUDIT_CERTIFICATE', 1700000000.0)"
            )
            conn.commit()
            conn.close()

            command.upgrade(cfg, "head")
            conn = sqlite3.connect(mig_db)
            cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_certificates)").fetchall()}
            self.assertIn("canonicalization_version", cols)
            ver = conn.execute("SELECT canonicalization_version FROM audit_certificates WHERE id='cert-leg-1'").fetchone()[0]
            self.assertEqual(ver, CANONICALIZATION_VERSION_LEGACY)
            conn.close()

            command.downgrade(cfg, "0007_fm16_tenant_asset_uniqueness")
            conn = sqlite3.connect(mig_db)
            cols_after = {r[1] for r in conn.execute("PRAGMA table_info(audit_certificates)").fetchall()}
            self.assertNotIn("canonicalization_version", cols_after)
            conn.close()
        finally:
            if os.path.exists(mig_db):
                os.unlink(mig_db)

    def test_02_numeric_equivalence_float_int_and_negative_zero(self):
        # 1. Python float 1.0 == JS integer 1 under RFC 8785 JCS
        h_float = compute_canonical_report_hash({"cve_id": "CVE-2024-1", "score": 1.0})
        h_int = compute_canonical_report_hash({"cve_id": "CVE-2024-1", "score": 1})
        self.assertEqual(h_float, h_int)

        # 2. Negative zero (-0.0) == 0.0 == 0 under RFC 8785 JCS
        h_neg_zero = compute_canonical_report_hash({"cve_id": "CVE-2024-1", "score": -0.0})
        h_pos_zero = compute_canonical_report_hash({"cve_id": "CVE-2024-1", "score": 0.0})
        h_int_zero = compute_canonical_report_hash({"cve_id": "CVE-2024-1", "score": 0})
        self.assertEqual(h_neg_zero, h_pos_zero)
        self.assertEqual(h_pos_zero, h_int_zero)
        self.assertNotEqual(h_float, h_pos_zero)

    def test_03_nested_null_vs_missing_and_certificate_exclusion(self):
        # 3. Nested null MUST be preserved explicitly and remain distinct from missing key per RFC 8785
        with_nested_null = {"cve_id": "CVE-2024-2", "nested": {"asset_id": None, "criticality": 0.5}}
        with_missing_nested = {"cve_id": "CVE-2024-2", "nested": {"criticality": 0.5}}
        self.assertNotEqual(
            compute_canonical_report_hash(with_nested_null),
            compute_canonical_report_hash(with_missing_nested),
        )

        # 10. Top-level pqc_audit_certificate (present, tampered, null) and top-level None schema placeholders excluded
        base = {"cve_id": "CVE-2024-2", "nested": {"a": 1, "b": None}, "cwe_details": None}
        omitted_top_none = {"cve_id": "CVE-2024-2", "nested": {"a": 1, "b": None}}
        with_cert = {
            **base,
            "pqc_audit_certificate": {
                "canonical_report_hash": "0" * 64,
                "digital_signature": "tampered",
                "extra": [1, 2, 3],
            },
        }
        with_null_cert = {**base, "pqc_audit_certificate": None}
        h_base = compute_canonical_report_hash(base)
        self.assertEqual(compute_canonical_report_hash(omitted_top_none), h_base)
        self.assertEqual(compute_canonical_report_hash(with_cert), h_base)
        self.assertEqual(compute_canonical_report_hash(with_null_cert), h_base)

    def test_04_unicode_non_ascii_and_nested_dict_array_order(self):
        # 4. Unicode / non-ASCII text serialized deterministically as raw UTF-8 per RFC 8785
        p_u1 = {
            "cve_id": "CVE-2024-3",
            "title": "Café 🚀 Ω résumé — 脆弱性",
            "meta": {"b": 2, "a": 1, "arr": [{"z": 1, "a": "αβγ"}, {"k": "✓"}]},
        }
        p_u2 = {
            "meta": {"arr": [{"a": "αβγ", "z": 1}, {"k": "✓"}], "a": 1, "b": 2},
            "title": "Café 🚀 Ω résumé — 脆弱性",
            "cve_id": "CVE-2024-3",
        }
        self.assertEqual(compute_canonical_report_hash(p_u1), compute_canonical_report_hash(p_u2))

        # Verify raw UTF-8 bytes match RFC 8785 digest directly (not \uXXXX escaped)
        expected_bytes = rfc8785.dumps(p_u1)
        self.assertIn("Café 🚀 Ω résumé".encode("utf-8"), expected_bytes)
        self.assertEqual(compute_canonical_report_hash(p_u1), hashlib.sha256(expected_bytes).hexdigest())

        # 8 & 9. Array order sensitivity
        p_reordered_arr = copy.deepcopy(p_u1)
        p_reordered_arr["meta"]["arr"] = list(reversed(p_reordered_arr["meta"]["arr"]))
        self.assertNotEqual(compute_canonical_report_hash(p_u1), compute_canonical_report_hash(p_reordered_arr))

    def test_05_reject_mixed_keys_unsupported_objects_and_nonfinite_floats(self):
        # 5. Mixed / non-string dictionary keys rejected
        for bad_keys in (
            {1: "a", "1": "b"},
            {"nested": {1: "a", "1": "b"}},
            {1: "only_int_key"},
            {"nested": {True: "bool_key"}},
        ):
            with self.assertRaises((rfc8785.CanonicalizationError, ValueError)):
                compute_canonical_report_hash(bad_keys)

        # 6. UUID and other unsupported Python objects rejected (no default=str)
        for bad_obj in (
            {"x": uuid.uuid4()},
            {"x": datetime.datetime.now(datetime.timezone.utc)},
            {"x": decimal.Decimal("1.23")},
            {"x": {1, 2, 3}},
            {"x": b"raw-bytes"},
            {"x": object()},
        ):
            with self.assertRaises((rfc8785.CanonicalizationError, ValueError)):
                compute_canonical_report_hash(bad_obj)

        # 7. NaN, +Infinity, -Infinity rejected
        for nonfinite in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises((rfc8785.CanonicalizationError, ValueError)):
                compute_canonical_report_hash({"score": nonfinite})

    @patch("src.threat_intelligence.epss_client.EPSSClient.get_score", new=_mock_epss_score)
    def test_06_verification_contract_modes_tampered_and_missing_payload(self):
        hdrs, _ = create_authenticated_headers(self.client, org_name="FM08B Contract Org", role="ADMIN")
        r = self.client.post(
            "/api/v1/analyze",
            headers=hdrs,
            json={
                "cve_id": "CVE-2024-8801",
                "description": "Buffer overflow in TLS handshake parser allows remote code execution.",
                "epss_score": 0.0,
                "asset_criticality": 1.0,
            },
        )
        self.assertEqual(r.status_code, 200, r.text)
        report = r.json()
        cert = report["pqc_audit_certificate"]
        self.assertEqual(cert["canonicalization_version"], CANONICALIZATION_VERSION_JCS)
        self.assertTrue(cert["digital_signature"].startswith("HMAC-SHA512:v3:"))

        # 12a. verification_mode="full_report" WITHOUT report_payload MUST fail closed
        r_missing_full = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert["canonical_report_hash"],
                "digital_signature": cert["digital_signature"],
                "verification_mode": "full_report",
            },
        ).json()
        self.assertFalse(r_missing_full["verified"])
        self.assertEqual(r_missing_full["status"], "REPORT_PAYLOAD_REQUIRED")
        self.assertFalse(r_missing_full["report_payload_verified"])

        # 12b. certificate_only / default without report_payload explicitly marks scope & report_payload_verified=False
        r_cert_only = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert["canonical_report_hash"],
                "digital_signature": cert["digital_signature"],
            },
        ).json()
        self.assertTrue(r_cert_only["verified"])
        self.assertEqual(r_cert_only["status"], "INTEGRITY_VERIFIED")
        self.assertEqual(r_cert_only["verification_scope"], "CERTIFICATE_ONLY")
        self.assertFalse(r_cert_only["report_payload_verified"])
        self.assertEqual(r_cert_only["canonicalization_version"], CANONICALIZATION_VERSION_JCS)

        # 11. Tampered report_payload MUST fail under full_report & auto modes
        tampered = copy.deepcopy(report)
        tampered["contextual_risk"]["risk_score"] = 0.01
        r_tampered = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert["canonical_report_hash"],
                "digital_signature": cert["digital_signature"],
                "report_payload": tampered,
                "verification_mode": "full_report",
            },
        ).json()
        self.assertFalse(r_tampered["verified"])
        self.assertEqual(r_tampered["status"], "PAYLOAD_MISMATCH")
        self.assertFalse(r_tampered["report_payload_verified"])

        # Direct verification with db=None MUST fail closed if org_id or require_persisted_record=True is given
        unbound_blocked = PQCSubsystem().verify_audit_certificate(
            cert["canonical_report_hash"],
            cert["digital_signature"],
            db=None,
            org_id="org-any",
        )
        self.assertFalse(unbound_blocked["verified"])
        self.assertEqual(unbound_blocked["status"], "DB_REQUIRED")

        req_persisted_blocked = PQCSubsystem().verify_audit_certificate(
            cert["canonical_report_hash"],
            cert["digital_signature"],
            db=None,
            require_persisted_record=True,
        )
        self.assertFalse(req_persisted_blocked["verified"])
        self.assertEqual(req_persisted_blocked["status"], "DB_REQUIRED")

    @patch("src.threat_intelligence.epss_client.EPSSClient.get_score", new=_mock_epss_score)
    def test_07_legacy_v2_certificate_compatibility_and_cross_tenant_block(self):
        # 13. Legacy FM-08 v2 certificate continues to verify ONLY under legacy-json-v1,
        # and is never silently reclassified as rfc8785-jcs-v1.
        hdrs_a, user_a = create_authenticated_headers(self.client, org_name="FM08B Legacy Org A", role="ADMIN")
        hdrs_b, _ = create_authenticated_headers(self.client, org_name="FM08B Legacy Org B", role="ADMIN")

        legacy_payload = {
            "cve_id": "CVE-2023-25690",
            "input_metadata": {"asset_criticality": 1.0, "title": "Café legacy"},
            "contextual_risk": {"risk_score": 0.8},
        }
        legacy_hash = compute_canonical_report_hash(
            legacy_payload,
            canonicalization_version=CANONICALIZATION_VERSION_LEGACY,
        )
        jcs_hash = compute_canonical_report_hash(
            legacy_payload,
            canonicalization_version=CANONICALIZATION_VERSION_JCS,
        )
        self.assertNotEqual(legacy_hash, jcs_hash)

        key_id, secret, _ = resolve_runtime_audit_keys()
        db = self.test_db.SessionLocal()
        try:
            ev = RiskEvaluationRecord(
                org_id=user_a["org_id"],
                cve_id="CVE-2023-25690",
                predicted_severity="HIGH",
                confidence=0.9,
                risk_score=0.8,
                risk_band="HIGH",
                priority="ATTEND",
            )
            db.add(ev)
            db.flush()
            db.refresh(ev)
            fp = compute_evaluation_fingerprint(ev)
            ts = 1700000123.456789
            msg_v2 = PQCSubsystem._build_org_eval_mac_message(
                key_id=key_id,
                org_id=user_a["org_id"],
                evaluation_id=ev.id,
                cve_id="CVE-2023-25690",
                asset_id=None,
                eval_fingerprint=fp,
                signed_at_timestamp=ts,
                canonical_report_hash=legacy_hash,
            )
            sig_v2 = f"HMAC-SHA512:v2:{key_id}:{_hmac_sha512_hex(secret, msg_v2)}"
            db.add(
                AuditCertificateRecord(
                    id="cert-legacy-fm08b",
                    org_id=user_a["org_id"],
                    user_id=user_a["id"],
                    evaluation_id=ev.id,
                    cve_id="CVE-2023-25690",
                    asset_id=None,
                    evaluation_fingerprint=fp,
                    canonical_report_hash=legacy_hash,
                    digital_signature=sig_v2,
                    key_id=key_id,
                    algorithm="HMAC-SHA512 over Canonical SHA-256 Digest + Bound Record Metadata (Non-PQC Symmetric MAC)",
                    canonicalization_version=CANONICALIZATION_VERSION_LEGACY,
                    signed_at_timestamp=ts,
                    is_post_quantum_signature=False,
                    status="VALID_AUDIT_CERTIFICATE",
                    created_at=ts,
                )
            )
            db.commit()
        finally:
            db.close()

        # Exact legacy payload verifies with explicit LEGACY status & legacy canonicalization_version
        r_leg_ok = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs_a,
            json={
                "canonical_report_hash": legacy_hash,
                "digital_signature": sig_v2,
                "report_payload": legacy_payload,
                "verification_mode": "full_report",
            },
        ).json()
        self.assertTrue(r_leg_ok["verified"])
        self.assertEqual(r_leg_ok["status"], "INTEGRITY_VERIFIED_LEGACY")
        self.assertEqual(r_leg_ok["canonicalization_version"], CANONICALIZATION_VERSION_LEGACY)
        self.assertTrue(r_leg_ok["report_payload_verified"])

        # JS-integer round-tripped payload (1 instead of 1.0) on legacy v2 fails rather than silently promoting to JCS
        js_altered_legacy = copy.deepcopy(legacy_payload)
        js_altered_legacy["input_metadata"]["asset_criticality"] = 1
        r_leg_js = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs_a,
            json={
                "canonical_report_hash": legacy_hash,
                "digital_signature": sig_v2,
                "report_payload": js_altered_legacy,
                "verification_mode": "full_report",
            },
        ).json()
        self.assertFalse(r_leg_js["verified"])
        self.assertEqual(r_leg_js["status"], "PAYLOAD_MISMATCH")

        # Unauthenticated legacy static-prefix record is never marked verified
        r_static_bad = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs_a,
            json={
                "canonical_report_hash": legacy_hash,
                "digital_signature": "SHA512-INTEGRITY-TAG:unkeyed-legacy-tag",
            },
        ).json()
        self.assertFalse(r_static_bad["verified"])
        self.assertEqual(r_static_bad["status"], "TAMPER_DETECTED")

        # 14. Cross-tenant verification blocked
        r_cross = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs_b,
            json={
                "canonical_report_hash": legacy_hash,
                "digital_signature": sig_v2,
                "report_payload": legacy_payload,
                "verification_mode": "full_report",
            },
        ).json()
        self.assertFalse(r_cross["verified"])
        self.assertEqual(r_cross["status"], "RECORD_NOT_FOUND")

    @patch("src.threat_intelligence.epss_client.EPSSClient.get_score", new=_mock_epss_score)
    def test_08_end_to_end_javascript_json_roundtrip_verification(self):
        # 15. End-to-end frontend-style Node.js JSON.parse/JSON.stringify round-trip
        hdrs, _ = create_authenticated_headers(self.client, org_name="FM08B JS Interop Org", role="ADMIN")
        r = self.client.post(
            "/api/v1/analyze",
            headers=hdrs,
            json={
                "cve_id": "CVE-2024-9901",
                "description": "Remote command injection via crafted UTF-8 Café header in HTTP proxy.",
                "epss_score": 0.0,
                "asset_criticality": 1.0,
            },
        )
        self.assertEqual(r.status_code, 200, r.text)
        report = r.json()
        cert = report["pqc_audit_certificate"]

        # Pass exact Python AnalyzeResponse JSON through real Node.js JSON.parse -> JSON.stringify
        proc = subprocess.run(
            ["node", "-e", "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>process.stdout.write(JSON.stringify(JSON.parse(d))));"],
            input=json.dumps(report, ensure_ascii=False).encode("utf-8"),
            capture_output=True,
            check=True,
        )
        js_roundtripped_report = json.loads(proc.stdout.decode("utf-8"))
        # Confirm JS turned 1.0 / 0.0 whole-number floats into integers when re-parsed by Python json
        self.assertIs(type(js_roundtripped_report["input_metadata"]["asset_criticality"]), int)

        v_res = self.client.post(
            "/api/v1/verify-audit",
            headers=hdrs,
            json={
                "canonical_report_hash": cert["canonical_report_hash"],
                "digital_signature": cert["digital_signature"],
                "cve_id": report["cve_id"],
                "evaluation_id": cert["evaluation_id"],
                "report_payload": js_roundtripped_report,
                "verification_mode": "full_report",
            },
        ).json()
        self.assertTrue(v_res["verified"], v_res)
        self.assertEqual(v_res["status"], "INTEGRITY_VERIFIED")
        self.assertEqual(v_res["canonicalization_version"], CANONICALIZATION_VERSION_JCS)
        self.assertEqual(v_res["verification_scope"], "FULL_REPORT_AND_CERTIFICATE")
        self.assertTrue(v_res["report_payload_verified"])


if __name__ == "__main__":
    unittest.main()
