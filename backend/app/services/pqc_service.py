import hashlib
import hmac
import json
import os
import re
import time
import uuid
from typing import Any, Dict, Optional

import rfc8785
from sqlalchemy.orm import Session

from backend.app.core.config import resolve_runtime_audit_keys
from backend.app.db.models import AuditCertificateRecord, RiskEvaluationRecord
from backend.app.services.audit_service import canonical_audit_timestamp

CANONICALIZATION_VERSION_JCS = "rfc8785-jcs-v1"
CANONICALIZATION_VERSION_LEGACY = "legacy-json-v1"

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HMAC_V2_SIG_RE = re.compile(r"^HMAC-SHA512:v2:([A-Za-z0-9._-]{1,64}):([0-9a-f]{128})$")
_HMAC_V3_SIG_RE = re.compile(r"^HMAC-SHA512:v3:([A-Za-z0-9._-]{1,64}):([0-9a-f]{128})$")
_VALID_VERIFICATION_MODES = {"auto", "certificate_only", "full_report"}


def _prepare_top_level_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Excludes the top-level embedded certificate envelope and top-level None schema
    placeholders (e.g. optional cwe_details=None added by HTTP AnalyzeResponse serialization)
    while validating that all top-level keys are strings.
    """
    if not isinstance(payload, dict):
        raise rfc8785.CanonicalizationError("Report payload must be a JSON object (dict).")
    out: Dict[str, Any] = {}
    for k, v in payload.items():
        if not isinstance(k, str):
            raise rfc8785.CanonicalizationError("Object keys must be strings.")
        if k != "pqc_audit_certificate" and v is not None:
            out[k] = v
    return out


def _compute_legacy_v1_report_hash(payload: Dict[str, Any]) -> str:
    """
    Legacy FM-08 canonicalizer retained strictly for backward verification of existing
    `legacy-json-v1` (`HMAC-SHA512:v2`) certificates. Never used for new issuance.
    """
    payload_copy = {
        k: v
        for k, v in payload.items()
        if k != "pqc_audit_certificate" and v is not None
    }
    normalized = json.loads(json.dumps(payload_copy, sort_keys=True, separators=(",", ":"), default=str))
    canonical_str = json.dumps(normalized, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()


def compute_canonical_report_hash(
    payload: Dict[str, Any],
    *,
    canonicalization_version: str = CANONICALIZATION_VERSION_JCS,
) -> str:
    """
    Computes canonical SHA-256 digest of a vulnerability analysis report payload.

    - `rfc8785-jcs-v1` (default): Strict RFC 8785 JSON Canonicalization Scheme (JCS)
      via the `rfc8785` library after excluding the top-level `pqc_audit_certificate`
      envelope and top-level `None` schema placeholders. Nested objects/arrays retain
      explicit `null` values, reject non-string/mixed keys, reject `NaN`/`Infinity`,
      reject unsupported Python objects, and format numbers/UTF-8 per RFC 8785.
    - `legacy-json-v1`: Historical FM-08 canonicalizer for verifying pre-FM-08B v2 records only.
    """
    if canonicalization_version == CANONICALIZATION_VERSION_JCS:
        prepared = _prepare_top_level_payload(payload)
        canonical_bytes = rfc8785.dumps(prepared)
        return hashlib.sha256(canonical_bytes).hexdigest()
    if canonicalization_version == CANONICALIZATION_VERSION_LEGACY:
        return _compute_legacy_v1_report_hash(payload)
    raise ValueError(f"Unsupported canonicalization_version: {canonicalization_version}")


def compute_evaluation_fingerprint(eval_record: RiskEvaluationRecord) -> str:
    """Computes deterministic SHA-256 digest over immutable RiskEvaluationRecord fields."""
    canonical = rfc8785.dumps(
        {
            "id": eval_record.id,
            "org_id": eval_record.org_id,
            "cve_id": eval_record.cve_id,
            "asset_id": eval_record.asset_id or "",
            "predicted_severity": eval_record.predicted_severity,
            "risk_score": round(float(eval_record.risk_score), 6),
            "risk_band": eval_record.risk_band,
            "priority": eval_record.priority,
        }
    )
    return hashlib.sha256(canonical).hexdigest()


def _hmac_sha512_hex(secret: str, message: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha512,
    ).hexdigest()


class PQCSubsystem:
    """
    Authenticated Audit Integrity Subsystem (Keyed HMAC-SHA512 over RFC 8785 JCS SHA-256).

    Explicitly discloses that certificates use symmetric server-managed HMAC-SHA512 keys
    (supporting key rotation via key_id) and NOT asymmetric FIPS 204 ML-DSA-65 signatures.
    """

    def __init__(
        self,
        *,
        active_key: Optional[str] = None,
        active_key_id: Optional[str] = None,
        extra_keyring: Optional[Dict[str, str]] = None,
    ):
        self._active_key = active_key
        self._active_key_id = active_key_id
        self._extra_keyring = dict(extra_keyring) if extra_keyring else None
        self.provider_name = "CYBERSEV-AI Authenticated Audit Integrity Subsystem"
        self.canonicalization_version = CANONICALIZATION_VERSION_JCS
        self.signature_algo = (
            "HMAC-SHA512 over RFC 8785 JCS SHA-256 Digest + Bound Record Metadata (Non-PQC Symmetric MAC)"
        )
        self.kem_algo = "SHA-256 / SHA-384 KEM Placeholder (Simulated FIPS 203 Demo)"

    def _keys(self) -> tuple[str, str, Dict[str, str]]:
        return resolve_runtime_audit_keys(
            active_key=self._active_key,
            active_key_id=self._active_key_id,
            extra_keyring=self._extra_keyring,
        )

    def demonstrate_ml_kem_key_exchange(self) -> Dict[str, Any]:
        """Simulated non-PQC KEM demonstration payload preserved for schema compatibility."""
        pk_seed = os.urandom(32).hex()
        shared_secret = hashlib.sha256(
            f"ML-KEM-SS:{pk_seed}:{time.time()}".encode("utf-8")
        ).hexdigest()
        ciphertext = hashlib.sha384(f"ML-KEM-CT:{shared_secret}".encode("utf-8")).hexdigest()

        return {
            "algorithm": self.kem_algo,
            "public_key_fingerprint": f"SIM-KEM-PK:{pk_seed[:16]}...{pk_seed[-8:]}",
            "ciphertext_fingerprint": f"SIM-KEM-CT:{ciphertext[:16]}...{ciphertext[-8:]}",
            "derived_shared_secret": f"{shared_secret[:16]}...{shared_secret[-8:]}",
            "is_post_quantum": False,
            "status": "SIMULATED_KEM_PLACEHOLDER",
        }

    @staticmethod
    def _build_org_eval_mac_message(
        *,
        key_id: str,
        org_id: str,
        evaluation_id: int,
        cve_id: str,
        asset_id: Optional[str],
        eval_fingerprint: Optional[str],
        signed_at_timestamp: float,
        canonical_report_hash: str,
    ) -> str:
        return (
            f"CYBERSEV-AUDIT-CERT-V2|ORG_EVAL|{key_id}|{org_id}|{evaluation_id}|"
            f"{cve_id}|{asset_id or ''}|{eval_fingerprint or ''}|{signed_at_timestamp:.6f}|{canonical_report_hash}"
        )

    @staticmethod
    def _build_direct_mac_message(*, key_id: str, canonical_report_hash: str) -> str:
        return f"CYBERSEV-AUDIT-CERT-V2|DIRECT|{key_id}|{canonical_report_hash}"

    @staticmethod
    def _build_org_eval_v3_mac_message(
        *,
        canonicalization_version: str,
        key_id: str,
        org_id: str,
        evaluation_id: int,
        cve_id: str,
        asset_id: Optional[str],
        eval_fingerprint: Optional[str],
        signed_at_timestamp: float,
        canonical_report_hash: str,
    ) -> str:
        return (
            f"CYBERSEV-AUDIT-CERT-V3|ORG_EVAL|{canonicalization_version}|{key_id}|{org_id}|{evaluation_id}|"
            f"{cve_id}|{asset_id or ''}|{eval_fingerprint or ''}|{signed_at_timestamp:.6f}|{canonical_report_hash}"
        )

    @staticmethod
    def _build_direct_v3_mac_message(
        *,
        canonicalization_version: str,
        key_id: str,
        canonical_report_hash: str,
    ) -> str:
        return f"CYBERSEV-AUDIT-CERT-V3|DIRECT|{canonicalization_version}|{key_id}|{canonical_report_hash}"

    def generate_signed_audit_certificate(
        self,
        analysis_result: Dict[str, Any],
        *,
        org_id: Optional[str] = None,
        user_id: Optional[str] = None,
        evaluation_id: Optional[int] = None,
        asset_id: Optional[str] = None,
        evaluation_fingerprint: Optional[str] = None,
        signed_at: Optional[float] = None,
        db: Optional[Session] = None,
        commit: bool = False,
    ) -> Dict[str, Any]:
        """
        Generates an HMAC-SHA512 (v3) authenticated audit certificate over the strict
        RFC 8785 JCS SHA-256 payload hash, canonicalization version, and immutable DB bindings.
        """
        key_id, secret, _ = self._keys()
        canon_ver = self.canonicalization_version
        report_hash = compute_canonical_report_hash(
            analysis_result,
            canonicalization_version=canon_ver,
        )
        cve_id = str(analysis_result.get("cve_id") or "UNKNOWN").strip().upper()
        signed_ts = canonical_audit_timestamp(signed_at)

        if org_id and evaluation_id is not None:
            mac_msg = self._build_org_eval_v3_mac_message(
                canonicalization_version=canon_ver,
                key_id=key_id,
                org_id=org_id,
                evaluation_id=evaluation_id,
                cve_id=cve_id,
                asset_id=asset_id,
                eval_fingerprint=evaluation_fingerprint,
                signed_at_timestamp=signed_ts,
                canonical_report_hash=report_hash,
            )
        else:
            mac_msg = self._build_direct_v3_mac_message(
                canonicalization_version=canon_ver,
                key_id=key_id,
                canonical_report_hash=report_hash,
            )

        mac_hex = _hmac_sha512_hex(secret, mac_msg)
        signature_formatted = f"HMAC-SHA512:v3:{key_id}:{mac_hex}"
        cert_id = f"cert-{uuid.uuid4().hex[:12]}"

        if db is not None and org_id and evaluation_id is not None:
            cert_row = AuditCertificateRecord(
                id=cert_id,
                org_id=org_id,
                user_id=user_id,
                evaluation_id=evaluation_id,
                cve_id=cve_id,
                asset_id=asset_id,
                evaluation_fingerprint=evaluation_fingerprint,
                canonical_report_hash=report_hash,
                digital_signature=signature_formatted,
                key_id=key_id,
                algorithm=self.signature_algo,
                canonicalization_version=canon_ver,
                signed_at_timestamp=signed_ts,
                is_post_quantum_signature=False,
                status="VALID_AUDIT_CERTIFICATE",
                created_at=signed_ts,
            )
            db.add(cert_row)
            if commit:
                db.commit()
                db.refresh(cert_row)
            else:
                db.flush()

        kem_demo = self.demonstrate_ml_kem_key_exchange()
        return {
            "certificate_id": cert_id if (db is not None and org_id and evaluation_id is not None) else None,
            "cve_id": cve_id,
            "evaluation_id": evaluation_id,
            "org_id": org_id,
            "key_id": key_id,
            "canonicalization_version": canon_ver,
            "canonical_report_hash": report_hash,
            "pqc_signature_algorithm": self.signature_algo,
            "pqc_kem_algorithm": self.kem_algo,
            "digital_signature": signature_formatted,
            "signed_at_timestamp": signed_ts,
            "is_post_quantum_signature": False,
            "integrity_verification_status": "VALID_AUDIT_CERTIFICATE",
            "ml_kem_demonstration": kem_demo,
        }

    def verify_audit_certificate(
        self,
        canonical_report_hash: str,
        digital_signature: str,
        *,
        db: Optional[Session] = None,
        org_id: Optional[str] = None,
        expected_cve_id: Optional[str] = None,
        expected_evaluation_id: Optional[int] = None,
        report_payload: Optional[Dict[str, Any]] = None,
        verification_mode: str = "auto",
        require_persisted_record: bool = False,
    ) -> Dict[str, Any]:
        """
        Verifies audit certificate authenticity, canonicalization version, and integrity.

        Verification scopes:
        - `full_report` (or `auto` with `report_payload` supplied): recomputes canonical SHA-256
          using the certificate's declared canonicalization version and verifies persisted DB record + HMAC.
        - `certificate_only` (or `auto` without `report_payload`): verifies stored certificate record,
          evaluation fingerprint, and HMAC-SHA512 only; explicitly reports `report_payload_verified=False`.
        - Unbound direct mode (`db=None`): permitted ONLY when no tenant/DB-bound parameters are set and
          `require_persisted_record=False`. Passing `org_id` or `require_persisted_record=True` without `db`
          fails closed with `DB_REQUIRED`.
        """
        hash_clean = (canonical_report_hash or "").strip().lower()
        sig_clean = (digital_signature or "").strip()
        mode = (verification_mode or "auto").strip().lower()

        def _fail(
            status: str,
            message: str,
            *,
            verification_scope: str = "NONE",
            report_payload_verified: bool = False,
            **extra: Any,
        ) -> Dict[str, Any]:
            out: Dict[str, Any] = {
                "verified": False,
                "status": status,
                "algorithm": self.signature_algo,
                "canonical_hash": hash_clean,
                "verification_scope": verification_scope,
                "report_payload_verified": report_payload_verified,
                "message": message,
            }
            out.update(extra)
            return out

        if mode not in _VALID_VERIFICATION_MODES:
            return _fail(
                "INVALID_INPUT",
                f"Unsupported verification_mode '{verification_mode}'. Expected one of: auto, certificate_only, full_report.",
            )

        # Fail closed if tenant-bound or record-bound verification was requested without a DB session
        if db is None and (
            require_persisted_record
            or org_id is not None
            or expected_evaluation_id is not None
            or expected_cve_id is not None
        ):
            return _fail(
                "DB_REQUIRED",
                "Tenant-bound or persisted-record audit verification requires an active database session.",
            )

        if not hash_clean or not sig_clean or not _SHA256_HEX_RE.match(hash_clean):
            return _fail("INVALID_INPUT", "Missing or malformed SHA-256 canonical report hash or MAC signature.")

        v3_match = _HMAC_V3_SIG_RE.match(sig_clean)
        v2_match = _HMAC_V2_SIG_RE.match(sig_clean)
        if v3_match:
            sig_version = "v3"
            sig_key_id = v3_match.group(1)
        elif v2_match:
            sig_version = "v2"
            sig_key_id = v2_match.group(1)
        else:
            return _fail(
                "TAMPER_DETECTED",
                "Audit MAC verification FAILED. Legacy unkeyed static-prefix or malformed signature format rejected.",
            )

        if mode == "full_report" and report_payload is None:
            return _fail(
                "REPORT_PAYLOAD_REQUIRED",
                "Full report verification requires 'report_payload' to verify report contents against the signed digest.",
            )

        def _verify_payload_digest(canon_ver: str) -> Optional[Dict[str, Any]]:
            if report_payload is None:
                return None
            try:
                recomputed = compute_canonical_report_hash(
                    report_payload,
                    canonicalization_version=canon_ver,
                ).lower()
            except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
                return _fail(
                    "INVALID_INPUT",
                    f"Submitted report_payload failed {canon_ver} canonicalization: {exc}",
                    canonicalization_version=canon_ver,
                )
            if not hmac.compare_digest(recomputed, hash_clean):
                return _fail(
                    "PAYLOAD_MISMATCH",
                    f"Provided report_payload digest under {canon_ver} does not match canonical_report_hash.",
                    canonicalization_version=canon_ver,
                )
            return None

        _, _, keyring = self._keys()

        # API / DB-bound verification path: MUST match a persisted tenant-owned record
        if db is not None:
            if not org_id:
                return _fail("INVALID_INPUT", "Organization context is required for audit verification.")

            q = db.query(AuditCertificateRecord).filter(
                AuditCertificateRecord.org_id == org_id,
                AuditCertificateRecord.canonical_report_hash == hash_clean,
            )
            if expected_evaluation_id is not None:
                q = q.filter(AuditCertificateRecord.evaluation_id == expected_evaluation_id)
            cert_rec = q.order_by(AuditCertificateRecord.created_at.desc()).first()

            if cert_rec is None:
                return _fail(
                    "RECORD_NOT_FOUND",
                    "No matching audit certificate record found in your organization.",
                )

            cert_canon_ver = getattr(cert_rec, "canonicalization_version", None) or CANONICALIZATION_VERSION_LEGACY
            if sig_version == "v3" and cert_canon_ver != CANONICALIZATION_VERSION_JCS:
                return _fail(
                    "TAMPER_DETECTED",
                    "v3 signature version conflicts with stored certificate canonicalization_version.",
                    canonicalization_version=cert_canon_ver,
                )
            if sig_version == "v2" and cert_canon_ver != CANONICALIZATION_VERSION_LEGACY:
                return _fail(
                    "TAMPER_DETECTED",
                    "Legacy v2 signature cannot be verified against a non-legacy canonicalization_version.",
                    canonicalization_version=cert_canon_ver,
                )

            if expected_cve_id and expected_cve_id.strip():
                if expected_cve_id.strip().upper() != cert_rec.cve_id.strip().upper():
                    return _fail(
                        "PAYLOAD_MISMATCH",
                        "Supplied cve_id does not match the persisted audit certificate record.",
                        canonicalization_version=cert_canon_ver,
                    )

            if report_payload is not None and isinstance(report_payload, dict) and report_payload.get("cve_id"):
                if str(report_payload["cve_id"]).strip().upper() != cert_rec.cve_id.strip().upper():
                    return _fail(
                        "PAYLOAD_MISMATCH",
                        "Supplied report_payload cve_id does not match the persisted audit certificate record.",
                        canonicalization_version=cert_canon_ver,
                    )

            payload_err = _verify_payload_digest(cert_canon_ver)
            if payload_err is not None:
                return payload_err

            if cert_rec.evaluation_id is not None:
                eval_rec = (
                    db.query(RiskEvaluationRecord)
                    .filter(
                        RiskEvaluationRecord.id == cert_rec.evaluation_id,
                        RiskEvaluationRecord.org_id == org_id,
                    )
                    .first()
                )
                if eval_rec is None:
                    return _fail(
                        "RECORD_NOT_FOUND",
                        "Linked persisted risk evaluation record is missing or inaccessible in your organization.",
                        canonicalization_version=cert_canon_ver,
                    )
                if (
                    eval_rec.cve_id.strip().upper() != cert_rec.cve_id.strip().upper()
                    or eval_rec.org_id != cert_rec.org_id
                    or (eval_rec.asset_id or None) != (cert_rec.asset_id or None)
                ):
                    return _fail(
                        "TAMPER_DETECTED",
                        "Audit certificate metadata no longer matches linked evaluation record.",
                        canonicalization_version=cert_canon_ver,
                    )
                if cert_rec.evaluation_fingerprint:
                    actual_fp = compute_evaluation_fingerprint(eval_rec)
                    if not hmac.compare_digest(actual_fp, cert_rec.evaluation_fingerprint):
                        return _fail(
                            "TAMPER_DETECTED",
                            "Linked evaluation record fields were modified after certificate issuance.",
                            canonicalization_version=cert_canon_ver,
                        )

            if sig_key_id != cert_rec.key_id:
                return _fail(
                    "TAMPER_DETECTED",
                    "Submitted signature key_id does not match the persisted certificate key_id.",
                    key_id=cert_rec.key_id,
                    canonicalization_version=cert_canon_ver,
                )

            secret = keyring.get(cert_rec.key_id)
            if not secret:
                return _fail(
                    "KEY_NOT_FOUND",
                    f"Verification key '{cert_rec.key_id}' is not present in the configured audit keyring.",
                    key_id=cert_rec.key_id,
                    canonicalization_version=cert_canon_ver,
                )

            if sig_version == "v3":
                expected_msg = self._build_org_eval_v3_mac_message(
                    canonicalization_version=cert_canon_ver,
                    key_id=cert_rec.key_id,
                    org_id=cert_rec.org_id,
                    evaluation_id=cert_rec.evaluation_id or 0,
                    cve_id=cert_rec.cve_id,
                    asset_id=cert_rec.asset_id,
                    eval_fingerprint=cert_rec.evaluation_fingerprint,
                    signed_at_timestamp=float(cert_rec.signed_at_timestamp),
                    canonical_report_hash=cert_rec.canonical_report_hash,
                )
                expected_sig = f"HMAC-SHA512:v3:{cert_rec.key_id}:{_hmac_sha512_hex(secret, expected_msg)}"
            else:
                expected_msg = self._build_org_eval_mac_message(
                    key_id=cert_rec.key_id,
                    org_id=cert_rec.org_id,
                    evaluation_id=cert_rec.evaluation_id or 0,
                    cve_id=cert_rec.cve_id,
                    asset_id=cert_rec.asset_id,
                    eval_fingerprint=cert_rec.evaluation_fingerprint,
                    signed_at_timestamp=float(cert_rec.signed_at_timestamp),
                    canonical_report_hash=cert_rec.canonical_report_hash,
                )
                expected_sig = f"HMAC-SHA512:v2:{cert_rec.key_id}:{_hmac_sha512_hex(secret, expected_msg)}"

            if not (
                hmac.compare_digest(expected_sig, cert_rec.digital_signature)
                and hmac.compare_digest(expected_sig, sig_clean)
            ):
                return _fail(
                    "TAMPER_DETECTED",
                    "HMAC-SHA512 audit certificate verification FAILED. Tampering or wrong key detected.",
                    key_id=cert_rec.key_id,
                    canonicalization_version=cert_canon_ver,
                )

            payload_checked = report_payload is not None
            scope = "FULL_REPORT_AND_CERTIFICATE" if payload_checked else "CERTIFICATE_ONLY"
            is_legacy = cert_canon_ver == CANONICALIZATION_VERSION_LEGACY
            status = "INTEGRITY_VERIFIED_LEGACY" if is_legacy else "INTEGRITY_VERIFIED"
            if payload_checked:
                msg_detail = (
                    f"Full report payload ({cert_canon_ver} SHA-256), persisted record binding, "
                    "and HMAC-SHA512 tag verified (server-keyed symmetric MAC; not asymmetric FIPS 204 ML-DSA-65)."
                )
            else:
                msg_detail = (
                    f"Stored certificate record ({cert_canon_ver}), evaluation fingerprint, and HMAC-SHA512 tag "
                    "verified; external report_payload was not supplied so full report JSON was not re-hashed "
                    "(server-keyed symmetric MAC; not asymmetric FIPS 204 ML-DSA-65)."
                )
            if is_legacy:
                msg_detail = f"LEGACY_CANONICALIZATION: {msg_detail}"

            return {
                "verified": True,
                "status": status,
                "algorithm": cert_rec.algorithm or self.signature_algo,
                "canonical_hash": cert_rec.canonical_report_hash,
                "canonicalization_version": cert_canon_ver,
                "verification_scope": scope,
                "report_payload_verified": payload_checked,
                "key_id": cert_rec.key_id,
                "evaluation_id": cert_rec.evaluation_id,
                "signed_at_timestamp": cert_rec.signed_at_timestamp,
                "message": msg_detail,
            }

        # Direct in-process cryptographic MAC check (explicitly unbound; no DB or tenant context)
        direct_canon_ver = CANONICALIZATION_VERSION_JCS if sig_version == "v3" else CANONICALIZATION_VERSION_LEGACY
        payload_err = _verify_payload_digest(direct_canon_ver)
        if payload_err is not None:
            return payload_err

        secret = keyring.get(sig_key_id)
        if not secret:
            return _fail(
                "KEY_NOT_FOUND",
                f"Verification key '{sig_key_id}' is not present in the configured audit keyring.",
                key_id=sig_key_id,
                canonicalization_version=direct_canon_ver,
            )

        if sig_version == "v3":
            expected_direct_msg = self._build_direct_v3_mac_message(
                canonicalization_version=direct_canon_ver,
                key_id=sig_key_id,
                canonical_report_hash=hash_clean,
            )
            expected_direct_sig = (
                f"HMAC-SHA512:v3:{sig_key_id}:{_hmac_sha512_hex(secret, expected_direct_msg)}"
            )
        else:
            expected_direct_msg = self._build_direct_mac_message(
                key_id=sig_key_id,
                canonical_report_hash=hash_clean,
            )
            expected_direct_sig = (
                f"HMAC-SHA512:v2:{sig_key_id}:{_hmac_sha512_hex(secret, expected_direct_msg)}"
            )

        if not hmac.compare_digest(expected_direct_sig, sig_clean):
            return _fail(
                "TAMPER_DETECTED",
                "HMAC-SHA512 audit tag verification FAILED. Tampering or wrong key detected.",
                key_id=sig_key_id,
                canonicalization_version=direct_canon_ver,
            )

        is_legacy = direct_canon_ver == CANONICALIZATION_VERSION_LEGACY
        return {
            "verified": True,
            "status": "INTEGRITY_VERIFIED_LEGACY" if is_legacy else "INTEGRITY_VERIFIED",
            "algorithm": self.signature_algo,
            "canonical_hash": hash_clean,
            "canonicalization_version": direct_canon_ver,
            "verification_scope": "UNBOUND_DIRECT_MAC_ONLY",
            "report_payload_verified": report_payload is not None,
            "key_id": sig_key_id,
            "message": (
                f"Unbound direct HMAC-SHA512 tag ({direct_canon_ver}) verified without database/tenant binding "
                "(server-keyed symmetric MAC; not asymmetric FIPS 204 ML-DSA-65)."
            ),
        }
