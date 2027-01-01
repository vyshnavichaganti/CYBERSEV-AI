import hashlib
import hmac
import json
import logging
import time
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from backend.app.core.config import resolve_runtime_audit_keys
from backend.app.db.models import AuditLogRecord

logger = logging.getLogger("cybersev_audit")

SENSITIVE_KEYS = {
    "password",
    "password_hash",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "jwt_secret",
    "jwt_secret_key",
    "api_key",
    "nvd_api_key",
    "audit_hmac_key",
    "service_role",
    "supabase_service_role_key",
    "supabase_key",
    "authorization",
    "cookie",
}


def sanitize_audit_metadata(obj: Any) -> Any:
    """Recursively strips sensitive credential fields before storing audit metadata."""
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            key_lower = str(k).lower().strip()
            if any(sens in key_lower for sens in SENSITIVE_KEYS):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = sanitize_audit_metadata(v)
        return cleaned
    if isinstance(obj, list):
        return [sanitize_audit_metadata(item) for item in obj]
    return obj


def canonical_audit_timestamp(raw_ts: Optional[float] = None) -> float:
    """
    Returns a canonical millisecond-precision Unix epoch timestamp (`round(x, 3)`).

    Using 3 fractional digits bounds epoch values to <=13 significant decimal digits
    (through year 2286), preventing PostgreSQL `FLOAT` 15-significant-digit
    formatting (`extra_float_digits=0` / poolers) from truncating the timestamp
    between signing, storage, and cryptographic verification.
    """
    val = time.time() if raw_ts is None else float(raw_ts)
    return round(val, 3)


def _compute_audit_entry_hash(
    *,
    org_id: Optional[str],
    user_id: Optional[str],
    action: str,
    resource_type: str,
    resource_id: Optional[str],
    cve_id: Optional[str],
    asset_id: Optional[str],
    ip_address: Optional[str],
    metadata_json: str,
    timestamp: float,
    prev_chain_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "org_id": org_id,
            "user_id": user_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "cve_id": cve_id,
            "asset_id": asset_id,
            "ip_address": ip_address,
            "metadata_json": metadata_json,
            "timestamp": round(float(timestamp), 6),
            "prev_chain_hash": prev_chain_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _compute_audit_log_hmac(secret: str, key_id: str, prev_chain_hash: str, entry_hash: str) -> str:
    msg = f"CYBERSEV-AUDIT-LOG-V2|{key_id}|{prev_chain_hash}|{entry_hash}"
    return hmac.new(secret.encode("utf-8"), msg.encode("utf-8"), hashlib.sha512).hexdigest()


def _extract_prev_chain_hash(db: Session, org_id: Optional[str]) -> str:
    q = db.query(AuditLogRecord)
    if org_id is not None:
        q = q.filter(AuditLogRecord.org_id == org_id)
    else:
        q = q.filter(AuditLogRecord.org_id.is_(None))
    prev = q.order_by(AuditLogRecord.id.desc()).first()
    if prev is None:
        return "GENESIS"
    if prev.details_json:
        try:
            loaded = json.loads(prev.details_json)
            if isinstance(loaded, dict) and isinstance(loaded.get("integrity"), dict):
                eh = loaded["integrity"].get("entry_hash")
                if eh:
                    return str(eh)
        except Exception:
            pass
    return f"LEGACY_BOUNDARY:{prev.id}"


def record_audit_event(
    db: Optional[Session],
    org_id: Optional[str],
    action: str,
    resource_type: str,
    resource_id: Optional[str],
    user_id: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
    ip_address: Optional[str] = None,
    cve_id: Optional[str] = None,
    asset_id: Optional[str] = None,
    commit: bool = True,
) -> Optional[AuditLogRecord]:
    """
    Persists an organization-scoped audit event to `audit_logs` with redacted metadata
    and a chained HMAC-SHA512 integrity envelope stored inside `details_json`.
    """
    if db is None:
        return None

    safe_meta = sanitize_audit_metadata(metadata or {})
    meta_str = json.dumps(safe_meta, sort_keys=True, default=str)
    ts = canonical_audit_timestamp()

    key_id, secret, _ = resolve_runtime_audit_keys()
    prev_chain_hash = _extract_prev_chain_hash(db, org_id)
    entry_hash = _compute_audit_entry_hash(
        org_id=org_id,
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        cve_id=cve_id,
        asset_id=asset_id,
        ip_address=ip_address,
        metadata_json=meta_str,
        timestamp=ts,
        prev_chain_hash=prev_chain_hash,
    )
    record_hmac = _compute_audit_log_hmac(secret, key_id, prev_chain_hash, entry_hash)
    details_payload = {
        "metadata": safe_meta,
        "integrity": {
            "version": 2,
            "alg": "HMAC-SHA512",
            "key_id": key_id,
            "prev_chain_hash": prev_chain_hash,
            "entry_hash": entry_hash,
            "hmac": record_hmac,
        },
    }

    entry = AuditLogRecord(
        org_id=org_id,
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        metadata_json=meta_str,
        ip_address=ip_address,
        event_type=action[:50],
        cve_id=cve_id,
        asset_id=asset_id,
        details_json=json.dumps(details_payload, default=str),
        timestamp=ts,
    )
    try:
        db.add(entry)
        if commit:
            db.commit()
            db.refresh(entry)
        else:
            db.flush()
        return entry
    except Exception as exc:
        if commit:
            db.rollback()
        logger.warning("Failed to persist audit log event (%s): %s", action, exc)
        return None


def verify_org_audit_log_chain(
    db: Session,
    org_id: str,
    *,
    active_key: Optional[str] = None,
    active_key_id: Optional[str] = None,
    extra_keyring: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """
    Verifies the HMAC-SHA512 hash chain of an organization's `audit_logs` records.
    Preserves historical pre-FM-08 unsigned rows cleanly as `legacy_unsigned_records`
    (unless injected after an already-started V2 signed chain), while detecting modified,
    deleted, reordered, fabricated, or wrong-key signed rows.
    """
    _, _, keyring = resolve_runtime_audit_keys(active_key, active_key_id, extra_keyring)
    rows = (
        db.query(AuditLogRecord)
        .filter(AuditLogRecord.org_id == org_id)
        .order_by(AuditLogRecord.id.asc())
        .all()
    )
    algo = "HMAC-SHA512 Hash Chain (Non-PQC Symmetric MAC)"

    if not rows:
        return {
            "verified": True,
            "status": "EMPTY",
            "org_id": org_id,
            "algorithm": algo,
            "total_records": 0,
            "signed_records_checked": 0,
            "legacy_unsigned_records": 0,
            "tampered_record_ids": [],
            "broken_chain_record_ids": [],
            "missing_key_ids": [],
        }

    signed_checked = 0
    legacy_unsigned = 0
    saw_v2_chain = False
    expected_prev_hash = "GENESIS"
    last_legacy_id: Optional[int] = None
    tampered_ids: List[int] = []
    broken_chain_ids: List[int] = []
    missing_keys: List[str] = []

    for row in rows:
        details_obj: Any = None
        if row.details_json:
            try:
                details_obj = json.loads(row.details_json)
            except Exception:
                details_obj = None

        integrity = details_obj.get("integrity") if isinstance(details_obj, dict) else None
        if not isinstance(integrity, dict) or integrity.get("version") != 2:
            if saw_v2_chain:
                # Unsigned record inserted after signed chain already started
                tampered_ids.append(row.id)
            else:
                legacy_unsigned += 1
                last_legacy_id = row.id
                expected_prev_hash = f"LEGACY_BOUNDARY:{row.id}"
            continue

        saw_v2_chain = True
        signed_checked += 1

        stored_prev = str(integrity.get("prev_chain_hash") or "")
        stored_entry_hash = str(integrity.get("entry_hash") or "")
        stored_hmac = str(integrity.get("hmac") or "")
        row_key_id = str(integrity.get("key_id") or "")

        if not expected_prev_hash and last_legacy_id is not None:
            expected_prev_hash = f"LEGACY_BOUNDARY:{last_legacy_id}"

        if stored_prev != expected_prev_hash:
            broken_chain_ids.append(row.id)

        action_val = row.action or row.event_type or ""
        res_type_val = row.resource_type or ""
        recomputed_entry_hash = _compute_audit_entry_hash(
            org_id=row.org_id,
            user_id=row.user_id,
            action=action_val,
            resource_type=res_type_val,
            resource_id=row.resource_id,
            cve_id=row.cve_id,
            asset_id=row.asset_id,
            ip_address=row.ip_address,
            metadata_json=row.metadata_json or "",
            timestamp=float(row.timestamp or 0.0),
            prev_chain_hash=stored_prev,
        )

        secret = keyring.get(row_key_id)
        if not secret:
            if row_key_id and row_key_id not in missing_keys:
                missing_keys.append(row_key_id)
            tampered_ids.append(row.id)
            expected_prev_hash = stored_entry_hash
            continue

        expected_hmac = _compute_audit_log_hmac(secret, row_key_id, stored_prev, recomputed_entry_hash)
        if not (
            hmac.compare_digest(recomputed_entry_hash, stored_entry_hash)
            and hmac.compare_digest(expected_hmac, stored_hmac)
        ):
            tampered_ids.append(row.id)

        expected_prev_hash = stored_entry_hash

    has_tamper = bool(tampered_ids or broken_chain_ids or missing_keys)
    if has_tamper:
        status_label = "TAMPER_DETECTED"
        verified_flag = False
    elif signed_checked == 0 and legacy_unsigned > 0:
        status_label = "LEGACY_ONLY"
        verified_flag = True
    else:
        status_label = "CHAIN_VERIFIED"
        verified_flag = True

    return {
        "verified": verified_flag,
        "status": status_label,
        "org_id": org_id,
        "algorithm": algo,
        "total_records": len(rows),
        "signed_records_checked": signed_checked,
        "legacy_unsigned_records": legacy_unsigned,
        "tampered_record_ids": sorted(set(tampered_ids)),
        "broken_chain_record_ids": sorted(set(broken_chain_ids)),
        "missing_key_ids": missing_keys,
    }
