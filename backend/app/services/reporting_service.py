import csv
import hashlib
import io
import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import HTTPException
from fpdf import FPDF
from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN
from backend.app.db.models import (
    AuditLogRecord,
    GeneratedReportRecord,
    OrganizationRecord,
    ReportScheduleRecord,
    UserRecord,
)
from backend.app.services import analytics_service, upload_security
from backend.app.services.audit_service import record_audit_event
from backend.app.services.object_storage import StorageError, object_storage

REPORT_CATALOGUE: Dict[str, Dict[str, str]] = {
    "EXECUTIVE_SECURITY_POSTURE": {
        "title": "Executive Security Posture Report",
        "description": "High-level KPIs, severity & risk distribution, SLA health, and exposure trends.",
        "min_role": "VIEWER",
    },
    "VULNERABILITY_ASSESSMENT": {
        "title": "Vulnerability Assessment Report",
        "description": "Normalized findings inventory with CVSS, ML severity, EPSS, KEV, contextual risk, and fix status.",
        "min_role": "VIEWER",
    },
    "CRITICAL_RISK_KEV": {
        "title": "Critical Risk & CISA KEV Exposure Report",
        "description": "Prioritized KEV matches, high-EPSS exposures, and critical-risk open findings.",
        "min_role": "VIEWER",
    },
    "ASSET_EXPOSURE": {
        "title": "Asset Exposure Report",
        "description": "Asset inventory risk ranking, environment posture, and critical production exposure.",
        "min_role": "VIEWER",
    },
    "REMEDIATION_SLA_PERFORMANCE": {
        "title": "Remediation & SLA Performance Report",
        "description": "MTTR, median resolution time, SLA compliance/breaches, backlog aging, and verification rates.",
        "min_role": "VIEWER",
    },
    "SBOM_COMPONENT_RISK": {
        "title": "SBOM & Software Component Risk Report",
        "description": "Component inventory across CycloneDX/SPDX SBOMs, unresolved rationale, and repeated vulnerable dependencies.",
        "min_role": "VIEWER",
    },
    "THREAT_INTELLIGENCE": {
        "title": "Threat Intelligence Report",
        "description": "KEV exposure, EPSS & CVSS distributions, and upstream NVD/EPSS/KEV cache freshness.",
        "min_role": "VIEWER",
    },
    "AUDIT_COMPLIANCE_ACTIVITY": {
        "title": "Audit & Compliance Activity Report",
        "description": "Immutable organization security audit events (ADMIN restricted).",
        "min_role": "ADMIN",
    },
}

ALLOWED_EXPORT_FORMATS = {"PDF", "CSV", "JSON"}
ALLOWED_FREQUENCIES = {"WEEKLY", "MONTHLY", "ON_DEMAND"}


def _neutralize_csv_cell(val: Any) -> str:
    """
    Prevents CSV/Excel formula injection (=, +, -, @, tab, CR, LF, VT, FF) including
    variants preceded by spaces, tabs, newlines, or Unicode whitespace separators.
    """
    if val is None:
        return ""
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return str(val)
    s = str(val)
    if not s:
        return ""
    stripped = s.lstrip()
    if s[0] in ("=", "+", "-", "@", "\t", "\r", "\n", "\x0b", "\x0c") or (
        stripped and stripped[0] in ("=", "+", "-", "@")
    ):
        return f"'{s}"
    return s


def _latin1_safe(text: Any) -> str:
    return str(text or "").encode("latin-1", "replace").decode("latin-1")


def _assemble_report_payload(
    db: Session,
    *,
    org_id: str,
    report_type: str,
    filters: Dict[str, Any],
    include_audit: bool,
) -> Dict[str, Any]:
    org = db.query(OrganizationRecord).filter(OrganizationRecord.id == org_id).first()
    org_name = org.name if org else org_id
    now_ts = time.time()

    overview = analytics_service.get_overview_kpis(db, org_id, filters)
    meta = {
        "report_type": report_type,
        "title": REPORT_CATALOGUE[report_type]["title"],
        "organization_id": org_id,
        "organization_name": org_name,
        "generated_at_iso": datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat(),
        "timezone": "UTC",
        "filters": filters,
        "delivery_note": "Download-only report artifact; automated email/SMS delivery is not configured.",
        "methodology_and_limitations": (
            "Metrics derive solely from persisted organization-scoped database records. "
            "Multi-scanner findings are deduplicated by correlation key; cached threat intelligence freshness "
            "is tracked explicitly and never labeled live unless fetched upstream."
        ),
        "data_freshness": overview["data_freshness"],
        "kpi_definitions": {k: v["formula"] for k, v in analytics_service.METRIC_DEFINITIONS.items()},
    }

    sections: Dict[str, Any] = {}
    table_rows: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {
        "total_assets": overview["total_assets"],
        "active_assets": overview["active_assets"],
        "total_findings": overview["total_findings"],
        "open_findings": overview["open_findings"],
        "kev_listed_findings": overview["kev_listed_findings"],
    }

    if report_type == "EXECUTIVE_SECURITY_POSTURE":
        sev = analytics_service.get_severity_analytics(db, org_id, filters)
        rem = analytics_service.get_advanced_remediation_analytics(db, org_id, filters)
        assets_ana = analytics_service.get_asset_exposure_analytics(db, org_id, filters)
        sections = {
            "overview": overview,
            "severity": sev,
            "remediation": rem,
            "top_exposed_assets": assets_ana["asset_exposure_ranking"][:10],
        }
        table_rows = assets_ana["asset_exposure_ranking"][:25]
        summary["sla_compliance_percentage"] = rem["sla_compliance_percentage"]
        summary["mttr_hours"] = rem["mttr_hours"]

    elif report_type in ("VULNERABILITY_ASSESSMENT", "CRITICAL_RISK_KEV"):
        findings, asset_map = analytics_service._query_org_findings_with_assets(db, org_id, filters)
        if report_type == "CRITICAL_RISK_KEV":
            findings = [
                f
                for f in findings
                if f.is_kev
                or (f.contextual_risk_band or "").upper() == "CRITICAL"
                or (f.epss_score is not None and f.epss_score >= 0.50)
            ]
        findings.sort(key=lambda f: float(f.contextual_risk_score or 0.0), reverse=True)
        for f in findings:
            table_rows.append(
                {
                    "finding_id": f.id,
                    "cve_id": f.cve_id or "",
                    "package_name": f.package_name,
                    "installed_version": f.installed_version or "",
                    "fixed_version": f.fixed_version or "",
                    "asset_name": asset_map[f.asset_id].asset_name if f.asset_id in asset_map else "Unmapped",
                    "status": analytics_service.normalize_finding_status(f.status),
                    "scanner_severity": f.scanner_severity or "",
                    "cvss_score": f.cvss_score if f.cvss_score is not None else "",
                    "ml_predicted_severity": f.ml_predicted_severity or "INELIGIBLE",
                    "epss_score": f.epss_score if f.epss_score is not None else "",
                    "is_kev": bool(f.is_kev),
                    "contextual_risk_score": f.contextual_risk_score if f.contextual_risk_score is not None else "",
                    "contextual_risk_band": f.contextual_risk_band or "",
                    "ssvc_priority": f.remediation_priority or "",
                }
            )
        sections = {"findings_count": len(table_rows), "findings": table_rows}
        summary["exported_findings_count"] = len(table_rows)

    elif report_type == "ASSET_EXPOSURE":
        assets_ana = analytics_service.get_asset_exposure_analytics(db, org_id, filters)
        sections = assets_ana
        table_rows = assets_ana["asset_exposure_ranking"]
        summary["unmapped_open_findings"] = assets_ana["unmapped_open_findings"]

    elif report_type == "REMEDIATION_SLA_PERFORMANCE":
        rem = analytics_service.get_advanced_remediation_analytics(db, org_id, filters)
        sections = rem
        table_rows = rem["risk_reduction_timeseries"] or [
            {
                "metric": k,
                "value": rem.get(k),
            }
            for k in (
                "total_findings",
                "total_open_findings",
                "overdue_findings",
                "sla_breached_count",
                "sla_compliance_percentage",
                "mttr_hours",
                "median_time_to_remediate_hours",
                "verified_fixes_count",
                "reopened_count",
                "accepted_risks_count",
            )
        ]
        summary["sla_compliance_percentage"] = rem["sla_compliance_percentage"]
        summary["mttr_hours"] = rem["mttr_hours"]

    elif report_type == "SBOM_COMPONENT_RISK":
        sbom_ana = analytics_service.get_sbom_analytics(db, org_id)
        sections = sbom_ana
        table_rows = sbom_ana["repeated_vulnerable_dependencies"]
        summary["total_components"] = sbom_ana["total_components"]
        summary["unresolved_components"] = sbom_ana["unresolved_components"]

    elif report_type == "THREAT_INTELLIGENCE":
        intel_ana = analytics_service.get_threat_intelligence_analytics(db, org_id, filters)
        sections = intel_ana
        table_rows = intel_ana["kev_findings"]
        summary["kev_exposure_count"] = intel_ana["kev_exposure_count"]

    elif report_type == "AUDIT_COMPLIANCE_ACTIVITY":
        if not include_audit:
            raise HTTPException(status_code=403, detail="Only ADMIN users may generate Audit & Compliance reports.")
        rows = (
            db.query(AuditLogRecord)
            .filter(AuditLogRecord.org_id == org_id)
            .order_by(AuditLogRecord.timestamp.desc())
            .limit(500)
            .all()
        )
        for r in rows:
            table_rows.append(
                {
                    "audit_id": r.id,
                    "timestamp_utc": datetime.fromtimestamp(r.timestamp, tz=timezone.utc).isoformat(),
                    "action": r.action or r.event_type,
                    "resource_type": r.resource_type or "",
                    "resource_id": r.resource_id or "",
                    "cve_id": r.cve_id or "",
                    "asset_id": r.asset_id or "",
                    "user_id": r.user_id or "",
                }
            )
        sections = {"audit_events_count": len(table_rows), "events": table_rows}
        summary["audit_events_count"] = len(table_rows)

    return {
        "metadata": meta,
        "executive_summary": summary,
        "sections": sections,
        "tabular_rows": table_rows,
    }


def _render_csv_bytes(payload: Dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    meta = payload["metadata"]
    writer.writerow(["# Report", _neutralize_csv_cell(meta["title"])])
    writer.writerow(["# Organization", _neutralize_csv_cell(meta["organization_name"])])
    writer.writerow(["# Generated At (UTC)", _neutralize_csv_cell(meta["generated_at_iso"])])
    writer.writerow(["# Delivery Status", _neutralize_csv_cell(meta["delivery_note"])])

    rows = payload["tabular_rows"]
    if not rows:
        writer.writerow(["Notice", "No matching records for the selected filters."])
    else:
        headers = list(rows[0].keys())
        writer.writerow(headers)
        for r in rows:
            writer.writerow([_neutralize_csv_cell(r.get(h)) for h in headers])

    return buf.getvalue().encode("utf-8")


def _pdf_block(pdf: FPDF, line_h: float, text: Any) -> None:
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, line_h, _latin1_safe(text), new_x="LMARGIN", new_y="NEXT")


def _render_pdf_bytes(payload: Dict[str, Any]) -> bytes:
    meta = payload["metadata"]
    summary = payload["executive_summary"]
    rows = payload["tabular_rows"]

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", style="B", size=15)
    _pdf_block(pdf, 10, f"CYBERSEV-AI: {meta['title']}")

    pdf.set_font("Helvetica", size=9)
    _pdf_block(pdf, 6, f"Organization: {meta['organization_name']} ({meta['organization_id']})")
    _pdf_block(pdf, 6, f"Generated At: {meta['generated_at_iso']} | Timezone: {meta['timezone']}")
    _pdf_block(pdf, 6, f"Filters: {json.dumps(meta['filters'])}")
    pdf.ln(3)

    pdf.set_font("Helvetica", style="B", size=11)
    _pdf_block(pdf, 8, "Executive Summary")
    pdf.set_font("Helvetica", size=9)
    for k, v in summary.items():
        _pdf_block(pdf, 6, f"  - {k}: {v}")
    pdf.ln(3)

    pdf.set_font("Helvetica", style="B", size=11)
    _pdf_block(pdf, 8, "Data Freshness & Methodology")
    pdf.set_font("Helvetica", size=8)
    _pdf_block(pdf, 5, meta["methodology_and_limitations"])
    _pdf_block(pdf, 5, f"Freshness timestamps: {json.dumps(meta['data_freshness'])}")
    _pdf_block(pdf, 5, f"Delivery: {meta['delivery_note']}")
    pdf.ln(3)

    pdf.set_font("Helvetica", style="B", size=11)
    _pdf_block(pdf, 8, f"Detailed Records (showing up to 50 of {len(rows)})")
    pdf.set_font("Helvetica", size=8)
    if not rows:
        _pdf_block(pdf, 6, "No matching records found for selected filters.")
    else:
        for idx, r in enumerate(rows[:50], start=1):
            line = " | ".join(f"{k}={v}" for k, v in r.items())
            _pdf_block(pdf, 5, f"{idx}. {line}")

    return bytes(pdf.output())


def generate_organization_report(
    db: Session,
    *,
    org_id: str,
    actor: Optional[UserRecord],
    report_type: str,
    export_format: str,
    filters: Optional[Dict[str, Any]] = None,
    schedule_id: Optional[str] = None,
) -> GeneratedReportRecord:
    rtype = report_type.strip().upper()
    fmt = export_format.strip().upper()
    if rtype not in REPORT_CATALOGUE:
        raise HTTPException(status_code=422, detail=f"Unsupported report_type '{report_type}'.")
    if fmt not in ALLOWED_EXPORT_FORMATS:
        raise HTTPException(status_code=422, detail=f"Unsupported export_format '{export_format}'. Allowed: PDF, CSV, JSON.")

    if rtype == "AUDIT_COMPLIANCE_ACTIVITY" and (actor is None or actor.role != ROLE_ADMIN):
        raise HTTPException(status_code=403, detail="Only ADMIN users may generate Audit & Compliance reports.")

    f_dict = filters or analytics_service._normalized_filters_dict()
    payload = _assemble_report_payload(
        db,
        org_id=org_id,
        report_type=rtype,
        filters=f_dict,
        include_audit=(actor is not None and actor.role == ROLE_ADMIN),
    )

    if fmt == "JSON":
        raw_bytes = json.dumps(payload, indent=2, default=str).encode("utf-8")
        ext = ".json"
        content_type = "application/json"
    elif fmt == "CSV":
        raw_bytes = _render_csv_bytes(payload)
        ext = ".csv"
        content_type = "text/csv; charset=utf-8"
    else:
        raw_bytes = _render_pdf_bytes(payload)
        ext = ".pdf"
        content_type = "application/pdf"

    rpt_id = f"rpt-{uuid.uuid4().hex[:12]}"
    safe_name = upload_security.sanitize_filename(f"{rtype.lower()}_{int(time.time())}{ext}", default_ext=ext)
    try:
        stored_path = object_storage.put_bytes(
            org_id=org_id,
            category="reports",
            filename=f"{rpt_id}_{safe_name}",
            raw_bytes=raw_bytes,
            content_type=content_type,
            local_subdir="reports",
            overwrite=False,
        )
    except StorageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))

    file_hash = hashlib.sha256(raw_bytes).hexdigest()
    rec = GeneratedReportRecord(
        id=rpt_id,
        org_id=org_id,
        schedule_id=schedule_id,
        generated_by_user_id=actor.id if actor else None,
        report_type=rtype,
        export_format=fmt,
        title=REPORT_CATALOGUE[rtype]["title"],
        filename=safe_name,
        file_hash=file_hash,
        file_size_bytes=len(raw_bytes),
        stored_path=stored_path,
        filters_json=json.dumps(f_dict),
        summary_json=json.dumps(payload["executive_summary"]),
        data_freshness_json=json.dumps(payload["metadata"]["data_freshness"]),
        delivery_note=payload["metadata"]["delivery_note"],
        status="COMPLETED",
        created_at=time.time(),
    )
    try:
        db.add(rec)
        db.commit()
        db.refresh(rec)
    except Exception:
        db.rollback()
        try:
            object_storage.delete_object(stored_path, expected_org_id=org_id)
        except Exception:
            pass
        raise

    record_audit_event(
        db=db,
        org_id=org_id,
        user_id=actor.id if actor else None,
        action="REPORT_GENERATED",
        resource_type="generated_report",
        resource_id=rec.id,
        metadata={
            "report_type": rtype,
            "export_format": fmt,
            "file_hash": file_hash,
            "schedule_id": schedule_id,
        },
    )
    return rec


def create_report_schedule(
    db: Session,
    *,
    org_id: str,
    actor: UserRecord,
    name: str,
    report_type: str,
    export_format: str,
    frequency: str,
    filters: Optional[Dict[str, Any]] = None,
    is_enabled: bool = True,
) -> ReportScheduleRecord:
    rtype = report_type.strip().upper()
    fmt = export_format.strip().upper()
    freq = frequency.strip().upper()
    if rtype not in REPORT_CATALOGUE:
        raise HTTPException(status_code=422, detail=f"Unsupported report_type '{report_type}'.")
    if fmt not in ALLOWED_EXPORT_FORMATS:
        raise HTTPException(status_code=422, detail=f"Unsupported export_format '{export_format}'.")
    if freq not in ALLOWED_FREQUENCIES:
        raise HTTPException(status_code=422, detail=f"Unsupported frequency '{frequency}'. Allowed: WEEKLY, MONTHLY, ON_DEMAND.")
    if rtype == "AUDIT_COMPLIANCE_ACTIVITY" and actor.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Only ADMIN users may schedule Audit & Compliance reports.")

    now_ts = time.time()
    next_run = None
    if is_enabled and freq == "WEEKLY":
        next_run = now_ts + 7 * 86400
    elif is_enabled and freq == "MONTHLY":
        next_run = now_ts + 30 * 86400

    sched = ReportScheduleRecord(
        id=f"sched-{uuid.uuid4().hex[:12]}",
        org_id=org_id,
        created_by_user_id=actor.id,
        name=name.strip(),
        report_type=rtype,
        export_format=fmt,
        frequency=freq,
        filters_json=json.dumps(filters or {}),
        is_enabled=bool(is_enabled),
        delivery_status="DOWNLOAD_ONLY_NO_EMAIL_PROVIDER",
        next_run_at=next_run,
        created_at=now_ts,
        updated_at=now_ts,
    )
    db.add(sched)
    db.commit()
    db.refresh(sched)

    record_audit_event(
        db=db,
        org_id=org_id,
        user_id=actor.id,
        action="REPORT_SCHEDULE_CREATED",
        resource_type="report_schedule",
        resource_id=sched.id,
        metadata={"report_type": rtype, "frequency": freq, "export_format": fmt},
    )
    return sched
