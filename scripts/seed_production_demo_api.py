"""Idempotent, persistence-gated HTTPS API seeder for deployed CYBERSEV-AI backends.

Populates a dedicated demo organization strictly through public REST endpoints:
  1. Verifies `/api/v1/ready` confirms `environment == "production"`,
     `database.dialect == "postgresql"`, and `storage_accessible == True`
     (refuses to write to ephemeral SQLite unless `--allow-non-prod` is explicitly passed).
  2. Authenticates or registers the isolated demo organization via `/api/v1/auth/*`.
  3. Syncs CISA KEV + imports verified public CVEs via `/api/v1/threat-intelligence/*` & `/api/v1/cve/*`.
  4. Registers 8 enterprise assets across Production/Staging/Development via `/api/v1/assets`.
  5. Uploads Trivy/Grype scans & CycloneDX/SPDX SBOMs via `/api/v1/scans/*` & `/api/v1/sbom/upload`.
  6. Executes remediation workflows across DISCOVERED, ASSIGNED, IN_PROGRESS, DEFERRED,
     ACCEPTED_RISK, VERIFICATION_PENDING, VERIFIED, and CLOSED.
  7. Runs ML `/api/v1/analyze` evaluations across LOW/MEDIUM/HIGH/CRITICAL classes.
  8. Generates PDF, CSV, JSON reports + a weekly report schedule via `/api/v1/reports/*`.

No credentials or secrets are hardcoded in this module.
"""
import argparse
import getpass
import json
import os
import sys
import time
from typing import Any, Dict, List, Optional

import httpx

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app.services.demo_seed_service import (
    DEMO_ANALYSES,
    DEMO_ASSETS,
    DEMO_CVE_IDS,
    DEMO_ORG_NAME,
    DEMO_REPORT_SPECS,
    DEMO_SCHEDULE_SPEC,
    build_demo_remediation_verify_scan,
    build_demo_sbom_documents,
    build_demo_scan_documents,
)


def _norm_base_url(base_url: str) -> str:
    clean = (base_url or "").strip().rstrip("/")
    if not clean:
        raise ValueError("base_url is required.")
    return clean if clean.lower().endswith("/api/v1") else f"{clean}/api/v1"


def _req(
    client: Any,
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    json_body: Any = None,
    data: Any = None,
    files: Any = None,
    expected_statuses: tuple[int, ...] = (200, 201, 202),
) -> Any:
    kwargs: Dict[str, Any] = {}
    if headers is not None:
        kwargs["headers"] = headers
    if json_body is not None:
        kwargs["json"] = json_body
    if data is not None:
        kwargs["data"] = data
    if files is not None:
        kwargs["files"] = files
    res = client.request(method, url, **kwargs)
    if res.status_code not in expected_statuses:
        raise RuntimeError(f"{method} {url} failed with HTTP {res.status_code}: {res.text[:500]}")
    return res


def check_persistence_ready(
    client: Any,
    api_base: str,
    *,
    allow_non_prod: bool = False,
) -> Dict[str, Any]:
    """Enforces PostgreSQL + accessible persistent storage before writing demo data."""
    prefix = "" if api_base.startswith("/") else api_base
    ready_url = f"{prefix}/ready" if prefix else "/api/v1/ready"
    res = _req(client, "GET", ready_url, expected_statuses=(200,))
    body = res.json()
    checks = body.get("readiness_checks") or {}
    details = body.get("details") or {}
    env_name = str(details.get("environment") or "").strip().lower()
    dialect = str(((details.get("database") or {}).get("dialect")) or "").strip().lower()
    storage_ok = bool(checks.get("storage_accessible", False))

    if not allow_non_prod:
        errors: List[str] = []
        if env_name != "production":
            errors.append(f"environment='{env_name or 'unknown'}' (expected 'production')")
        if not dialect.startswith("postgres"):
            errors.append(f"database.dialect='{dialect or 'unknown'}' (expected 'postgresql')")
        if not storage_ok:
            errors.append("readiness_checks.storage_accessible=False")
        if errors:
            raise RuntimeError(
                "Refusing to seed ephemeral/non-production backend: "
                + "; ".join(errors)
                + ". Configure Render PostgreSQL + persistent disk first (or pass --allow-non-prod only for local testing)."
            )
    return body


def _poll_ingestion_job(
    client: Any,
    prefix: str,
    headers: Dict[str, str],
    job_id: str,
    *,
    timeout_seconds: float = 90.0,
) -> Dict[str, Any]:
    deadline = time.time() + timeout_seconds
    while True:
        res = _req(client, "GET", f"{prefix}/scans/{job_id}", headers=headers, expected_statuses=(200,))
        job = res.json()
        status = str(job.get("processing_status") or "")
        if status in ("Completed", "Completed with Errors", "Failed"):
            if status == "Failed":
                raise RuntimeError(f"Ingestion job '{job_id}' failed: {job.get('error_summary')}")
            return job
        if time.time() >= deadline:
            raise RuntimeError(f"Timed out waiting for ingestion job '{job_id}' (last status: {status}).")
        time.sleep(0.5)


def run_production_api_seed(
    client: Any,
    *,
    base_url: str,
    admin_email: str,
    password: str,
    admin_name: str = "Demo Security Administrator",
    org_name: str = DEMO_ORG_NAME,
    allow_non_prod: bool = False,
    sync_kev_live: bool = True,
    refresh_nvd_live: bool = False,
) -> Dict[str, Any]:
    """Runs idempotent API-based demo population against an authenticated CYBERSEV-AI backend."""
    api_base = "" if base_url == "/api/v1" else _norm_base_url(base_url)
    prefix = "/api/v1" if base_url == "/api/v1" else api_base

    ready_snapshot = check_persistence_ready(client, prefix, allow_non_prod=allow_non_prod)

    # 1. Authenticate or create isolated demo organization
    email_clean = admin_email.strip().lower()
    login_res = client.post(f"{prefix}/auth/login", json={"email": email_clean, "password": password})
    org_created = False
    if login_res.status_code == 200:
        auth_data = login_res.json()
    elif login_res.status_code == 401:
        reg_res = _req(
            client,
            "POST",
            f"{prefix}/auth/register",
            json_body={
                "organization_name": org_name,
                "email": email_clean,
                "full_name": admin_name,
                "password": password,
            },
            expected_statuses=(201,),
        )
        auth_data = reg_res.json()
        org_created = True
    else:
        raise RuntimeError(f"Authentication failed with HTTP {login_res.status_code}: {login_res.text[:400]}")

    token = auth_data["access_token"]
    user_info = auth_data["user"]
    actor_user_id = user_info["id"]
    org_id = user_info["org_id"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. CISA KEV sync & CVE / threat-intel import across all 12 verified CVEs
    kev_synced = False
    if sync_kev_live:
        kev_res = client.post(f"{prefix}/threat-intelligence/kev/sync", headers=headers)
        kev_synced = kev_res.status_code == 200 and bool((kev_res.json() or {}).get("synced"))

    cves_imported = 0
    for cve_id in DEMO_CVE_IDS:
        qs = "?refresh=true" if refresh_nvd_live else ""
        _req(client, "GET", f"{prefix}/cve/{cve_id}{qs}", headers=headers, expected_statuses=(200,))
        _req(client, "GET", f"{prefix}/threat-intelligence/{cve_id}", headers=headers, expected_statuses=(200,))
        cves_imported += 1

    # 3. Register enterprise assets idempotently
    existing_assets = {
        a["asset_id"]
        for a in _req(client, "GET", f"{prefix}/assets", headers=headers, expected_statuses=(200,)).json()
    }
    assets_created = 0
    for spec in DEMO_ASSETS:
        if spec["asset_id"] in existing_assets:
            continue
        payload = {
            "asset_id": spec["asset_id"],
            "asset_name": spec["asset_name"],
            "asset_type": spec["asset_type"],
            "hostname": spec["hostname"],
            "ip_address": spec["ip_address"],
            "operating_system": spec["operating_system"],
            "operating_environment": spec["operating_environment"],
            "environment": spec["environment"],
            "criticality": spec["criticality"],
            "internet_facing": spec["internet_facing"],
            "contains_sensitive_data": spec["contains_sensitive_data"],
            "business_criticality": spec["business_criticality"],
            "affected_software": [s.strip() for s in str(spec["affected_software"]).split(",") if s.strip()],
            "owner": spec["owner"],
            "owner_team": spec["owner_team"],
            "business_unit": spec["business_unit"],
            "location": spec["location"],
            "description": spec["description"],
            "tags": spec["tags"],
            "patch_available": spec["patch_available"],
            "is_simulated_demo_data": True,
        }
        _req(client, "POST", f"{prefix}/assets", headers=headers, json_body=payload, expected_statuses=(201,))
        assets_created += 1

    # 4. Upload Trivy/Grype scans and CycloneDX/SPDX SBOMs idempotently
    existing_jobs = _req(
        client,
        "GET",
        f"{prefix}/scans?page=1&page_size=200",
        headers=headers,
        expected_statuses=(200,),
    ).json().get("items", [])
    completed_job_by_file = {
        j["filename"]: j["id"]
        for j in existing_jobs
        if j.get("processing_status") in ("Completed", "Completed with Errors")
    }

    scan_jobs_executed = 0
    for doc in build_demo_scan_documents():
        if doc["filename"] in completed_job_by_file:
            continue
        endpoint = f"{prefix}/scans/{doc['scanner'].lower()}"
        raw_bytes = json.dumps(doc["payload"], indent=2).encode("utf-8")
        up = _req(
            client,
            "POST",
            endpoint,
            headers=headers,
            data={"asset_id": doc["asset_id"]},
            files={"file": (doc["filename"], raw_bytes, "application/json")},
            expected_statuses=(202,),
        ).json()
        _poll_ingestion_job(client, prefix, headers, up["id"])
        completed_job_by_file[doc["filename"]] = up["id"]
        scan_jobs_executed += 1

    sbom_jobs_executed = 0
    for doc in build_demo_sbom_documents():
        if doc["filename"] in completed_job_by_file:
            continue
        raw_bytes = json.dumps(doc["payload"], indent=2).encode("utf-8")
        up = _req(
            client,
            "POST",
            f"{prefix}/sbom/upload",
            headers=headers,
            data={"asset_id": doc["asset_id"]},
            files={"file": (doc["filename"], raw_bytes, "application/json")},
            expected_statuses=(202,),
        ).json()
        _poll_ingestion_job(client, prefix, headers, up["id"])
        completed_job_by_file[doc["filename"]] = up["id"]
        sbom_jobs_executed += 1

    verify_doc = build_demo_remediation_verify_scan()
    verify_scan_id = completed_job_by_file.get(verify_doc["filename"])
    if not verify_scan_id:
        raw_bytes = json.dumps(verify_doc["payload"], indent=2).encode("utf-8")
        up = _req(
            client,
            "POST",
            f"{prefix}/scans/trivy",
            headers=headers,
            data={"asset_id": verify_doc["asset_id"]},
            files={"file": (verify_doc["filename"], raw_bytes, "application/json")},
            expected_statuses=(202,),
        ).json()
        _poll_ingestion_job(client, prefix, headers, up["id"])
        verify_scan_id = up["id"]
        scan_jobs_executed += 1

    # 5. Apply complete remediation lifecycle diversity across all required statuses
    findings = _req(
        client,
        "GET",
        f"{prefix}/findings?page=1&page_size=200",
        headers=headers,
        expected_statuses=(200,),
    ).json().get("items", [])
    by_key = {(f.get("cve_id"), f.get("asset_id")): f for f in findings}

    def _untouched(cve_id: str, asset_id: str) -> Optional[Dict[str, Any]]:
        item = by_key.get((cve_id, asset_id))
        if item and item.get("status") in ("DISCOVERED", "OPEN"):
            return item
        return None

    remediation_actions = 0

    # (a) ASSIGNED
    f_auth = _untouched("CVE-2024-3400", "AUTH-SRV-01")
    if f_auth:
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_auth['id']}/assign",
            headers=headers,
            json_body={
                "assignee_user_id": actor_user_id,
                "owner_team": "Identity & Network Security",
                "priority_level": "CRITICAL",
                "instructions": "[DEMO DATA] Apply PAN-OS 11.1.2-h3 hotfix and disable device telemetry until patched.",
            },
            expected_statuses=(201,),
        )
        remediation_actions += 1

    # (b) IN_PROGRESS + comment
    f_storage = _untouched("CVE-2023-34362", "STORAGE-01")
    if f_storage:
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_storage['id']}/assign",
            headers=headers,
            json_body={
                "assignee_user_id": actor_user_id,
                "owner_team": "Enterprise Data Operations",
                "priority_level": "CRITICAL",
                "instructions": "[DEMO DATA] Isolate external HTTP/HTTPS endpoints and install MOVEit Transfer 2023.0.1.",
            },
            expected_statuses=(201,),
        )
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_storage['id']}/transition",
            headers=headers,
            json_body={
                "target_status": "IN_PROGRESS",
                "reason": "[DEMO DATA] Maintenance window started; applying vendor hotfix and auditing IIS logs.",
            },
            expected_statuses=(200,),
        )
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_storage['id']}/comments",
            headers=headers,
            json_body={"body": "[DEMO DATA] External HTTPS portal disabled pending cumulative MOVEit patch."},
            expected_statuses=(201,),
        )
        remediation_actions += 1

    # (c) VERIFICATION_PENDING
    f_web = _untouched("CVE-2023-25690", "PROD-WEB-01")
    if f_web:
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_web['id']}/assign",
            headers=headers,
            json_body={
                "assignee_user_id": actor_user_id,
                "owner_team": "Edge Infrastructure & SRE",
                "priority_level": "CRITICAL",
                "instructions": "[DEMO DATA] Upgrade apache2 package to >= 2.4.56-1 on edge ingress.",
            },
            expected_statuses=(201,),
        )
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_web['id']}/transition",
            headers=headers,
            json_body={"target_status": "IN_PROGRESS", "reason": "[DEMO DATA] Rolling ingress patch in progress."},
            expected_statuses=(200,),
        )
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_web['id']}/evidence",
            headers=headers,
            data={
                "explanation": "[DEMO DATA] Upgraded apache2 to 2.4.56-1 and reloaded mod_proxy configuration.",
                "fixed_version": "2.4.56-1",
                "remediation_notes": "[DEMO DATA] Ready for verification re-scan.",
                "submit_for_verification": "true",
            },
            expected_statuses=(201,),
        )
        remediation_actions += 1

    # (d) VERIFIED (manual confirmation with evidence)
    f_cloud = _untouched("CVE-2024-21626", "CLOUD-APP-01")
    if f_cloud:
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_cloud['id']}/assign",
            headers=headers,
            json_body={
                "assignee_user_id": actor_user_id,
                "owner_team": "Cloud Security & Platform",
                "priority_level": "HIGH",
                "instructions": "[DEMO DATA] Upgrade container node runc runtime to 1.1.12+.",
            },
            expected_statuses=(201,),
        )
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_cloud['id']}/transition",
            headers=headers,
            json_body={"target_status": "IN_PROGRESS", "reason": "[DEMO DATA] Rolling node pool upgrade started."},
            expected_statuses=(200,),
        )
        evd_cloud = _req(
            client,
            "POST",
            f"{prefix}/findings/{f_cloud['id']}/evidence",
            headers=headers,
            data={
                "explanation": "[DEMO DATA] Updated containerd/runc package on Kubernetes worker pool to v1.1.12.",
                "fixed_version": "1.1.12",
                "submit_for_verification": "true",
            },
            expected_statuses=(201,),
        ).json()
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_cloud['id']}/verify",
            headers=headers,
            json_body={
                "method": "MANUAL",
                "outcome": "VERIFIED_FIXED",
                "evidence_ids": [evd_cloud["id"]],
                "note": "[DEMO DATA] Node runtime check confirmed runc 1.1.12 active across cluster.",
            },
            expected_statuses=(201,),
        )
        remediation_actions += 1

    # (e) CLOSED via clean follow-up Trivy verification scan
    f_dev = _untouched("CVE-2024-3094", "DEV-BUILD-01")
    if f_dev:
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_dev['id']}/assign",
            headers=headers,
            json_body={
                "assignee_user_id": actor_user_id,
                "owner_team": "Developer Productivity",
                "priority_level": "CRITICAL",
                "instructions": "[DEMO DATA] Replace compromised xz-utils 5.6.0 with verified clean 5.6.1.",
            },
            expected_statuses=(201,),
        )
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_dev['id']}/transition",
            headers=headers,
            json_body={"target_status": "IN_PROGRESS", "reason": "[DEMO DATA] Rebuilding CI runner base image."},
            expected_statuses=(200,),
        )
        evd_dev = _req(
            client,
            "POST",
            f"{prefix}/findings/{f_dev['id']}/evidence",
            headers=headers,
            data={
                "explanation": "[DEMO DATA] Replaced xz-utils 5.6.0 with clean 5.6.1 and ran follow-up Trivy scan.",
                "fixed_version": "5.6.1",
                "submit_for_verification": "true",
            },
            expected_statuses=(201,),
        ).json()
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_dev['id']}/verify",
            headers=headers,
            json_body={
                "method": "SCANNER",
                "scan_id": verify_scan_id,
                "evidence_ids": [evd_dev["id"]],
                "note": "[DEMO DATA] Verified against clean follow-up Trivy scan of DEV-BUILD-01.",
            },
            expected_statuses=(201,),
        )
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_dev['id']}/transition",
            headers=headers,
            json_body={
                "target_status": "CLOSED",
                "reason": "[DEMO DATA] Automated scanner verification passed; closing finding.",
            },
            expected_statuses=(200,),
        )
        remediation_actions += 1

    # (f) DEFERRED
    f_def = _untouched("CVE-2024-11357", "MONITOR-01")
    if f_def:
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_def['id']}/assign",
            headers=headers,
            json_body={
                "assignee_user_id": actor_user_id,
                "owner_team": "Site Reliability Engineering",
                "priority_level": "MEDIUM",
                "instructions": "[DEMO DATA] Upgrade goodlayers-core plugin to >= 2.0.10 during next staging release.",
            },
            expected_statuses=(201,),
        )
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_def['id']}/transition",
            headers=headers,
            json_body={
                "target_status": "DEFERRED",
                "reason": "[DEMO DATA] Deferred to scheduled sprint window; staging console restricted to internal VPN.",
            },
            expected_statuses=(200,),
        )
        remediation_actions += 1

    # (g) ACCEPTED_RISK via formal approval endpoint
    f_acc = _untouched("CVE-2024-20910", "PROD-DB-01")
    if f_acc:
        acc_req = _req(
            client,
            "POST",
            f"{prefix}/findings/{f_acc['id']}/risk-acceptance",
            headers=headers,
            json_body={
                "risk_owner": "Database Reliability Engineering",
                "business_justification": "[DEMO DATA] Low-severity info disclosure requires high privilege and cannot be patched before Q2 Oracle RU window.",
                "compensating_controls": "[DEMO DATA] Segmented VPC subnet, MFA bastion access, and SIEM query auditing enabled.",
                "expires_at": time.time() + (90.0 * 86400.0),
                "supporting_evidence": "[DEMO DATA] DB segmentation verification ticket #DB-2026-104.",
            },
            expected_statuses=(201,),
        ).json()
        _req(
            client,
            "POST",
            f"{prefix}/findings/{f_acc['id']}/risk-acceptance/{acc_req['id']}/approve",
            headers=headers,
            json_body={"approval_note": "[DEMO DATA] Compensating database perimeter controls verified; exception granted for 90 days."},
            expected_statuses=(200,),
        )
        remediation_actions += 1

    # 6. Execute ML /analyze evaluations & signed AuditCertificates across all 4 ML classes
    existing_decisions = _req(client, "GET", f"{prefix}/decisions?limit=200", headers=headers, expected_statuses=(200,)).json()
    existing_eval_keys = {(d.get("cve_id"), d.get("asset_id")) for d in existing_decisions}
    evaluations_created = 0
    for item in DEMO_ANALYSES:
        if (item["cve_id"], item["asset_id"]) in existing_eval_keys:
            continue
        _req(client, "POST", f"{prefix}/analyze", headers=headers, json_body=item, expected_statuses=(200,))
        evaluations_created += 1

    # 7. Generate PDF, CSV, JSON reports + schedule idempotently
    existing_reports = _req(
        client,
        "GET",
        f"{prefix}/reports/history?page=1&page_size=200",
        headers=headers,
        expected_statuses=(200,),
    ).json().get("items", [])
    existing_report_keys = {(r.get("report_type"), r.get("export_format")) for r in existing_reports}
    reports_created = 0
    for rtype, fmt in DEMO_REPORT_SPECS:
        if (rtype, fmt) in existing_report_keys:
            continue
        _req(
            client,
            "POST",
            f"{prefix}/reports/generate",
            headers=headers,
            json_body={"report_type": rtype, "export_format": fmt, "filters": {}},
            expected_statuses=(201,),
        )
        reports_created += 1

    existing_schedules = _req(client, "GET", f"{prefix}/reports/schedules", headers=headers, expected_statuses=(200,)).json()
    schedules_created = 0
    if not any(s.get("name") == DEMO_SCHEDULE_SPEC["name"] for s in existing_schedules):
        _req(
            client,
            "POST",
            f"{prefix}/reports/schedules",
            headers=headers,
            json_body={**DEMO_SCHEDULE_SPEC, "filters": {}},
            expected_statuses=(201,),
        )
        schedules_created += 1

    posture = _req(client, "GET", f"{prefix}/analytics/security-posture", headers=headers, expected_statuses=(200,)).json()
    return {
        "org_id": org_id,
        "org_name": user_info.get("organization_name") or org_name,
        "org_created": org_created,
        "readiness_environment": (ready_snapshot.get("details") or {}).get("environment"),
        "readiness_dialect": ((ready_snapshot.get("details") or {}).get("database") or {}).get("dialect"),
        "kev_synced": kev_synced,
        "cves_queried": cves_imported,
        "assets_created": assets_created,
        "scan_jobs_executed": scan_jobs_executed,
        "sbom_jobs_executed": sbom_jobs_executed,
        "remediation_actions": remediation_actions,
        "evaluations_created": evaluations_created,
        "reports_created": reports_created,
        "schedules_created": schedules_created,
        "overview_kpis": posture.get("overview"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Idempotent API seeder for persistent CYBERSEV-AI deployments")
    parser.add_argument("--base-url", required=True, help="Backend base URL (e.g. https://cybersev-ai-backend.onrender.com)")
    parser.add_argument("--admin-email", required=True, help="Demo organization admin email")
    parser.add_argument("--admin-name", default="Demo Security Administrator", help="Demo admin display name")
    parser.add_argument("--org-name", default=DEMO_ORG_NAME, help="Demo organization name")
    parser.add_argument(
        "--allow-non-prod",
        action="store_true",
        help="Allow seeding against non-production/SQLite environments (NEVER use for live cloud demo verification)",
    )
    parser.add_argument("--skip-kev-sync", action="store_true", help="Skip live CISA KEV catalog sync")
    parser.add_argument("--refresh-nvd", action="store_true", help="Force live NVD 2.0 refresh per CVE")
    args = parser.parse_args()

    pw = os.getenv("CYBERSEV_DEMO_ADMIN_PASSWORD") or getpass.getpass(
        f"Enter runtime password for {args.admin_email}: "
    )
    if len(pw) < 8:
        raise SystemExit("Password must be at least 8 characters.")

    with httpx.Client(timeout=45.0) as client:
        summary = run_production_api_seed(
            client,
            base_url=args.base_url,
            admin_email=args.admin_email,
            password=pw,
            admin_name=args.admin_name,
            org_name=args.org_name,
            allow_non_prod=args.allow_non_prod,
            sync_kev_live=not args.skip_kev_sync,
            refresh_nvd_live=args.refresh_nvd,
        )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
