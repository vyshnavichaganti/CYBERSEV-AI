from typing import Any, Dict, List, Optional


def _extract_grype_cvss(cvss_list: Any) -> Dict[str, Any]:
    if not isinstance(cvss_list, list) or not cvss_list:
        return {"cvss_score": None, "cvss_vector": None}
    for entry in cvss_list:
        if not isinstance(entry, dict):
            continue
        metrics = entry.get("metrics") or {}
        score = metrics.get("baseScore")
        vector = entry.get("vector")
        if score is not None or vector is not None:
            return {
                "cvss_score": float(score) if score is not None else None,
                "cvss_vector": str(vector) if vector else None,
            }
    return {"cvss_score": None, "cvss_vector": None}


def parse_grype_report(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validates and parses Grype JSON reports (`matches`, `source`, `descriptor`).
    Returns normalized records alongside structured rejected-record errors.
    """
    if not isinstance(payload, dict):
        raise ValueError("Grype report must be a JSON object.")

    matches = payload.get("matches")
    if matches is None or not isinstance(matches, list):
        raise ValueError("Invalid Grype JSON format: missing 'matches' array.")

    source_meta = payload.get("source") if isinstance(payload.get("source"), dict) else {}
    descriptor = payload.get("descriptor") if isinstance(payload.get("descriptor"), dict) else {}

    artifact_name: Optional[str] = None
    target_info = source_meta.get("target")
    if isinstance(target_info, dict):
        artifact_name = target_info.get("userInput") or target_info.get("imageID")
    elif isinstance(target_info, str):
        artifact_name = target_info
    artifact_type = source_meta.get("type")
    scan_timestamp = descriptor.get("timestamp")

    records: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    for idx, match in enumerate(matches):
        if not isinstance(match, dict):
            errors.append({"index": idx, "error": "Malformed match entry (expected object)."})
            continue

        vuln = match.get("vulnerability")
        artifact = match.get("artifact")
        if not isinstance(vuln, dict) or not isinstance(artifact, dict):
            errors.append({"index": idx, "error": "Match missing 'vulnerability' or 'artifact' object."})
            continue

        vuln_id = str(vuln.get("id") or "").strip().upper()
        pkg_name = str(artifact.get("name") or "").strip()
        if not vuln_id or not pkg_name:
            errors.append({"index": idx, "error": "Match missing vulnerability.id or artifact.name."})
            continue

        fix_info = vuln.get("fix") if isinstance(vuln.get("fix"), dict) else {}
        fix_versions = fix_info.get("versions") or []
        fixed_version = ", ".join(str(x).strip() for x in fix_versions if str(x).strip()) or None

        cvss_info = _extract_grype_cvss(vuln.get("cvss"))

        cpes = artifact.get("cpes") or []
        cpe_str: Optional[str] = None
        if isinstance(cpes, list) and cpes:
            first_cpe = cpes[0]
            if isinstance(first_cpe, dict):
                cpe_str = first_cpe.get("cpe")
            elif isinstance(first_cpe, str):
                cpe_str = first_cpe

        match_details = match.get("matchDetails") or []
        match_type: Optional[str] = None
        if isinstance(match_details, list) and match_details and isinstance(match_details[0], dict):
            match_type = match_details[0].get("type")

        refs = [str(u).strip() for u in (vuln.get("urls") or []) if str(u).strip()]
        cwe_ids: List[str] = []
        for cwe in (vuln.get("cwes") or []):
            if isinstance(cwe, dict) and cwe.get("cwe"):
                cwe_ids.append(str(cwe["cwe"]).strip().upper())
            elif isinstance(cwe, str) and cwe.strip():
                cwe_ids.append(cwe.strip().upper())

        related_ids = [
            str(rv.get("id")).strip().upper()
            for rv in (match.get("relatedVulnerabilities") or [])
            if isinstance(rv, dict) and rv.get("id") and str(rv.get("id")).strip()
        ]
        advisory_aliases = sorted({a for a in ([vuln_id] + related_ids) if a})

        records.append(
            {
                "cve_id": vuln_id if vuln_id.startswith("CVE-") else None,
                "advisory_id": vuln_id,
                "advisory_aliases": advisory_aliases,
                "package_name": pkg_name,
                "package_ecosystem": str(artifact.get("type") or "unknown"),
                "installed_version": str(artifact.get("version") or "").strip() or None,
                "fixed_version": fixed_version,
                "purl": str(artifact.get("purl")).strip() if artifact.get("purl") else None,
                "cpe": cpe_str,
                "scanner_source": "Grype",
                "scanner_severity": str(vuln.get("severity") or "UNKNOWN").upper(),
                "title": vuln_id,
                "description": str(vuln.get("description") or "").strip() or None,
                "cvss_score": cvss_info["cvss_score"],
                "cvss_vector": cvss_info["cvss_vector"],
                "cwe_ids": cwe_ids,
                "references": refs[:25],
                "match_type": match_type,
                "target": artifact_name or "unknown-target",
                "artifact_name": artifact_name,
                "artifact_type": artifact_type,
            }
        )

    return {
        "scanner": "Grype",
        "scanner_version": descriptor.get("version"),
        "artifact_name": artifact_name,
        "artifact_type": artifact_type,
        "scan_timestamp": scan_timestamp,
        "total_records": len(records) + len(errors),
        "records": records,
        "errors": errors,
    }
