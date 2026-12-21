from typing import Any, Dict, List, Optional


def _extract_trivy_cvss(cvss_dict: Any) -> Dict[str, Any]:
    if not isinstance(cvss_dict, dict):
        return {"cvss_score": None, "cvss_vector": None, "cvss_source": None}
    # Prefer NVD over vendor sources
    ordered_keys = ["nvd"] + [k for k in cvss_dict.keys() if k != "nvd"]
    for src in ordered_keys:
        entry = cvss_dict.get(src)
        if not isinstance(entry, dict):
            continue
        score = (
            entry.get("V3Score")
            if entry.get("V3Score") is not None
            else (entry.get("V40Score") if entry.get("V40Score") is not None else entry.get("V2Score"))
        )
        vector = entry.get("V3Vector") or entry.get("V40Vector") or entry.get("V2Vector")
        parsed_score: Optional[float] = None
        if score is not None and not isinstance(score, bool):
            try:
                parsed_score = float(score)
            except (TypeError, ValueError):
                parsed_score = None
        if parsed_score is not None or vector is not None:
            return {
                "cvss_score": parsed_score,
                "cvss_vector": str(vector) if vector else None,
                "cvss_source": src,
            }
    return {"cvss_score": None, "cvss_vector": None, "cvss_source": None}


def parse_trivy_report(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validates and parses Trivy JSON reports (filesystem, container image, repository scans).
    Returns normalized records alongside structured rejected-record errors.
    """
    if not isinstance(payload, dict):
        raise ValueError("Trivy report must be a JSON object.")

    results = payload.get("Results")
    if results is None or not isinstance(results, list):
        raise ValueError("Invalid Trivy JSON format: missing 'Results' array.")

    artifact_name = payload.get("ArtifactName")
    artifact_type = payload.get("ArtifactType")
    scan_timestamp = payload.get("CreatedAt")
    schema_version = payload.get("SchemaVersion")

    records: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    for r_idx, result_block in enumerate(results):
        if not isinstance(result_block, dict):
            errors.append({"index": r_idx, "error": "Malformed Results block (expected object)."})
            continue

        target = result_block.get("Target") or artifact_name or "unknown-target"
        ecosystem = result_block.get("Type") or result_block.get("Class") or "os-pkg"
        vulns = result_block.get("Vulnerabilities")
        if vulns is None:
            continue
        if not isinstance(vulns, list):
            errors.append({"target": target, "error": "Malformed 'Vulnerabilities' field (expected array)."})
            continue

        for v_idx, v in enumerate(vulns):
            if not isinstance(v, dict):
                errors.append({"target": target, "index": v_idx, "error": "Vulnerability entry must be an object."})
                continue

            vuln_id = str(v.get("VulnerabilityID") or "").strip().upper()
            pkg_name = str(v.get("PkgName") or "").strip()
            if not vuln_id or not pkg_name:
                errors.append(
                    {
                        "target": target,
                        "index": v_idx,
                        "error": "Missing required VulnerabilityID or PkgName.",
                    }
                )
                continue

            cvss_info = _extract_trivy_cvss(v.get("CVSS"))
            cwe_ids = [str(c).strip().upper() for c in (v.get("CweIDs") or []) if str(c).strip()]
            refs = [str(r).strip() for r in (v.get("References") or []) if str(r).strip()]
            primary_url = str(v.get("PrimaryURL") or "").strip()
            if primary_url and primary_url not in refs:
                refs.insert(0, primary_url)

            pkg_id = v.get("PkgID") or ""
            purl: Optional[str] = None
            if isinstance(v.get("PkgIdentifier"), dict):
                purl = v["PkgIdentifier"].get("PURL")
            elif str(pkg_id).startswith("pkg:"):
                purl = str(pkg_id)

            vendor_ids = [
                str(x).strip().upper()
                for x in (v.get("VendorIDs") or [])
                if str(x).strip()
            ]
            advisory_aliases = sorted({a for a in ([vuln_id] + vendor_ids) if a})

            records.append(
                {
                    "cve_id": vuln_id if vuln_id.startswith("CVE-") else None,
                    "advisory_id": vuln_id,
                    "advisory_aliases": advisory_aliases,
                    "package_name": pkg_name,
                    "package_ecosystem": str(ecosystem),
                    "installed_version": str(v.get("InstalledVersion") or "").strip() or None,
                    "fixed_version": str(v.get("FixedVersion") or "").strip() or None,
                    "purl": purl,
                    "cpe": None,
                    "scanner_source": "Trivy",
                    "scanner_severity": str(v.get("Severity") or "UNKNOWN").upper(),
                    "title": str(v.get("Title") or "").strip() or None,
                    "description": str(v.get("Description") or "").strip() or None,
                    "cvss_score": cvss_info["cvss_score"],
                    "cvss_vector": cvss_info["cvss_vector"],
                    "cwe_ids": cwe_ids,
                    "references": refs[:25],
                    "target": str(target),
                    "artifact_name": str(artifact_name) if artifact_name else str(target),
                    "artifact_type": str(artifact_type) if artifact_type else None,
                }
            )

    return {
        "scanner": "Trivy",
        "schema_version": schema_version,
        "artifact_name": artifact_name,
        "artifact_type": artifact_type,
        "scan_timestamp": scan_timestamp,
        "total_records": len(records) + len(errors),
        "records": records,
        "errors": errors,
    }
