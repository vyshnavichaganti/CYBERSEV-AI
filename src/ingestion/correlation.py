import hashlib
import json
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.db.models import AssetRecord, VulnerabilityRecord
from src.ingestion.sbom_parser import parse_cpe, parse_purl
from src.ingestion.version_ranges import (
    compare_versions,
    evaluate_version_against_ranges,
    normalize_ecosystem,
)


def compute_correlation_key(
    asset_id: Optional[str],
    cve_id: Optional[str],
    advisory_id: Optional[str],
    package_name: str,
    installed_version: Optional[str],
) -> str:
    """
    Computes a deterministic correlation key so duplicate detections of the same
    (asset, vulnerability, package, version) across Trivy, Grype, and SBOMs
    correlate into one FindingRecord with merged provenance.
    """
    vuln_token = (cve_id or advisory_id or "UNKNOWN").strip().upper()
    asset_token = (asset_id or "UNMAPPED").strip()
    pkg_token = package_name.strip().lower()
    ver_token = (installed_version or "").strip().lower()
    raw = f"{asset_token}|{vuln_token}|{pkg_token}|{ver_token}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]


def resolve_asset_for_ingestion(
    db: Session,
    org_id: str,
    explicit_asset_id: Optional[str],
    target: Optional[str],
    artifact_name: Optional[str],
) -> Tuple[Optional[AssetRecord], str, float]:
    """
    Resolves an asset within `org_id`:
    - Explicit asset_id must belong to `org_id` and not be ARCHIVED.
    - Otherwise attempts unique case-insensitive match against active asset_name or hostname.
    """
    if explicit_asset_id:
        asset = (
            db.query(AssetRecord)
            .filter(
                AssetRecord.asset_id == explicit_asset_id,
                AssetRecord.org_id == org_id,
                AssetRecord.status != "ARCHIVED",
            )
            .first()
        )
        if asset:
            return asset, "EXPLICIT_ASSET_ID", 1.0
        return None, "EXPLICIT_ASSET_NOT_FOUND", 0.0

    candidates_str = [s.strip().lower() for s in (artifact_name, target) if s and s.strip()]
    if not candidates_str:
        return None, "UNMAPPED", 0.0

    org_assets = (
        db.query(AssetRecord)
        .filter(AssetRecord.org_id == org_id, AssetRecord.status != "ARCHIVED")
        .all()
    )
    matched: List[AssetRecord] = []
    for a in org_assets:
        a_name = (a.asset_name or "").strip().lower()
        a_host = (a.hostname or "").strip().lower()
        if any(c == a_name or (a_host and c == a_host) for c in candidates_str):
            matched.append(a)

    if len(matched) == 1:
        return matched[0], "AUTO_NAME_OR_HOSTNAME", 0.85
    if len(matched) > 1:
        return None, "AMBIGUOUS_ASSET_MATCH", 0.0
    return None, "UNMAPPED", 0.0


def extract_cpe_ranges_from_vuln(vuln: VulnerabilityRecord) -> Tuple[List[str], List[Dict[str, Any]]]:
    """
    Extracts plain CPE strings and structured version-range dicts from VulnerabilityRecord.affected_cpes_json.
    Supports both NVD range dicts ({cpes, ranges}) and legacy CPE string lists.
    """
    cpe_strings: List[str] = []
    ranges: List[Dict[str, Any]] = []
    if not getattr(vuln, "affected_cpes_json", None):
        return cpe_strings, ranges
    try:
        loaded = json.loads(vuln.affected_cpes_json)
    except Exception:
        return cpe_strings, ranges

    if isinstance(loaded, dict):
        cpe_strings = [str(c) for c in (loaded.get("cpes") or []) if isinstance(c, str)]
        for r in loaded.get("ranges") or []:
            if isinstance(r, dict) and r.get("vulnerable") is not False:
                ranges.append(r)
        return cpe_strings, ranges

    if isinstance(loaded, list):
        for entry in loaded:
            if isinstance(entry, str):
                cpe_strings.append(entry)
                parts = entry.split(":")
                if len(parts) >= 6 and parts[1] == "2.3":
                    ranges.append(
                        {
                            "criteria": entry,
                            "vendor": parts[3].lower() if parts[3] not in ("*", "-") else None,
                            "product": parts[4].lower() if parts[4] not in ("*", "-") else None,
                            "exact_version": parts[5] if parts[5] not in ("*", "-") else None,
                        }
                    )
            elif isinstance(entry, dict) and entry.get("vulnerable") is not False:
                ranges.append(entry)
                if entry.get("criteria"):
                    cpe_strings.append(str(entry["criteria"]))
    return cpe_strings, ranges


def build_vulnerability_product_index(db: Session) -> Dict[str, List[VulnerabilityRecord]]:
    """
    Loads VulnerabilityRecord entries once per SBOM ingestion job and indexes them by
    normalized product token (including CPE products in affected_cpes_json) to avoid O(components * CVEs) queries.
    """
    index: Dict[str, List[VulnerabilityRecord]] = {}
    vulns = db.query(VulnerabilityRecord).all()
    for v in vulns:
        prod_keys: Set[str] = set()
        if v.product and v.product.strip().lower() not in ("", "unknown", "*"):
            prod_keys.add(v.product.strip().lower())
        cpes, rngs = extract_cpe_ranges_from_vuln(v)
        for cpe_str in cpes:
            parsed = parse_cpe(cpe_str)
            if parsed.get("product"):
                prod_keys.add(parsed["product"].lower())
        for r in rngs:
            if r.get("product"):
                prod_keys.add(str(r["product"]).strip().lower())
        for pk in prod_keys:
            index.setdefault(pk, []).append(v)
    return index


def _query_candidate_vulns_by_products(
    db: Session,
    product_candidates: Set[str],
) -> List[VulnerabilityRecord]:
    if not product_candidates:
        return []
    candidates_list = sorted(product_candidates)
    rows = (
        db.query(VulnerabilityRecord)
        .filter(func.lower(VulnerabilityRecord.product).in_(candidates_list))
        .all()
    )
    seen_ids = {r.cve_id for r in rows}
    # Check CPE criteria entries if VulnerabilityRecord.product differed from CPE product token
    for prod_tok in candidates_list:
        cpe_rows = (
            db.query(VulnerabilityRecord)
            .filter(VulnerabilityRecord.affected_cpes_json.ilike(f"%:{prod_tok}:%"))
            .all()
        )
        for r in cpe_rows:
            if r.cve_id not in seen_ids:
                seen_ids.add(r.cve_id)
                rows.append(r)
    return rows


def match_sbom_component_to_vulnerabilities(
    db: Session,
    comp: Dict[str, Any],
    kev_client: Any,
    vuln_index: Optional[Dict[str, List[VulnerabilityRecord]]] = None,
) -> Dict[str, Any]:
    """
    Conservatively matches a normalized SBOM component against cached VulnerabilityRecord entries
    and CISA KEV using normalized package/ecosystem identity and authoritative version ranges.
    Never treats missing versions or unsupported version/range semantics as patched or falsely vulnerable.
    """
    cpe = comp.get("cpe")
    purl = comp.get("purl")
    cpe_info = parse_cpe(cpe)
    purl_info = parse_purl(purl)

    vendor = cpe_info.get("vendor") or purl_info.get("namespace")
    product = cpe_info.get("product") or purl_info.get("name") or comp.get("name")
    comp_ver = (
        str(comp.get("version") or "").strip()
        or (purl_info.get("version") or "").strip()
        or (cpe_info.get("version") or "").strip()
        or None
    )
    comp_eco = normalize_ecosystem(purl_info.get("ecosystem") or comp.get("ecosystem"))

    product_candidates: Set[str] = {
        p.strip().lower()
        for p in (product, purl_info.get("name"), cpe_info.get("product"), comp.get("name"))
        if p and str(p).strip()
    }
    product_clean = (product or "").strip().lower()
    vendor_clean = (vendor or "").strip().lower() if vendor else None

    if not cpe and not purl:
        return {
            "match_status": "UNRESOLVED",
            "match_method": "NONE",
            "match_confidence": 0.0,
            "matched_cves": [],
            "resolution_reason": "Missing CPE and PURL identifiers; component cannot be reliably mapped to CVE intelligence.",
        }

    if not comp_ver:
        return {
            "match_status": "UNRESOLVED",
            "match_method": "MISSING_VERSION",
            "match_confidence": 0.0,
            "matched_cves": [],
            "resolution_reason": "Missing installed package version; cannot evaluate vulnerability ranges safely.",
        }

    matched_cves: List[Dict[str, Any]] = []
    excluded_cves: List[str] = []
    ambiguous_cves: List[Tuple[str, str]] = []
    evaluated_cve_ids: Set[str] = set()
    seen_matched_ids: Set[str] = set()

    if product_candidates:
        if vuln_index is not None:
            cand_vulns: List[VulnerabilityRecord] = []
            seen_cand_ids: Set[str] = set()
            for prod_tok in product_candidates:
                for v in vuln_index.get(prod_tok, []):
                    if v.cve_id not in seen_cand_ids:
                        seen_cand_ids.add(v.cve_id)
                        cand_vulns.append(v)
        else:
            cand_vulns = _query_candidate_vulns_by_products(db, product_candidates)

        comp_cpe_base = None
        if cpe_info.get("vendor") and cpe_info.get("product"):
            comp_cpe_base = f"cpe:2.3:a:{cpe_info['vendor']}:{cpe_info['product']}:"

        for v in cand_vulns:
            v_prod = (v.product or "").strip().lower()
            v_vend = (v.vendor or "").strip().lower()
            cpe_strings, cpe_ranges = extract_cpe_ranges_from_vuln(v)

            vendor_prod_hit = bool(
                v_prod in product_candidates
                and (not vendor_clean or v_vend in (vendor_clean, "unknown", "unknown_vendor"))
            )
            matching_ranges = []
            for rng in cpe_ranges:
                r_prod = (rng.get("product") or "").strip().lower()
                r_vend = (rng.get("vendor") or "").strip().lower()
                if r_prod and r_prod not in product_candidates:
                    continue
                if vendor_clean and r_vend and r_vend not in (vendor_clean, "unknown", "unknown_vendor", "*"):
                    continue
                matching_ranges.append(rng)

            exact_cpe_hit = bool(
                cpe
                and any(
                    cpe.lower() == c.lower()
                    or (comp_cpe_base and c.lower().startswith(comp_cpe_base))
                    for c in cpe_strings
                )
            )
            if not (exact_cpe_hit or vendor_prod_hit or matching_ranges):
                continue

            evaluated_cve_ids.add(v.cve_id)
            eval_ranges = matching_ranges if matching_ranges else cpe_ranges
            eval_res = evaluate_version_against_ranges(comp_ver, comp_eco, eval_ranges)
            verdict = eval_res["status"]

            if verdict == "IN_RANGE":
                if v.cve_id not in seen_matched_ids:
                    seen_matched_ids.add(v.cve_id)
                    matched_cves.append(
                        {
                            "cve_id": v.cve_id,
                            "advisory_id": v.cve_id,
                            "description": v.description,
                            "cvss_score": v.cvss_score,
                            "cvss_severity": v.cvss_severity,
                            "cwe_id": v.cwe_id,
                            "fixed_version": eval_res.get("fixed_version"),
                            "match_method": "EXACT_CPE_VERSION" if exact_cpe_hit else "CPE_VERSION_RANGE",
                            "match_confidence": 0.95 if exact_cpe_hit else 0.85,
                            "range_reason": eval_res["reason"],
                        }
                    )
            elif verdict == "OUT_OF_RANGE":
                excluded_cves.append(v.cve_id)
            elif verdict == "ECOSYSTEM_MISMATCH":
                continue
            else:
                ambiguous_cves.append((v.cve_id, eval_res["reason"]))

        # Also check CISA KEV catalog ONLY for CVEs not already evaluated against authoritative NVD version ranges
        if kev_client and hasattr(kev_client, "_kev_map"):
            ver_supported = compare_versions(comp_ver, comp_ver, comp_eco) is not None
            for cve_id, entry in kev_client._kev_map.items():
                if cve_id in evaluated_cve_ids or cve_id in seen_matched_ids:
                    continue
                k_prod = (entry.get("product") or "").strip().lower().replace(" ", "_")
                k_vend = (entry.get("vendor") or "").strip().lower().replace(" ", "_")
                if k_prod and k_prod in product_candidates and (not vendor_clean or vendor_clean == k_vend):
                    if not ver_supported:
                        ambiguous_cves.append(
                            (
                                cve_id,
                                f"Unsupported or ambiguous version '{comp_ver}' for ecosystem '{comp_eco or 'generic'}'; cannot verify KEV product match safely.",
                            )
                        )
                        continue
                    seen_matched_ids.add(cve_id)
                    matched_cves.append(
                        {
                            "cve_id": cve_id,
                            "advisory_id": cve_id,
                            "description": entry.get("vulnerability_name") or f"CISA KEV entry for {entry.get('vendor')} {entry.get('product')}",
                            "cvss_score": None,
                            "cvss_severity": None,
                            "cwe_id": None,
                            "fixed_version": None,
                            "match_method": "CISA_KEV_PRODUCT",
                            "match_confidence": 0.70,
                        }
                    )

    if matched_cves:
        top_conf = max(m["match_confidence"] for m in matched_cves)
        return {
            "match_status": "MATCHED_VULNERABLE",
            "match_method": matched_cves[0]["match_method"],
            "match_confidence": top_conf,
            "matched_cves": matched_cves,
            "resolution_reason": f"Matched {len(matched_cves)} vulnerability record(s) via {matched_cves[0]['match_method']}.",
        }

    if ambiguous_cves:
        first_cve, first_reason = ambiguous_cves[0]
        return {
            "match_status": "UNRESOLVED",
            "match_method": "VERSION_OR_RANGE_AMBIGUOUS",
            "match_confidence": 0.0,
            "matched_cves": [],
            "resolution_reason": f"Unresolved version comparison for {first_cve}: {first_reason}",
        }

    if excluded_cves:
        return {
            "match_status": "MATCHED_CLEAN",
            "match_method": "VERSION_RANGE_EXCLUDED",
            "match_confidence": 0.90,
            "matched_cves": [],
            "resolution_reason": (
                f"Evaluated {len(excluded_cves)} candidate advisory/advisories ({', '.join(excluded_cves[:5])}); "
                f"installed version '{comp_ver}' is outside all authoritative vulnerable ranges."
            ),
        }

    return {
        "match_status": "UNRESOLVED",
        "match_method": "CPE_PURL_LOCAL_LOOKUP",
        "match_confidence": 0.50,
        "matched_cves": [],
        "resolution_reason": (
            "No matching CVE found in cached NVD/KEV catalog for this CPE/PURL; "
            "offline or partial CVE coverage cannot certify this component as vulnerability-free."
        ),
    }


def merge_finding_provenance(
    existing_sources_json: Optional[str],
    existing_refs_json: Optional[str],
    existing_cwes_json: Optional[str],
    incoming_record: Dict[str, Any],
    scan_id: str,
) -> Dict[str, str]:
    """
    Merges multi-scanner source records, references, and CWEs without discarding
    conflicting scanner-reported severities or scores.
    """
    sources: List[Dict[str, Any]] = []
    if existing_sources_json:
        try:
            sources = json.loads(existing_sources_json)
        except Exception:
            sources = []

    sources.append(
        {
            "scanner_source": incoming_record.get("scanner_source"),
            "scanner_severity": incoming_record.get("scanner_severity"),
            "cvss_score": incoming_record.get("cvss_score"),
            "cvss_vector": incoming_record.get("cvss_vector"),
            "scan_id": scan_id,
            "observed_at": time.time(),
        }
    )

    refs: List[str] = []
    if existing_refs_json:
        try:
            refs = json.loads(existing_refs_json)
        except Exception:
            refs = []
    for r in incoming_record.get("references") or []:
        if r not in refs:
            refs.append(r)

    cwes: List[str] = []
    if existing_cwes_json:
        try:
            cwes = json.loads(existing_cwes_json)
        except Exception:
            cwes = []
    for c in incoming_record.get("cwe_ids") or []:
        if c not in cwes:
            cwes.append(c)

    return {
        "sources_json": json.dumps(sources[-20:]),
        "source_references_json": json.dumps(refs[:40]),
        "cwe_ids_json": json.dumps(cwes[:20]),
    }
