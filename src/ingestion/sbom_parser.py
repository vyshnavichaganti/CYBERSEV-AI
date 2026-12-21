from typing import Any, Dict, List, Optional
from urllib.parse import unquote


def parse_purl(purl: Optional[str]) -> Dict[str, Optional[str]]:
    if not purl or not str(purl).startswith("pkg:"):
        return {"ecosystem": None, "namespace": None, "name": None, "version": None}
    try:
        body = str(purl)[4:].split("?", 1)[0].split("#", 1)[0]
        version = None
        if "@" in body:
            body, version = body.rsplit("@", 1)
            version = unquote(version)
        parts = body.split("/")
        ecosystem = parts[0].lower() if parts else None
        name = unquote(parts[-1]) if len(parts) >= 2 else None
        namespace = "/".join(unquote(p) for p in parts[1:-1]) if len(parts) > 2 else None
        return {"ecosystem": ecosystem, "namespace": namespace, "name": name, "version": version}
    except Exception:
        return {"ecosystem": None, "namespace": None, "name": None, "version": None}


def parse_cpe(cpe: Optional[str]) -> Dict[str, Optional[str]]:
    if not cpe or not str(cpe).startswith("cpe:"):
        return {"vendor": None, "product": None, "version": None}
    parts = str(cpe).split(":")
    if len(parts) >= 6 and parts[1] == "2.3":
        return {
            "vendor": parts[3].lower() if parts[3] not in ("*", "-", "") else None,
            "product": parts[4].lower() if parts[4] not in ("*", "-", "") else None,
            "version": parts[5] if parts[5] not in ("*", "-", "") else None,
        }
    return {"vendor": None, "product": None, "version": None}


def _extract_cyclonedx_licenses(comp: Dict[str, Any]) -> Optional[str]:
    licenses = comp.get("licenses") or []
    names: List[str] = []
    if isinstance(licenses, list):
        for entry in licenses:
            if not isinstance(entry, dict):
                continue
            if entry.get("expression"):
                names.append(str(entry["expression"]))
            elif isinstance(entry.get("license"), dict):
                lic = entry["license"]
                val = lic.get("id") or lic.get("name")
                if val:
                    names.append(str(val))
    return ", ".join(names) if names else None


def parse_cyclonedx_sbom(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Parses a CycloneDX JSON SBOM document."""
    if payload.get("bomFormat") != "CycloneDX":
        raise ValueError("Invalid CycloneDX SBOM: missing bomFormat == 'CycloneDX'.")

    spec_version = str(payload.get("specVersion") or "unknown")
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    meta_component = metadata.get("component") if isinstance(metadata.get("component"), dict) else {}
    doc_name = meta_component.get("name") or payload.get("serialNumber") or "CycloneDX SBOM"

    dep_map: Dict[str, List[str]] = {}
    for dep in payload.get("dependencies") or []:
        if isinstance(dep, dict) and dep.get("ref"):
            dep_map[str(dep["ref"])] = [str(d) for d in (dep.get("dependsOn") or [])]

    raw_components = payload.get("components")
    if raw_components is None:
        raw_components = []
    if not isinstance(raw_components, list):
        raise ValueError("Invalid CycloneDX SBOM: 'components' must be an array.")

    components: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    for idx, comp in enumerate(raw_components):
        if not isinstance(comp, dict):
            errors.append({"index": idx, "error": "Component entry must be an object."})
            continue
        name = str(comp.get("name") or "").strip()
        if not name:
            errors.append({"index": idx, "error": "CycloneDX component missing required 'name'."})
            continue

        purl = str(comp.get("purl")).strip() if comp.get("purl") else None
        cpe = str(comp.get("cpe")).strip() if comp.get("cpe") else None
        purl_info = parse_purl(purl)
        supplier_obj = comp.get("supplier")
        supplier = (
            supplier_obj.get("name")
            if isinstance(supplier_obj, dict)
            else (str(supplier_obj) if supplier_obj else None)
        )
        bom_ref = str(comp.get("bom-ref") or purl or name)

        components.append(
            {
                "name": name,
                "version": str(comp.get("version") or "").strip() or purl_info["version"],
                "purl": purl,
                "cpe": cpe,
                "ecosystem": purl_info["ecosystem"] or comp.get("type") or "library",
                "supplier": supplier,
                "license": _extract_cyclonedx_licenses(comp),
                "dependencies": dep_map.get(bom_ref, []),
            }
        )

    return {
        "sbom_format": "CycloneDX",
        "spec_version": spec_version,
        "document_name": str(doc_name),
        "timestamp": metadata.get("timestamp"),
        "components": components,
        "errors": errors,
        "metadata": metadata,
    }


def parse_spdx_sbom(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Parses an SPDX JSON SBOM document."""
    spdx_version = payload.get("spdxVersion")
    if not spdx_version and payload.get("SPDXID") != "SPDXRef-DOCUMENT":
        raise ValueError("Invalid SPDX SBOM: missing 'spdxVersion' or 'SPDXID'.")

    packages = payload.get("packages")
    if packages is None:
        packages = []
    if not isinstance(packages, list):
        raise ValueError("Invalid SPDX SBOM: 'packages' must be an array.")

    rel_map: Dict[str, List[str]] = {}
    for rel in payload.get("relationships") or []:
        if isinstance(rel, dict) and rel.get("spdxElementId") and rel.get("relatedSpdxElement"):
            rel_map.setdefault(str(rel["spdxElementId"]), []).append(
                f"{rel.get('relationshipType', 'DEPENDS_ON')}:{rel['relatedSpdxElement']}"
            )

    components: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    for idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            errors.append({"index": idx, "error": "SPDX package entry must be an object."})
            continue
        name = str(pkg.get("name") or "").strip()
        if not name:
            errors.append({"index": idx, "error": "SPDX package missing required 'name'."})
            continue

        purl: Optional[str] = None
        cpe: Optional[str] = None
        for ref in pkg.get("externalRefs") or []:
            if not isinstance(ref, dict):
                continue
            ref_type = str(ref.get("referenceType") or "").lower()
            locator = str(ref.get("referenceLocator") or "").strip()
            if not locator:
                continue
            if ref_type == "purl" and not purl:
                purl = locator
            elif ref_type in ("cpe23type", "cpe22type") and not cpe:
                cpe = locator

        purl_info = parse_purl(purl)
        spdx_id = str(pkg.get("SPDXID") or name)
        lic = pkg.get("licenseConcluded") or pkg.get("licenseDeclared")
        if lic in ("NOASSERTION", "NONE"):
            lic = None

        components.append(
            {
                "name": name,
                "version": str(pkg.get("versionInfo") or "").strip() or purl_info["version"],
                "purl": purl,
                "cpe": cpe,
                "ecosystem": purl_info["ecosystem"] or "spdx-package",
                "supplier": str(pkg.get("supplier")).replace("Organization:", "").strip() if pkg.get("supplier") else None,
                "license": str(lic) if lic else None,
                "dependencies": rel_map.get(spdx_id, []),
            }
        )

    creation_info = payload.get("creationInfo") if isinstance(payload.get("creationInfo"), dict) else {}
    return {
        "sbom_format": "SPDX",
        "spec_version": str(spdx_version or "SPDX-2.3"),
        "document_name": str(payload.get("name") or "SPDX SBOM"),
        "timestamp": creation_info.get("created"),
        "components": components,
        "errors": errors,
        "metadata": creation_info,
    }


def parse_sbom_document(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Auto-detects CycloneDX vs SPDX JSON SBOM and parses components."""
    if not isinstance(payload, dict):
        raise ValueError("SBOM document must be a JSON object.")
    if payload.get("bomFormat") == "CycloneDX":
        return parse_cyclonedx_sbom(payload)
    if payload.get("spdxVersion") or payload.get("SPDXID") == "SPDXRef-DOCUMENT":
        return parse_spdx_sbom(payload)
    raise ValueError("Unsupported SBOM format. Expected CycloneDX JSON ('bomFormat': 'CycloneDX') or SPDX JSON ('spdxVersion').")
