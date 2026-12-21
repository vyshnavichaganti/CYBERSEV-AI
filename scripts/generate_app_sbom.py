"""Generates a CycloneDX 1.5 JSON SBOM for CYBERSEV-AI itself from live backend & frontend dependencies."""
import hashlib
import importlib.metadata as md
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REQ_PATH = os.path.join(ROOT_DIR, "requirements.txt")
PKG_LOCK_PATH = os.path.join(ROOT_DIR, "frontend", "package-lock.json")
PKG_JSON_PATH = os.path.join(ROOT_DIR, "frontend", "package.json")
OUT_PATH = os.path.join(ROOT_DIR, "docs", "cybersev_application_sbom.cdx.json")


def _parse_req_names(req_path: str):
    names = []
    with open(req_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            name = re.split(r"[<>=!~;\[]", line, maxsplit=1)[0].strip()
            if name:
                names.append(name)
    return names


def generate_sbom():
    components = []
    seen = set()

    # 1. Core Python packages from requirements.txt resolved against installed distributions
    for req_name in _parse_req_names(REQ_PATH):
        try:
            dist = md.distribution(req_name)
            pkg_name = dist.metadata["Name"]
            version = dist.version
            key = ("pypi", pkg_name.lower())
            if key in seen:
                continue
            seen.add(key)
            purl = f"pkg:pypi/{pkg_name.lower()}@{version}"
            components.append(
                {
                    "type": "library",
                    "bom-ref": purl,
                    "name": pkg_name,
                    "version": version,
                    "purl": purl,
                    "scope": "required",
                    "properties": [{"name": "cybersev:ecosystem", "value": "pypi"}],
                }
            )
        except md.PackageNotFoundError:
            purl = f"pkg:pypi/{req_name.lower()}@declared-only"
            components.append(
                {
                    "type": "library",
                    "bom-ref": purl,
                    "name": req_name,
                    "version": "declared-only",
                    "purl": purl,
                    "scope": "required",
                    "properties": [
                        {"name": "cybersev:ecosystem", "value": "pypi"},
                        {"name": "cybersev:note", "value": "Declared in requirements.txt for container builds; not installed in local interpreter."},
                    ],
                }
            )

    # 2. Frontend direct + resolved production dependencies from package.json & package-lock.json
    direct_deps = {}
    if os.path.exists(PKG_JSON_PATH):
        with open(PKG_JSON_PATH, "r", encoding="utf-8") as f:
            direct_deps = json.load(f).get("dependencies", {})

    if os.path.exists(PKG_LOCK_PATH):
        with open(PKG_LOCK_PATH, "r", encoding="utf-8") as f:
            lock_data = json.load(f)
        packages = lock_data.get("packages", {})
        for dep_name in sorted(direct_deps.keys()):
            entry = packages.get(f"node_modules/{dep_name}", {})
            ver = entry.get("version") or direct_deps[dep_name]
            purl = f"pkg:npm/{dep_name}@{ver}"
            components.append(
                {
                    "type": "library",
                    "bom-ref": purl,
                    "name": dep_name,
                    "version": str(ver),
                    "purl": purl,
                    "scope": "required",
                    "properties": [{"name": "cybersev:ecosystem", "value": "npm"}],
                }
            )

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "name": "CYBERSEV-AI",
                "version": "2.0.0",
                "description": "Cyber Threat Severity Prediction Using Machine Learning & Vulnerability Management Platform",
            },
        },
        "components": components,
    }

    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)

    digest = hashlib.sha256(open(OUT_PATH, "rb").read()).hexdigest()
    print(f"Generated {OUT_PATH} with {len(components)} components (sha256={digest[:16]}...)")


if __name__ == "__main__":
    generate_sbom()
