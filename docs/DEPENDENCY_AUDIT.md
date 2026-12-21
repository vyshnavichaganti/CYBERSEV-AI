# CYBERSEV-AI 2.0 — Dependency & Supply Chain Audit

## 1. Self-Generated Application SBOM
- **Artifact:** [cybersev_application_sbom.cdx.json](cybersev_application_sbom.cdx.json) (CycloneDX `1.5`, generated via [generate_app_sbom.py](../scripts/generate_app_sbom.py)).
- **Coverage:** 22 core production & test components (`17` PyPI + `5` direct npm packages).

---

## 2. Python Dependency Audit (`requirements.txt` & Interpreter)

### Verified Package Versions
| Package | Constraint (`requirements.txt`) | Installed Version | Audit / Compatibility Status |
| :--- | :--- | :--- | :--- |
| `fastapi` | `>=0.115.0,<1.0.0` | `0.123.5` | Clean |
| `uvicorn` | `>=0.30.0,<1.0.0` | `0.38.0` | Clean |
| `python-multipart` | `>=0.0.9,<1.0.0` | `0.0.21` | Clean |
| `pydantic` | `>=2.7.0,<3.0.0` | `2.12.5` | Clean |
| `sqlalchemy` | `>=2.0.25,<3.0.0` | `2.0.45` | Clean |
| `alembic` | `>=1.13.0,<2.0.0` | `1.20.1` | Clean |
| `psycopg[binary]` | `>=3.1.18,<4.0.0` | *Declared for prod containers* | Added for PostgreSQL production image; not installed locally in dev interpreter. |
| `PyJWT` | `>=2.8.0,<3.0.0` | `2.10.1` | Clean |
| `bcrypt` | `>=4.0.0,<6.0.0` | `5.0.0` | Clean |
| `cryptography` | `>=42.0.0,<47.0.0` | `46.0.3` | Clean |
| `scikit-learn` | `>=1.5.0,<2.0.0` | `1.7.2` | Pinned `<2.0.0` to match serialized frozen artifacts (`artifacts_manifest.json`). |
| `joblib` | `>=1.3.0,<2.0.0` | `1.5.2` | Clean |
| `numpy` | `>=1.26.0,<3.0.0` | `2.2.6` | Clean |
| `scipy` | `>=1.11.0,<2.0.0` | `1.15.3` | Clean |
| `httpx` | `>=0.27.0,<1.0.0` | `0.28.1` | Clean |
| `fpdf2` | `>=2.8.0,<3.0.0` | `2.8.9` | **RESOLVED:** Removed legacy `fpdf==1.7.2` (PyFPDF) conflict and reinstalled `fpdf2==2.8.9`. Zero `UserWarning`s and verified PDF exports. |
| `pytest` | `>=8.0.0,<10.0.0` | `9.1.1` | Test suite dependency |

### Known Python Tooling Limitations
- `pip-audit` is **not installed** in the workstation Python environment, so automated PyPI CVE matching did not run against a remote advisory DB.
- `python -m pip check` previously reported two unrelated global workstation package conflicts outside CYBERSEV-AI (`gtts 2.5.4` wanting `click<8.2` vs `8.5.0`, and `googletrans 4.0.0rc1` wanting `httpx==0.13.3` vs `0.28.1`); Docker container builds use clean isolated multi-stage `python:3.11-slim` installing strictly [requirements.txt](../requirements.txt).

---

## 3. Node.js Dependency Audit (`npm --prefix frontend audit --omit=dev --json`)

Executed against the public npm advisory endpoint across `59` production dependencies (`477` total packages):

| Package | Installed / Range | Severity | Advisory Highlights | Remediation / Status |
| :--- | :--- | :--- | :--- | :--- |
| **`next`** | `16.3.4` (`16.0.0 - 16.4.4`) | **Critical** | Includes `GHSA-vcvr-r3jv-pc5j` (`next/og` RCE), `GHSA-2464-fhr4-w9xw` (SVG Image Optimization RCE), `GHSA-cjq9-62q9-8jv4` (Image Optimization SSRF), cache poisoning & edge header advisories. | **Mitigated + Upgrade Recommended:** Set `images.unoptimized: true` and `productionBrowserSourceMaps: false` in [next.config.ts](../frontend/next.config.ts) to disable the Image Optimization surface. Upgrade `next` to `16.5.1+` (`npm audit fix`) before public internet exposure after verifying UI regression. |
| **`sharp`** | `<0.35.5` (transitive) | **High** | `GHSA-wq5f-xc86-pv6w` (librsvg vulnerability in transitive `sharp`). | **Mitigated / Unpatched Locally:** Not actively invoked when `images.unoptimized: true`. Fixed with `next`/`sharp` upgrade. |
| **`source-map-js`** | `1.0.0 - 1.2.1` (transitive) | **High** | `GHSA-68fv-2mgg-jv7q` (DoS via indexed source-map section offsets). | **Low Runtime Risk:** Build-time tooling dependency; `productionBrowserSourceMaps: false` omits client source maps. |
