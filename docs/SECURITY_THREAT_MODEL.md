# CYBERSEV-AI 2.0 — Security Threat Model

## 1. Protected Assets
1. **Authentication Credentials & Signing Secrets:** User `bcrypt` hashes (`users.password_hash`), HS256 `JWT_SECRET_KEY`, and issued Bearer JWTs.
2. **Tenant Vulnerability & Asset Data:** Organization-scoped `assets`, `findings`, `sbom_documents`, `sbom_components`, `remediation_assignments`, `remediation_evidence`, `verification_records`, and `risk_acceptance_requests`.
3. **Immutable Evidence & Audit Trails:** Uploaded evidence files under `data/uploads/<org_id>/evidence/`, generated compliance reports under `data/uploads/<org_id>/reports/`, `audit_logs`, and `remediation_activities`.
4. **Frozen ML Artifacts & Threat Intel Cache:** `models/exp3_lr_combined_balanced.joblib`, `models/preprocessing_pipeline.joblib`, `models/artifacts_manifest.json`, NVD/EPSS/KEV caches.

## 2. Trust Boundaries
- **TB-1 (Public Internet → Reverse Proxy / Next.js UI → FastAPI Backend):** Untrusted HTTP traffic terminating TLS at reverse proxy (`deploy/nginx.conf`) with Next.js internal rewrites (`BACKEND_INTERNAL_URL`).
- **TB-2 (Authenticated API Client → FastAPI Auth & RBAC Layer):** Bearer JWT validation (`get_current_user`), role checks (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`), and strict `org_id` tenant scoping on every SQL query.
- **TB-3 (Untrusted File Upload → Parsers & Non-Executable File Store):** Trivy/Grype JSON, CycloneDX/SPDX JSON, and evidence file uploads.
- **TB-4 (Backend → Upstream Feeds):** Outbound HTTPS calls to NVD API 2.0, FIRST EPSS, and CISA KEV feeds.
- **TB-5 (Backend → Persistent DB & ML Artifacts):** SQLAlchemy parameterized queries (`SQLite` or `PostgreSQL`) and SHA-256-verified `.joblib` model deserialization.

## 3. Threats, Mitigations & Residual Risks

| Threat | STRIDE | Implemented Mitigations | Residual Risk & Recommended Control |
| :--- | :--- | :--- | :--- |
| **Cross-Tenant IDOR / Data Leakage** | Information Disclosure | Every asset, scan, SBOM, finding, assignment, verification, analytics query, report, and schedule filters strictly by `current_user.org_id` and returns `404` on foreign IDs (`test_phase2..test_phase6`). | Future developer routes must use `current_user.org_id`; enforced via automated cross-org integration tests. |
| **Weak Production JWT Secret / Session Forgery** | Elevation of Privilege | `Settings.validate_configuration()` refuses startup in `ENVIRONMENT=production` if `JWT_SECRET_KEY` is missing, `<32` chars, or matches known weak defaults; HS256 requires `sub`, `org_id`, `role`, `exp`. | No server-side JWT revocation list; short `JWT_EXPIRE_MINUTES=60` limits token exposure window. |
| **Brute-Force Login / Rate-Limit Bypass** | Spoofing / DoS | Dedicated `AUTH_RATE_LIMIT_REQUESTS=20/min` on `/auth/login` & `/auth/register`; `TRUST_PROXY_HEADERS=false` blocks forged `X-Forwarded-For`; audit logs record failed logins. | Process-local memory counters do not share state across multiple workers; use `deploy/nginx.conf` `limit_req` or Redis in multi-replica deployments. |
| **Malicious File Upload / Path Traversal / Deserialization RCE** | Tampering / EoP | Extension allowlists, MIME checks, iterative JSON nesting depth cap (`32`), `MAX_UPLOAD_BYTES` (`10 MB`), binary magic-byte validation (`%PDF-`, PNG, JPEG), sanitized filenames, `os.path.commonpath` jail, non-executable storage outside public dirs. | `joblib`/pickle deserialization occurs only on local SHA-256-verified ML files in `models/`; never deserialize untrusted user uploads. |
| **CSV Formula Injection** | Tampering | `_neutralize_csv_cell` prepends `'` on values starting with `=`, `+`, `-`, `@`, `\t`, or `\r` across CSV exports (`test_phase5`). | Verified for tabular exports; PDF export sanitizes to Latin-1 safe text blocks. |
| **XSS / Client Token Theft** | Information Disclosure | `SecurityHeadersMiddleware` sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, API `CSP`, `Referrer-Policy`, `Permissions-Policy`, and `no-store` caching on sensitive routes. | Browser token sits in `localStorage` for SPA convenience; keep third-party JS minimal and migrate to `HttpOnly; Secure; SameSite=Lax` cookies in future hardening. |
| **Upstream Feed Poisoning / SSRF** | Tampering / DoS | Outbound URLs come strictly from server env config (`NVD_API_URL`, `EPSS_FEED_URL`, `CISA_KEV_CATALOG_URL`), never user-supplied URLs; bounded timeouts & exponential backoff; cache/stale flags preserved honestly. | DNS/network egress firewalling recommended on cloud host. |
