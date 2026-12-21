# CYBERSEV-AI 2.0 — Authentication, RBAC & Audit Logging

**Auth Module:** `backend/app/core/auth.py`  
**Auth Routes:** `backend/app/api/routes/auth.py`  
**Audit Service:** `backend/app/services/audit_service.py`  
**Audit Route:** `backend/app/api/routes/audit_logs.py`

---

## 1. Authentication Mechanism

- **Password Hashing**: `bcrypt` (`rounds=12`), enforcing minimum 8-character password length on registration and user creation. Passwords are never stored or logged in plaintext.
- **Tokens**: Signed JSON Web Tokens (`PyJWT`, `HS256`) containing `sub` (user ID), `org_id`, `role`, `email`, `iat`, and `exp` (configurable via `JWT_EXPIRE_MINUTES`, default 60 minutes).
- **Secret Configuration**: Configured via `JWT_SECRET_KEY` environment variable (if unset in development, an ephemeral per-process secret is generated with a startup warning).

### Auth Endpoints
- `POST /api/v1/auth/register` *(Public)* — Creates a new `OrganizationRecord` and its initial `ADMIN` user. Public registration cannot attach a user to an existing organization.
- `POST /api/v1/auth/login` *(Public)* — Validates email/password, logs `LOGIN_SUCCESS` or `LOGIN_FAILURE` in `audit_logs`, and returns Bearer JWT.
- `GET /api/v1/auth/me` *(Authenticated)* — Returns current user & organization context.
- `GET /api/v1/auth/users` *(`ADMIN` only)* — Lists users strictly within `current_user.org_id`.
- `POST /api/v1/auth/users` *(`ADMIN` only)* — Creates a user (`ADMIN`, `SECURITY_ANALYST`, or `VIEWER`) inside `current_user.org_id`.
- `PATCH /api/v1/auth/users/{user_id}/role` *(`ADMIN` only)* — Updates a user's role within `current_user.org_id`.

---

## 2. Role-Based Access Control (RBAC) Matrix

| Endpoint Group | Public | `VIEWER` | `SECURITY_ANALYST` | `ADMIN` |
|---|---|---|---|---|
| `/health`, `/ready`, `/metrics`, `/auth/register`, `/auth/login` | Yes | Yes | Yes | Yes |
| `GET /assets`, `GET /assets/{id}`, `GET /queue`, `POST /queue/compare` | No (401) | Yes (org-scoped) | Yes (org-scoped) | Yes (org-scoped) |
| `GET /cve/*`, `GET /threat-intelligence/*`, `GET /recommendations/*`, `GET /risk/{cve}`, `GET /models*`, `GET /prioritization/benchmarks`, `POST /verify-audit` | No (401) | Yes | Yes | Yes |
| `POST /analyze`, `POST /cves/analyze`, `POST /predict`, `POST /explain`, `POST /risk`, `POST /risk/calculate` | No (401) | No (403) | Yes (org-scoped) | Yes (org-scoped) |
| `POST /assets` | No (401) | No (403) | No (403) | Yes (org-scoped) |
| `GET /audit-logs`, `GET /auth/users`, `POST /auth/users`, `PATCH /auth/users/{id}/role` | No (401) | No (403) | No (403) | Yes (org-scoped) |

---

## 3. Cross-Organization Data Isolation

- Every protected route resolves `current_user` from the verified JWT + DB active check (`UserRecord.is_active` and `OrganizationRecord.is_active`).
- All database queries on `AssetRecord`, `VulnerabilityAssetMapping`, `RiskEvaluationRecord`, `AuditLogRecord`, and `UserRecord` explicitly filter by `org_id == current_user.org_id`.
- Attempting to read another organization's asset returns `404 Not Found`; attempting to overwrite another organization's `asset_id` via `POST /api/v1/assets` returns `409 Conflict`.

---

## 4. Immutable Audit Logging & Secret Redaction

- `record_audit_event()` writes structured records (`org_id`, `user_id`, `action`, `resource_type`, `resource_id`, `metadata_json`, `ip_address`, `timestamp`) to `audit_logs`.
- `sanitize_audit_metadata()` recursively redacts keys containing `password`, `password_hash`, `token`, `access_token`, `refresh_token`, `secret`, `jwt_secret`, `api_key`, `authorization`, or `cookie` with `"[REDACTED]"`.
- `GET /api/v1/audit-logs` is strictly read-only (`ADMIN` only, scoped to `current_user.org_id`); no update or delete endpoints exist.
