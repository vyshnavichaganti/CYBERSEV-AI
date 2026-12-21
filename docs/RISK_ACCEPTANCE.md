# CYBERSEV-AI Phase 4 — Formal Risk Acceptance & Exceptions

## Workflow & Data Model (`risk_acceptance_requests`)
Formal risk acceptance never deletes a finding or removes it from audit reporting. Instead, exceptions capture:
- `risk_owner`: Named business or engineering owner accepting residual risk.
- `business_justification`: Operational rationale (`>= 10` chars).
- `compensating_controls`: Mitigating safeguards (e.g., WAF rules, network segmentation, disabled feature flags).
- `supporting_evidence`: Optional change ticket or review artifact link.
- `review_date` and mandatory future `expires_at` timestamp.
- `approver_user_id`, `approval_note`, `decided_at`, and lifecycle `status` (`PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`).

## Authorization & Expiration Enforcement
- **Request:** `POST /api/v1/findings/{id}/risk-acceptance` (`ADMIN` or `SECURITY_ANALYST`).
- **Approval / Rejection:** `POST /api/v1/findings/{id}/risk-acceptance/{request_id}/approve|reject` strictly requires `ROLE_ADMIN` (`403` for non-admin roles).
- **Approval Effect:** Pauses finding SLA (`sla_paused_at`), sets finding status to `ACCEPTED_RISK`, logs immutable activity, notifies requester, and records audit log `RISK_ACCEPTANCE_APPROVED`.
- **Automatic Expiry Check:** When `expires_at <= now`, `evaluate_org_slas_and_expiries` transitions the request to `EXPIRED`, reopens the finding (`REOPENED`), resumes SLA timing, emits an idempotent `RISK_ACCEPTANCE_EXPIRED` notification, and records `RISK_ACCEPTANCE_EXPIRED` in `audit_logs`.
