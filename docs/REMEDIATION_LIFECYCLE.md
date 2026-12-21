# CYBERSEV-AI Phase 4 — Vulnerability Remediation Lifecycle

## Lifecycle States
Normalized findings (`findings.status`) track operational remediation through a strict backend-enforced state machine (`backend/app/services/remediation_service.py`):

- **Primary Pipeline:** `DISCOVERED` → `TRIAGED` → `ASSIGNED` → `IN_PROGRESS` → `FIX_SUBMITTED` → `VERIFICATION_PENDING` → `VERIFIED` → `CLOSED`
- **Exception / Branch States:** `ACCEPTED_RISK`, `FALSE_POSITIVE`, `REOPENED`, `BLOCKED`, `DEFERRED` (legacy Phase 3 `OPEN` rows normalize to `DISCOVERED`).

## State Transition & Authorization Rules
- **Transition Graph:** Arbitrary jumps such as `DISCOVERED → CLOSED` or `IN_PROGRESS → VERIFIED` without satisfying verification rules return HTTP `400`.
- **Closure Gate:** Transitioning to `CLOSED` requires:
  1. Caller holds role `ADMIN`.
  2. Current status is `VERIFIED`.
  3. At least one persisted `VerificationRecord` with `outcome == "VERIFIED_FIXED"` exists for that finding.
- **Exception Gate:** Transitioning to `ACCEPTED_RISK` is blocked via `/transition` unless an `ADMIN`-approved `RiskAcceptanceRequestRecord` exists.
- **Optimistic Concurrency Control:** Updates accept an optional `expected_version` and execute an atomic `UPDATE ... WHERE id = :id AND version = :expected`, returning `409 Conflict` on concurrent race conditions.
- **Immutable Audit & Activity Trail:** Every assignment, comment, transition, evidence submission, verification decision, SLA event, and risk acceptance decision appends an immutable row to `remediation_activities` and `audit_logs`.

## RBAC Summary
- **ADMIN:** Full assignment/reassignment, SLA policy configuration & overrides, risk acceptance approval/rejection, verification, closure, comments, and analytics.
- **SECURITY_ANALYST:** Triage, assignment (preserving org SLA deadlines), lifecycle updates (except `CLOSED`), evidence submission, verification decisions, risk acceptance requests, comments.
- **VIEWER:** Read-only visibility across org findings, timelines, SLA overview, analytics, and personal notifications (`403` on mutations unless explicitly assigned and permitted).
