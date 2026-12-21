# CYBERSEV-AI Phase 4 — Configurable SLA & Escalation Engine

## Default Organization SLA Policy (`backend/app/services/sla_service.py`)
Each organization starts with deterministic defaults per effective severity tier (`ml_predicted_severity` → `cvss_severity` → `scanner_severity` → `MEDIUM`):
- **CRITICAL:** 24 hours (`86,400s`), escalation warning at 6 hours remaining (`21,600s`).
- **HIGH:** 7 days (`604,800s`), escalation warning at 24 hours remaining (`86,400s`).
- **MEDIUM:** 30 days (`2,592,000s`), escalation warning at 3 days remaining (`259,200s`).
- **LOW:** 90 days (`7,776,000s`), escalation warning at 7 days remaining (`604,800s`).

Admins can customize targets via `PUT /api/v1/sla/policies` (minimum `300s`).

## Deadline Integrity & Pause/Resume Semantics
- **Deadline Preservation:** `sla_due_at` is calculated once (`first_seen_at + target_seconds`) and recorded as `DEADLINE_SET` in `sla_history`. Reassigning a finding **never resets `sla_due_at`**; only explicit `ADMIN`-authorized adjustments update `sla_due_at` and log `DEADLINE_EXTENDED` / `DEADLINE_ADJUSTED`.
- **Deferral Pause & Resume:** Transitioning into `DEFERRED` (or approving risk acceptance) calls `pause_finding_sla`, capturing `sla_paused_at` and logging `SLA_PAUSED`. Resuming from `DEFERRED` computes the paused duration, extends `sla_due_at` by that exact delta, accumulates `sla_accumulated_pause_seconds`, and logs `SLA_RESUMED`.
- **Overdue & Breach Detection (`evaluate_org_slas_and_expiries`):** Executed on SLA overview, notifications, finding listings, and analytics queries. Marks `sla_breached = True` once `remaining <= 0`, logs `SLA_BREACHED` in `sla_history`, `remediation_activities`, and `audit_logs`, and creates idempotent in-app `SLA_BREACH` notifications via `(org_id, recipient_user_id, dedupe_key)`.
