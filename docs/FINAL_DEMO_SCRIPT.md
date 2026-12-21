# CYBERSEV-AI — Live Capstone Demonstration Script (10–12 Minutes)

**Official Project Title:** Cyber Threat Severity Prediction Using Machine Learning  
**Application URL:** `http://localhost:3000` (Standalone Next.js) + `http://127.0.0.1:8000` (FastAPI)  
**Target Duration:** ~11 minutes 45 seconds (fits strictly within 10–12 minutes)  

> **Pre-Demo Verification (5 minutes before evaluation):**
> Confirm both servers are alive (`http://localhost:3000/api/v1/ready` returns `200`), prepare a tiny clean Trivy JSON + CycloneDX JSON + PNG evidence test file on desktop/sample folder (or verify pre-seeded isolated demo tenant credentials if using a fresh demo organization), and keep DevTools Console clean. Remember: **do not pollute `data/cybersev.db` unnecessarily**—register a clean demo org (`demo-capstone-org`) if running a live write rehearsal, or use read-only views where instructed.

---

## Step 1 — Opening Introduction (`0:00 – 0:45`, Route: `/`)
- **What to Click:** Open `http://localhost:3000/` (Home page).
- **What to Enter:** None.
- **What Should Appear:** The CYBERSEV-AI landing overview, architectural pipeline cards, and **"System Evidence (Frozen Offline Capstone Evaluation)"** showing `11,451` records, `0.6234` holdout accuracy (`5,634` test CVEs), `0.4842` Macro-F1, and `0.4253` Ordinal MAE.
- **What to Explain to the Evaluator:**
  - Introduce the project title: *Cyber Threat Severity Prediction Using Machine Learning (CYBERSEV-AI)*.
  - State why CVSS-only scoring fails at $t = 0$ and why severity, exploitation likelihood (EPSS/KEV), and asset context must be decoupled.
- **What to Avoid Claiming:** Do **not** say `62.34%` is live runtime API telemetry or claim `95%+` accuracy. Emphasize those numbers come strictly from the frozen $t = 0$ temporal test holdout (`N = 5,634`).

---

## Step 2 — Login & Organization Isolation (`0:45 – 1:30`, Route: `/login`)
- **What to Click:** Click **Sign In** / navigate to `/login`. Toggle **Create Organization** (or sign into your prepared demo `ADMIN` account).
- **What to Enter:** Organization name (e.g., `Apex FinTech Demo`), Admin Email, Password (`>= 8` characters). Click **Create Account / Sign In**.
- **What Should Appear:** Redirect or authenticated header badge displaying user email, `ADMIN` role, and organization slug; JWT Bearer session established.
- **What to Explain to the Evaluator:**
  - Every tenant receives an isolated `org_id` with `bcrypt`-hashed credentials (`rounds=12`) and `HS256` JWT RBAC (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`).
  - Public `/auth/register` cannot attach to another existing org.
- **What to Avoid Claiming:** Do not say authentication uses OAuth2/SSO/MFA unless externally added.

---

## Step 3 — Security Posture Dashboard (`1:30 – 2:15`, Route: `/dashboard`)
- **What to Click:** Click **Security Dashboard** in the left sidebar (`/dashboard`).
- **What to Enter:** None.
- **What Should Appear:** Organization-scoped KPI cards (Total Assets, Open Findings, Critical/KEV counts, SLA Compliance, Verified Fixes), Recharts visualizations, data freshness timestamps, and honest empty states (`0` records cleanly rendered) if in a newly registered org.
- **What to Explain to the Evaluator:**
  - Every KPI maps 1-to-1 to SQL-scoped DB aggregations with zero double counting across scanners and zero hardcoded metrics.
- **What to Avoid Claiming:** Do not pretend empty `0` states on a new org are real breach metrics, and do not claim auto-refresh polling streams live SIEM alerts.

---

## Step 4 — Asset Inventory (`2:15 – 3:05`, Route: `/assets`)
- **What to Click:** Click **Asset Inventory** (`/assets`), then click **Add Asset** (or equivalent create form button).
- **What to Enter:**
  - Asset ID: `prod-payment-api-01`
  - Name: `Core Payment Gateway API`
  - Type: `Application` (or `Server`)
  - Environment: `PRODUCTION`
  - Business Criticality: `CRITICAL`
  - Toggle `Internet-Facing` = checked, `Contains Sensitive Data` = checked. Submit.
- **What Should Appear:** Newly created asset row inside `/assets` table with `PRODUCTION` and `CRITICAL` badges; clicking it opens details.
- **What to Explain to the Evaluator:**
  - Asset posture feeds directly into the contextual impact factor $A \in [0.05, 1.00]$ (`40%` Criticality, `25%` Exposure, `20%` Sensitive Data, `15%` Environment).
  - Duplicate IDs across orgs raise `409 Conflict`, and reads are strictly tenant-scoped.
- **What to Avoid Claiming:** Do not say agents/sensors auto-discovered the host over network scanning.

---

## Step 5 — Scanner Report Ingestion (`3:05 – 3:55`, Route: `/scans`)
- **What to Click:** Click **Scanner Ingestion** (`/scans`). Select **Trivy** (or **Grype**), choose your sample valid `.json` report, and select `prod-payment-api-01` as target asset (or allow correlation). Click **Upload**.
- **What to Enter:** Valid Trivy/Grype JSON report file (and briefly note validation rules: `.json` only, MIME/depth guards).
- **What Should Appear:** Ingestion job row transitioning `QUEUED` $\rightarrow$ `COMPLETED`, listing parsed findings created/merged.
- **What to Explain to the Evaluator:**
  - Backend parses real scanner JSON asynchronously (`HTTP 202`), deduplicates findings via `uq_findings_org_corr_key` (`correlation_key`), and never lets raw scanner severity overwrite ML severity or contextual risk.
- **What to Avoid Claiming:** Do not claim CYBERSEV-AI executes the `trivy` or `grype` binary on remote servers directly.

---

## Step 6 — SBOM Ingestion & Honest Matching (`3:55 – 4:45`, Route: `/sbom`)
- **What to Click:** Click **SBOM & Components** (`/sbom`). Select **CycloneDX** (or **SPDX**), attach sample BOM JSON, link asset, and upload.
- **What to Enter:** Sample CycloneDX JSON file containing both a resolved package and an unknown custom package.
- **What Should Appear:** Parsed SBOM document row + component inventory table showing match method (`CVE`/`CPE`/`PURL`) and marking unmatched packages honestly as **`UNRESOLVED`** (rather than guessing CVEs).
- **What to Explain to the Evaluator:**
  - Highlight why `UNRESOLVED` transparency matters: matching checks cached/ingested NVD + CISA KEV catalogs and refuses to fabricate CVEs when absent.
- **What to Avoid Claiming:** Do not claim live querying of PyPI/npm/OSV advisories unless NVD lookup was triggered.

---

## Step 7 — Live CVE Lookup & $t = 0$ ML Analysis (`4:45 – 5:55`, Route: `/analyze`)
- **What to Click:** Navigate to **Analyze CVE Advisory** (`/analyze`).
- **What to Enter:**
  - Type `CVE-2023-25690` or paste a realistic vulnerability advisory description (e.g., *"An HTTP request smuggling vulnerability in Apache HTTP Server mod_proxy allows an unauthenticated remote attacker to split HTTP requests and perform arbitrary request injection"* with vendor `apache`, product `http_server`), select asset context, and submit.
- **What Should Appear:** Predicted severity badge (`CRITICAL` or `HIGH`), calibrated confidence probabilities, downstream EPSS % + KEV badge (`LIVE`/`CACHED`/`STALE`/`UNAVAILABLE`), Contextual Risk gauge (`[0.0, 1.0]` scaled to `0–100`% in UI), SSVC action tier (`ACT`/`ATTEND`), remediation steps, and audit integrity hash.
- **What to Explain to the Evaluator:**
  - Emphasize strictly $t = 0$ inputs: the ML classifier never sees CVSS scores, vectors, EPSS, or KEV flags (enforced by HTTP `400` Leakage Shield).
- **What to Avoid Claiming:** Do not claim live NVD/EPSS fetches bypass offline state if the demo machine has no internet; point cleanly to the provenance pill (`LIVE` vs `CACHED`/`STALE`).

---

## Step 8 — Dual-Layer Explainability (`5:55 – 6:50`, Routes: `/analyze` & `/explainability`)
- **What to Click:** Scroll to the token attribution section on `/analyze`, or open **Dual Explainability** (`/explainability`) and run an explanation.
- **What to Enter:** Sample advisory text if demonstrating `/explainability` directly.
- **What Should Appear:** Positive (`+`) red/amber drivers (e.g., `remote`, `unauthenticated`, `http`) and negative (`-`) mitigating tokens (e.g., `local`, `authenticated`).
- **What to Explain to the Evaluator:**
  - Explain Layer-1 math: exact linear attribution $\beta_{j,c} \cdot x_j$ directly from Logistic Regression coefficients—zero sampling noise—paired with Layer-2 prioritization reasoning.
- **What to Avoid Claiming:** Do not call this KernelSHAP/LIME sampling; specify that linear TF-IDF yields exact analytical feature attributions.

---

## Step 9 — Contextual Risk Prioritization & Findings Detail (`6:50 – 7:50`, Routes: `/findings` $\rightarrow$ `/findings/[id]` & `/queue`)
- **What to Click:** Open **Normalized Findings** (`/findings`), click a finding to inspect `/findings/[id]`, and briefly show **Legacy Risk Queue** (`/queue`) policy switcher (`DEFAULT_ENTERPRISE` vs `ASSET_CENTRIC`).
- **What to Enter:** Switch policy dropdown on `/queue` or inspect finding detail tabs.
- **What Should Appear:** Separate scores side by side (Scanner Severity vs. ML Severity vs. CVSS vs. EPSS vs. KEV vs. Contextual Risk + SSVC tier), SLA target countdown, and policy re-ranking on `/queue`.
- **What to Explain to the Evaluator:**
  - Connect back to the research finding: switching policies changes organizational urgency cleanly without modifying ML weights (`0.8887` Policy NDCG@10 on the benchmark cohort).
- **What to Avoid Claiming:** Do not say the 5 demo archetypes in `/queue` represent scanned production servers of an external company.

---

## Step 10 — Verified Remediation Lifecycle (`7:50 – 9:05`, Route: `/remediation/[id]`)
- **What to Click:** Open **Remediation Desk** (`/remediation`) $\rightarrow$ select a finding (`/remediation/[id]`).
- **What to Enter:**
  1. Assign to current user and set state `TRIAGED` $\rightarrow$ `ASSIGNED` $\rightarrow$ `IN_PROGRESS`.
  2. Briefly demonstrate attempting **`CLOSED`** directly *without* verification $\rightarrow$ show that the backend **rejects** unverified closure (`HTTP 400`).
  3. Submit remediation evidence text + non-executable `.txt`/`.png` attachment, transition `FIX_SUBMITTED` $\rightarrow$ `VERIFICATION_PENDING`, submit **Manual Verification** (`VERIFIED_FIXED` with note), then transition to `VERIFIED` $\rightarrow$ **`CLOSED`**.
- **What to Explain to the Evaluator:**
  - Highlight state-machine integrity, optimistic concurrency (`version`), immutable SHA-256 evidence records, SLA preservation on reassignment, and `ADMIN` expiration-tracked risk acceptance.
- **What to Avoid Claiming:** Do not claim email or Slack alerts were sent when in-app notifications fire in `/notifications`.

---

## Step 11 — Tamper-Evident Audit Log (`9:05 – 9:45`, Route: `/audit`)
- **What to Click:** Click **Audit Log** (`/audit`), inspect logged actions (`LOGIN_SUCCESS`, `ASSET_CREATED`, `FINDING_VERIFIED`, etc.), and trigger **Verify Integrity** on a certificate.
- **What to Enter:** None (or alter a test payload character if demonstrating `TAMPER_DETECTED`).
- **What Should Appear:** Read-only `org_id`-scoped audit events with redacted sensitive keys and verified canonical SHA-256 / domain-separated SHA-512 status.
- **What to Explain to the Evaluator:**
  - Point out recursive secret redaction (`[REDACTED]`) and explicit `is_post_quantum_signature: false` honesty (prototype integrity interface, not live FIPS 204 `liboqs`).
- **What to Avoid Claiming:** Never claim cryptographic signatures are live post-quantum ML-DSA-65 signatures running on `liboqs`.

---

## Step 12 — Multi-Format Reporting & Scheduling (`9:45 – 10:35`, Routes: `/reports` & `/reports/schedules`)
- **What to Click:** Open **Reports & Exports** (`/reports`), pick **Executive Security Posture Report**, select format (`PDF`, `CSV`, or `JSON`), and generate + download. Briefly click **Report Schedules** (`/reports/schedules`).
- **What to Enter:** Optional date range / severity filter.
- **What Should Appear:** Instant downloadable `fpdf2` PDF (with KPI definitions, freshness info, and tables) or formula-safe CSV / JSON, plus execution history drawer on `/reports/schedules`.
- **What to Avoid Claiming:** Do not claim weekly/monthly schedules automatically email PDFs over SMTP; state clearly they persist download-ready artifacts on demand.

---

## Step 13 — System Health & Observability (`10:35 – 11:10`, Route: `/health`)
- **What to Click:** Open **System Health** (`/health`).
- **What to Enter:** None.
- **What Should Appear:** Live `200 OK` status from `/api/v1/health`, `/api/v1/ready`, and `/api/v1/metrics/json`, showing SQLite connectivity, frozen ML SHA-256 readiness (`exp3_lr_combined_balanced`), and request telemetry.
- **What to Explain to the Evaluator:**
  - Show that zero `InconsistentVersionWarning` occurs (`scikit-learn 1.7.2`) and `/api/v1/ready` verifies live DB + artifacts rather than returning static hardcoded numbers.
- **What to Avoid Claiming:** Do not claim live multi-node Kubernetes/Docker Swarm deployment is currently running if demonstrating locally via Uvicorn + standalone Next.js.

---

## Step 14 — Closing Summary (`11:10 – 11:45`)
- **What to Explain:**
  - Recap verified empirical milestones: `62.34%` ML holdout accuracy (`0.4842` Macro-F1, `N = 5,634`), `0.8887` Contextual Policy NDCG@10 (`+0.4207` over CVSS-only), `144 / 144` pytest passes, and `25 / 25` Next.js routes verified cleanly via Edge CDP.
  - Conclude with honest boundaries (`LOW`-class imbalance, live Docker & PostgreSQL marked `NOT TESTED` locally) and invite viva questions.
