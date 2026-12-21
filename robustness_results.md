# Robustness, Edge Case, and Explainability Verification Report

**Project Title:** Cyber Threat Severity Prediction Using Machine Learning  
**Evaluation Phase:** Phase 5 — System Robustness, Failure Resilience, and Explainability Audit  
**Author Roles:** QA Engineer, Cybersecurity Researcher, Backend Systems Engineer  
**Date:** October 2026  
**Status:** Validated and Verified  

---

## 1. Executive Summary

This report documents the empirical robustness and explainability evaluation of the CYBERSEV-AI platform. In real-world security operations center (SOC) environments, external threat feeds may be unavailable, network partitions occur, vulnerability metadata may be incomplete, and organizational asset inventories may contain missing values.

A robust cyber decision system must fail predictably, gracefully degrade, avoid throwing unhandled exceptions, and transparently declare data provenance. Furthermore, explainability outputs must faithfully mirror actual underlying mathematical formulas rather than generating plausible-sounding illusions, and remediation guidance must strictly distinguish operational response SLAs from deterministic predictions of attack timing.

### Summary of Test Suite Results:
- **Test Suite Script:** `scripts/test_robustness_and_explainability.py`
- **Total Test Cases Executed:** 8 comprehensive test scenarios
- **Pass Rate:** **100% (8 / 8 scenarios passed)**
- **Regression Impact:** Zero regressions introduced into existing unit or integration tests.

---

## 2. Test Scenarios & Empirical Verification

### Scenario 1: Missing EPSS Scores & Malformed CVE Query Handling
- **Objective:** Verify client behavior when querying missing, non-existent, or malformed CVE identifiers.
- **Tested Inputs:**
  - Malformed strings (e.g., `"NOT-A-CVE-FORMAT"`, `""`)
  - Future/non-cataloged CVEs (e.g., `"CVE-2099-99999"`)
- **Observed Behavior:**
  - Returns fallback exploit probability `epss_score = 0.01` (representing nominal baseline background rate).
  - Explicit provenance tags returned: `source = "FALLBACK_DEFAULT"`, `status = "INVALID_CVE_ID"`, `is_live_data = False`.
  - Zero unhandled exceptions or application crashes.
- **Result:** **PASSED**.

### Scenario 2: Simulated API Network Timeouts & Network Partition Failures
- **Objective:** Ensure the backend does not hang or crash when FIRST EPSS or CISA KEV endpoints experience high latency or total network failure.
- **Tested Conditions:**
  - Non-routable IP endpoint (`http://192.0.2.1:9999/epss`) with a tight 100ms timeout.
  - CISA KEV feed unreachable during scheduled synchronization.
- **Observed Behavior:**
  - Fast-fail latency bounded to **0.140 seconds**; no connection starvation or worker blocking.
  - For previously cached CVEs: System gracefully serves cached values with transparent degradation metadata (`source = "FIRST_EPSS_EXPIRED_CACHE"`, `note = "Using cached value due to API_ERROR: ConnectTimeout"`).
  - For uncached CVEs: Returns bounded default record (`epss_score = 0.01`, `status = "UNAVAILABLE"`).
  - KEV Client retains and serves the local cached catalog file (`data/raw/cisa_kev.json`, 1,739 entries) without interruption.
- **Result:** **PASSED**.

### Scenario 3: Stale Threat Intelligence Cache Handling & Eviction
- **Objective:** Verify cache time-to-live (TTL) adherence and cache invalidation policies.
- **Tested Conditions:**
  - Fresh cache entries (age < 72 hours).
  - Expired cache entries (age > 72 hours).
- **Observed Behavior:**
  - Fresh records are served directly from memory/disk cache without outbound HTTP requests (`source = "FIRST_EPSS_CACHE"`).
  - Stale records older than the 72-hour threshold trigger re-validation against upstream APIs.
- **Result:** **PASSED**.

### Scenario 4: Unknown CVEs & Unregistered CWE IDs
- **Objective:** Verify system stability when evaluating zero-day CVEs not present in CISA KEV or uncommon weaknesses not in top CWE catalogs.
- **Tested Inputs:**
  - CVE not in KEV: `"CVE-2026-99999"`
  - Uncataloged CWE: `"CWE-99999"`
- **Observed Behavior:**
  - KEV Client returns clean negative record: `is_kev = False`, `status = "NOT_IN_KEV"`, `vendor = None`.
  - CWE Registry safely normalizes input and provides defensive fallback: `category = "General Flaw"`, `is_known_cwe = False`, directing analysts to standard defense-in-depth principles.
- **Result:** **PASSED**.

### Scenario 5: Missing Asset Context & Mathematical Risk Boundary Normalization
- **Objective:** Verify that missing asset records or extreme boundary values cannot produce invalid, out-of-bounds, or NaN risk scores.
- **Tested Conditions:**
  - Asset context entirely omitted (`asset_context = None`).
  - Extreme Minimum: Severity=`LOW` (0.25), EPSS=`0.0`, KEV=`False`, Criticality=`0.0`.
  - Extreme Maximum: Severity=`CRITICAL` (1.0), EPSS=`1.0`, KEV=`True`, Criticality=`1.0`, Internet-Facing=`True`, Sensitive Data=`True`.
- **Observed Behavior:**
  - Omitted asset context falls back smoothly to normalized baseline scalar criticality ($0.50$).
  - Minimum possible score strictly calculated as **$0.1000$** (`LOW` risk band).
  - Maximum possible score strictly bounded and capped at **$1.0000$** (`CRITICAL` risk band).
  - Risk formula strictly enforces $0.0 \le \text{Risk} \le 1.0$ across all 4 configurable policy weightings.
- **Result:** **PASSED**.

### Scenario 6: Backlog Queue Ordering & Deterministic Multi-Key Tie Handling
- **Objective:** Ensure that large queues with identical composite scores resolve ordering deterministically rather than relying on unstable arbitrary sorting.
- **Tested Condition:**
  - 3 candidate vulnerabilities with identical composite priority score ($350.0$), but differing risk scores ($0.65$ vs $0.70$) and EPSS scores ($0.20$ vs $0.35$).
- **Observed Behavior:**
  - Primary Sort Key: `composite_priority_score` (Descending).
  - Secondary Tie-Breaker: `contextual_risk.risk_score` (Descending).
  - Tertiary Tie-Breaker: `epss_score` (Descending).
  - Tie resolution was 100% deterministic across consecutive test iterations, assigning unambiguous rank numbers ($1, 2, 3$).
- **Result:** **PASSED**.

### Scenario 7: Mathematical Faithfulness of Explainability Modules
- **Objective:** Audit whether explainability engines faithfully represent true model weights and risk formulas.
- **Tested Modules:**
  - `LinearFeatureExplainer`: Computes exact linear attribution $\text{Contrib}(j, c) = \beta_{j, c} \cdot x_j$.
  - `PrioritizationExplainer`: Decomposes backlog decisions into escalating and mitigating factor cards.
- **Observed Behavior:**
  - Token attribution mathematically matches model coefficients $\beta$.
  - For a critical internet-facing flaw, the explainer accurately extracted 6 escalating factors (`Technical Severity`, `Active KEV Exploitation`, `High EPSS`, `Perimeter Exposure`, `Sensitive Data`, `Production Tier`), directly aligning with the terms in the risk engine formula.
- **Result:** **PASSED**.

### Scenario 8: Remediation Recommendations & SLA Policy vs Attack Predictions
- **Objective:** Verify remediation guidance and ensure compliance with the Academic Safety Rule.
- **Observed Behavior:**
  - **Compensating Controls Trigger:** When a vulnerability is unpatched (`patch_available = False`), the system automatically mandates defensive compensating controls (e.g., WAF virtual patching, network ACL ingress filtering, host isolation).
  - **Academic Safety Rule Enforced:** Impact statements strictly avoid claiming deterministic breach timing (e.g., never stating "this server will definitely be attacked on Friday").
  - **SLA Distinction:** Explicitly distinguishes operational response SLAs (`Immediate` = 48-hour policy timeline; `Urgent` = 7-day sprint window) from probabilistic threat indicators (EPSS 30-day percentage).
- **Result:** **PASSED**.

---

## 3. Robustness Matrix Summary Table

| Failure / Boundary Mode | Component Tested | System Response | Safety Guarantee |
|---|---|---|---|
| Malformed CVE Format | `EPSSClient` | Returns 0.01 fallback with `INVALID_CVE_ID` | Zero exception crash; caller receives valid schema |
| EPSS API Timeout | `EPSSClient` | Fails fast (<150ms); uses expired cache or 0.01 fallback | No thread pool starvation; bounded latency |
| CISA Feed Offline | `KEVClient` | Uses local cached catalog file (1,739 CVEs) | Offline continuity; uninterrupted operations |
| Unknown / Novel CVE | `KEVClient` | Returns `is_kev = False`, status `NOT_IN_KEV` | Safe negative classification; zero hallucination |
| Omitted Asset Record | `calculate_contextual_risk` | Reverts to scalar default criticality (0.50) | Formula remains well-defined |
| Extreme Minimum Inputs | `calculate_contextual_risk` | Evaluates to 0.1000 (`LOW` band) | Bounded within $[0.0, 1.0]$ |
| Extreme Maximum Inputs | `calculate_contextual_risk` | Evaluates to 1.0000 (`CRITICAL` band) | Clamped to 1.0000; no overflow |
| Equal Priority Ties | `PrioritizationEngine` | Multi-key sort (Score $\rightarrow$ Risk $\rightarrow$ EPSS) | Fully deterministic queue positions |
| Unpatched Zero-Day | `RecommendationEngine` | Elevates compensating controls (WAF/ACL) | Actionable containment advice |
| SLA vs Attack Prediction | `generate_delayed_remediation_impact` | Frames timeline as policy SLA window | No false certainty on attack dates |

---

## 4. Conclusion & QA Sign-Off

The robustness audit confirms that CYBERSEV-AI is resilient against API outages, missing values, extreme boundary inputs, and network latency. The explainability layer faithfully represents the underlying calculations without hallucination, and operational SLAs are clearly decoupled from probabilistic threat models.
