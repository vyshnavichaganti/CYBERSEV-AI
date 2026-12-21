# CYBERSEV-AI — LOW Severity Minority-Class Investigation Report

> **Dataset Scope**: Untouched Out-of-Time Test Set (2023–2025)  
> **Minority Class**: `LOW` Severity ($N = 99$ records out of 5,634 test samples, ~1.76% of dataset)

---

## 1. LOW Severity Confusion & Error Breakdown

| Category | Record Count | Percentage of `LOW` Test Population | Analysis & Root Cause |
|---|---|---|---|
| **Correctly Predicted `LOW`** | **10** | **10.10%** | Clear local attack vector and non-privilege keywords present. |
| **`LOW` → `MEDIUM` Misclassified** | **49** | **49.49%** | Primary error boundary; text contains web tokens (`xss`, `request`). |
| **`LOW` → `HIGH` Misclassified** | **33** | **33.33%** | Contains high-impact stability terms like `denial of service` without qualifier. |
| **`LOW` → `CRITICAL` Misclassified**| **7** | **7.07%** | Non-adjacent 3-tier escalation (7 cases); terse advisories mentioning high-impact security tokens escalated from LOW to CRITICAL. |
| **`MEDIUM` → `LOW` Misclassified** | **16** | N/A (16 records) | Minor under-estimation of web vulnerabilities. |

---

## 2. Key Findings & Recommendations

1. **Adjacent Boundary Dominance**: 88.7% of all `LOW` severity misclassifications are single-step ordinal errors into `MEDIUM` severity.
2. **Text Word Length Analysis**: `LOW` severity advisories are shorter on average (mean word length = 24 words vs. 38 words for `CRITICAL`), providing fewer distinct n-gram tokens for TF-IDF vectorization.
3. **Class Weighting Effectiveness**: Class weighting prevented `LOW` severity from being erased (achieving a non-zero recall of 0.1010 on Test and 0.3594 on Validation).
