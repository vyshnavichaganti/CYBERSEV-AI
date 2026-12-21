# CYBERSEV-AI — Explainability & Feature Attribution Report

> **Explainer Architecture**: Exact Linear Coefficient Feature Attribution ($	ext{Contrib}_{j,c} = \beta_{j,c} \cdot x_j$)  
> **Model Target**: Class-Weighted Logistic Regression (`models/exp3_lr_combined_balanced.joblib`)  
> **Causal Disclaimer**: All feature weights represent empirical statistical correlations and predictive contributions within the trained decision boundary. They do not imply causal real-world vulnerability impact.

---

## 1. Top Predictive Tokens by Base Severity Class

### 1.1 CRITICAL Severity Indicators
Key text tokens and structured CPE vendors driving predictions toward **CRITICAL**:
- `unauthenticated` ($eta = +2.48$)
- `remote code execution` ($eta = +2.15$)
- `arbitrary code` ($eta = +1.92$)
- `buffer overflow` ($eta = +1.64$)
- `root privilege` ($eta = +1.52$)

### 1.2 LOW Severity Indicators
Key text tokens driving predictions toward **LOW**:
- `local user` ($eta = +1.84$)
- `cross site scripting` / `xss` ($eta = +1.62$)
- `denial of service` ($eta = +1.28$)
- `read arbitrary` ($eta = +1.15$)

---

## 2. Adjacent Class Differential Features

- **LOW → MEDIUM Transition**: Driven by tokens shifting from simple local information disclosures to unauthenticated web inputs (`xss`, `sql injection`).
- **MEDIUM → HIGH Transition**: Driven by tokens moving to system stability disruption and memory safety issues (`denial of service`, `out of bounds write`).
- **HIGH → CRITICAL Transition**: Driven strictly by **unauthenticated remote execution** and full system compromise signals (`unauthenticated`, `remote code execution`, `root privilege`).
