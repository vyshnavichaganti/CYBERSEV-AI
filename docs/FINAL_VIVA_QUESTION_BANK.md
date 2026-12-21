# CYBERSEV-AI — Final Technical Viva Question Bank (100 Questions & Answers)

**Official Project Title:** Cyber Threat Severity Prediction Using Machine Learning  
**Application:** CYBERSEV-AI  
**Total Questions:** `100` (Organized strictly across Sections A–I)

---

## Section A — Project Overview (10 Questions: Q1–Q10)

**Q1. What is the official problem your project solves?**  
Newly disclosed CVEs often arrive with unstructured text descriptions and CPE metadata before NVD assigns formal CVSS v3.1 vectors, and even when CVSS exists, organizations conflate intrinsic severity with exploit likelihood and asset exposure. CYBERSEV-AI solves both by predicting $t = 0$ severity from text/CPE metadata using ML, enriching with NVD/EPSS/KEV, computing bounded contextual risk (`[0.0, 1.0]`, displayed `0–100` in UI gauges) and SSVC priority, and managing findings through an authenticated remediation lifecycle.

**Q2. Why did you name the architecture "decoupled" rather than training one giant end-to-end model?**  
Empirical vulnerability studies (Jacobs et al., ACM DTRAP 2021; Spring et al., CMU SEI 2021; Koscinski et al., ACM CCS / arXiv:2508.13644, 2025) confirm that intrinsic vulnerability severity (`CVSS`), exploitation likelihood (`EPSS`), and stakeholder actionability (`SSVC`) measure different axes and frequently disagree, while internal asset exposure belongs to each organization rather than the CVE itself. Keeping $t = 0$ semantic severity separate from EPSS/KEV and asset context prevents target leakage, preserves auditability, and lets an organization change risk policies without retraining ML weights.

**Q3. How does your proposed system improve over CVSS-only and rule-based KEV triage?**  
On our audited $150$-CVE benchmark cohort, CVSS-only achieves `0.4680` Policy NDCG@10 (capturing only `5/10` KEVs in top 10), and rule-based KEV promotion achieves `0.6807` Policy NDCG@10 because it promotes dev-sandbox KEVs above internet-facing critical production systems. Proposed contextual prioritization achieves `0.8887` Policy NDCG@10 and `0.8000` Precision@10 while preserving `10/10` KEV capture.

**Q4. Follow-Up: Does asset context improve exploit prediction itself?**  
No—and we state that explicitly. Whether a flaw is weaponized in the wild (`is_kev` / `EPSS`) is an intrinsic external threat fact unaffected by an organization's server environment. Asset context improves *policy-aligned remediation triage ordering*, as proven by our `-0.1325` NDCG@10 drop when asset context is removed in controlled ablation.

**Q5. Who are the target users of CYBERSEV-AI?**  
Small-to-midsize security teams and enterprise SOC/vulnerability management teams using three RBAC roles: `ADMIN` (org/user/asset/SLA/risk-acceptance management and audit review), `SECURITY_ANALYST` (triage, scans/SBOM uploads, assignments, verification), and `VIEWER` (read-only dashboards, analytics, and report downloads).

**Q6. What distinguishes CYBERSEV-AI from typical academic ML notebooks?**  
Instead of stopping at offline CSV metrics, CYBERSEV-AI embeds the frozen serialized ML pipeline inside a 24-router FastAPI backend, a 23-table SQLAlchemy database with 4 Alembic migrations, real Trivy/Grype/CycloneDX/SPDX ingestion, SLA/evidence/verification remediation workflows, and a 25-route Next.js 16 standalone frontend.

**Q7. Why are `ACT`, `ATTEND`, `TRACK*`, and `TRACK` used instead of only High/Medium/Low?**  
Those four terms come from CISA's Stakeholder-Specific Vulnerability Categorization (SSVC) paradigm: severity describes software impact, whereas SSVC directly answers *what action the team should take next* (immediate emergency patch vs. standard SLA vs. close monitoring vs. routine maintenance).

**Q8. Why does the Home page say "System Evidence (Frozen Offline Capstone Evaluation)"?**  
To separate immutable ML holdout measurements (`62.34%` accuracy, `0.4842` Macro-F1 across `5,634` CVEs in `models/model_registry.json`) from live organizational telemetry on `/dashboard` and `/analytics`, ensuring offline benchmark numbers are never misread as live operational KPIs.

**Q9. What was the hardest engineering trade-off across Phases 1–6?**  
Refusing to retrain on newer leakage features or swap to a fragile complex model just to inflate headline accuracy. Keeping the transparent $t = 0$ linear TF-IDF + CPE pipeline alongside non-circular prioritization and real remediation state machines favored defensible engineering over cosmetic accuracy numbers.

**Q10. How did you verify that the complete platform works end-to-end rather than just isolated functions?**  
Post-final-edit checks verified `144/144` backend `pytest` cases against isolated DB clones, TypeScript/ESLint/Next.js standalone production compilation across `25` routes, live NVD/EPSS/KEV smoke probes, and headless Microsoft Edge CDP execution across all `25` desktop routes (`1440x900`) and `12` mobile routes (`390x844`) with zero `"Failed to fetch"` or JS errors.

---

## Section B — Python and Backend Engineering (15 Questions: Q11–Q25)

**Q11. Why did you serialize `preprocessing_pipeline.joblib` separately in Phase 2 instead of keeping raw NVD refitting at startup?**  
Originally `scripts/run_offline_inference.py` risked reparsing raw JSON and refitting `TfidfVectorizer` and `OneHotEncoder` on startup, increasing boot latency and violating deterministic feature guarantees. `scripts/serialize_preprocessing.py` saved the exact `TRAIN`-fitted pipeline (`164,968` B) and SHA-256 checksums into `models/artifacts_manifest.json` for fast, verifiable startup.

**Q12. How does `CyberSevInferencePipeline` guarantee model integrity at startup?**  
`verify_artifact_integrity` computes SHA-256 digests of `exp3_lr_combined_balanced.joblib` and `preprocessing_pipeline.joblib` against `artifacts_manifest.json`, confirms `expected_feature_count == 10267`, and blocks silent fallback if any artifact is missing or corrupted.

**Q13. Why did `scikit-learn 1.9.1` emit `InconsistentVersionWarning` and how did you fix it without retraining?**  
The frozen `.joblib` estimators were pickled with `scikit-learn 1.7.2`. Upgrading `.venv` to `1.9.1` risked subtle internal attribute drift. We aligned `.venv` cleanly to `scikit-learn==1.7.2`, `numpy==2.2.6`, `scipy==1.15.3`, and `joblib==1.5.2`, pinned `requirements.txt`, kept SHA-256 hashes identical, and proved zero warnings + exact probability parity on 5 test advisories.

**Q14. What Python runtime bug existed in `recommendations.py` and `assets.py` during Phase 1, and how was it fixed?**  
`recommendations.py` accessed `cwe_id` on `ThreatIntelRecord` (which lacked that column; `cwe_id` belongs to `VulnerabilityRecord`) and passed `owner` instead of `owner_team` and a `list` instead of `str` to `AssetContext`; `assets.py` assigned a `List[str]` directly to a `String(255)` column causing `sqlite3.InterfaceError`. Both were fixed with proper column serialization and relationship lookups.

**Q15. How did you handle concurrent FastAPI analytics bottlenecks (`p95 1822 ms` $\rightarrow$ `864 ms`) in Phase 6.1?**  
Profiling showed every `GET /analytics/overview` call re-parsed all 1,815+ JSON entries in `cisa_kev.json`, queried `AssetRecord` twice, and loaded full ORM rows with large text/JSON blobs inside SLA sweeps. We added `os.path.getmtime` caching on the KEV catalog, projected scalar columns only, and moved SLA due-date/breach filtering into SQL indexes, raising throughput from `5.75 rps` to `13.30 rps`.

**Q16. How does background scan and SBOM ingestion avoid blocking HTTP request threads?**  
`POST /api/v1/scans/{trivy,grype}` and `POST /api/v1/sbom/{cyclonedx,spdx}` validate size/MIME/JSON depth synchronously, persist an `IngestionJobRecord` in `QUEUED` state returning `HTTP 202`, and execute parsing, correlation, NVD/EPSS/KEV enrichment, and ML inference via FastAPI `BackgroundTasks`.

**Q17. Explain optimistic concurrency control in `remediation_service.py`.**  
`FindingRecord` carries an integer `version` column. `_bump_finding_version` checks `expected_version` against current DB state and performs an atomic `WHERE id = :id AND version = :current_v` update; if `rowcount == 0`, it raises `HTTP 409 Conflict` so concurrent analysts never silently overwrite each other's state transitions.

**Q18. Why does `config.py` fail startup when `ENVIRONMENT=production` has weak settings?**  
`Settings` checks that `JWT_SECRET_KEY` is at least 32 characters, not an example placeholder, CORS `ALLOWED_ORIGINS` contains no wildcard `*`, and API docs are not unintentionally exposed—implementing fail-closed production safety.

**Q19. Follow-Up: How does `pytest` avoid overwriting or polluting the real SQLite database `data/cybersev.db`?**  
Tests set `CYBERSEV_SKIP_STARTUP_INIT=1` (skipping lifespan `init_database()` and `.env` side effects) and bind FastAPI's `get_db` dependency override to temporary per-test SQLite files managed via `IsolatedTestDatabase` fixtures in `tests/conftest.py`.

**Q20. How does `RateLimitMiddleware` avoid IP spoofing and still allow CORS error visibility?**  
In `backend/app/middleware/rate_limit.py`, forwarded headers (`X-Forwarded-For`) are honored only when `TRUST_PROXY_HEADERS=true`; otherwise it keys on the socket peer IP (`request.client.host`). `CORSMiddleware` is mounted outermost in `main.py`, ensuring `429` and `413` responses still return proper `Access-Control-Allow-Origin` headers.

**Q21. Why did `test_research_validation.py` require `Python 3.10.9` during verification while runtime tests ran in `.venv` (`Python 3.11.9`)?**  
`test_research_validation.py` imports `scripts/run_prioritization_and_ablation_benchmarks.py`, which uses `matplotlib` for generating research plots—present in the local `Python 3.10.9` research environment and intentionally omitted from minimal server runtime dependencies in `requirements.txt`.

**Q22. How are NVD, EPSS, and KEV failures handled cleanly without swallowing errors silently?**  
All three clients implement explicit timeouts, bounded retries with exponential backoff, and return structured provenance statuses (`LIVE`, `CACHED`, `STALE`, `STALE_CACHE_FALLBACK`, `NOT_FOUND`, `UNAVAILABLE`). Fallback never masks stale data as live and never fabricates dummy CVEs.

**Q23. Why do `upload_security.py` checks parse JSON depth and inspect magic bytes?**  
Deeply nested JSON payloads can trigger Python recursion exhaustion/DoS (`max_depth <= 32` blocks this), while magic-byte inspection ensures renamed executables (e.g., PE `MZ` or ELF binaries disguised as `.pdf`/`.png`) are rejected before storage under `data/uploads/<org_id>/`.

**Q24. How is CSV formula injection neutralized in exported reports?**  
In `backend/app/services/reporting_service.py`, string cells beginning with spreadsheet execution prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) are sanitized by prefixing a single quote (`'=CMD...`), verified directly in Phase 5 & Acceptance CSV export tests.

**Q25. Why did Phase 6.1 replace legacy `fpdf` with `fpdf2`?**  
Having legacy PyFPDF (`fpdf==1.7.2`) co-installed created a namespace conflict warning with modern `fpdf2` (`2.8.9`). Removing legacy `fpdf` eliminated the warning and ensured Unicode/table layout stability for multi-format PDF generation.

---

## Section C — Machine Learning (20 Questions: Q26–Q45)

**Q26. Why is Logistic Regression (`exp3_lr_combined_balanced`) your frozen production classifier instead of XGBoost, LightGBM, or Random Forest?**  
1. On 2022 validation data (`N = 1,796`), `exp3` achieved the highest **Validation Macro-F1 (`0.5017`)** ahead of LightGBM (`0.4968`), XGBoost (`0.4786`/`0.4763`), Linear SVM (`0.4940`), and Random Forest (`0.3990`).  
2. On sparse 10,267-dimensional bag-of-ngrams TF-IDF matrices, L2-regularized Logistic Regression generalizes without tree-depth overfitting, calibrates class probabilities natively, runs in `3.56 ms` warm in-process (`p50 34.51 ms` over HTTP `/api/v1/predict`), and supports exact additive linear attributions.

**Q27. Follow-Up: How does `class_weight='balanced'` work mathematically inside Logistic Regression?**  
Scikit-learn assigns each class $c$ weight $w_c = \frac{N}{K \cdot N_c}$, where $N$ is total training samples, $K=4$ classes, and $N_c$ is class $c$'s support. Because `LOW` is only 1.7% of `TRAIN` ($N_0 = 67$), `balanced` upweights `LOW` errors roughly $15\times$ compared to `MEDIUM` ($N_1 = 1,659$), preventing the classifier from ignoring rare classes.

**Q28. What hyperparameter value `C` was used in `exp3`, and what does `C` control?**  
`C=1.5` (`max_iter=1000`, `random_state=42`). `C` is the inverse L2 regularization strength ($1/\lambda$): smaller `C` penalizes large feature weights more strongly to curb overfitting across 10,267 sparse n-grams.

**Q29. Why did unweighted Logistic Regression (`exp1a`) achieve `0.6342` Val Accuracy yet lose to `exp3` (`0.5958`)?**  
`exp1a` achieved `0.0000` precision and `0.0000` recall on `LOW` (never predicting `LOW` once in 1,796 validation records!) and only `0.3000` recall on `CRITICAL`. Selecting by accuracy under severe class imbalance hides complete failure on minority and critical classes; Macro-F1 weights all four severity tiers equally.

**Q30. Why did text-only bigram Logistic Regression (`0.5119` Test Macro-F1) outperform the frozen Text+CPE model (`0.4842`) on the 2023–2025 test set?**  
One-hot CPE features (`267` vendor/product dimensions fitted on 2016–2021) improved 2022 validation Macro-F1 (`0.5017` vs `0.4876`), making `exp3` the principled validation winner without peeking at `TEST`. In 2023–2025, new vendors/products outside historical CPE vocabulary caused mild categorical drift, whereas advisory wording transferred better across years.

**Q31. Follow-Up: If text-only bigram LR scored `0.5119` on TEST, why didn't you silently replace `exp3` with it?**  
Replacing the frozen model after inspecting `TEST` results would violate scientific holdout discipline (test-set snooping). Instead, we preserved the frozen validation-selected `exp3` artifact and documented the empirical finding transparently in `research_findings.md` and `research_audit.md`.

**Q32. Why did Linear SVM (`LinearSVC`) underperform Logistic Regression on `LOW` severity?**  
`svm_combined_bigram_balanced` achieved only `0.0806` Test `LOW` F1 (`0.0505` recall) compared to `0.1575` (`0.1010` recall) for `exp3`, and hinge-loss SVMs do not naturally emit calibrated probabilities without extra Platt scaling (`CalibratedClassifierCV`).

**Q33. Why did Ordinal Thresholding Regressor (`exp7`) achieve lower Ordinal MAE than XGBoost yet lose on Macro-F1?**  
Ordinal regression minimizes continuous distance along `{0,1,2,3}` (Val MAE `0.4393`), biasing predictions toward central classes (`HIGH` recall `0.8207`, `CRITICAL` recall `0.2600`), compressing extreme `LOW` and `CRITICAL` boundaries.

**Q34. Why did Random Forest (`exp4`) perform poorly (`0.3990` Val Macro-F1) on TF-IDF features?**  
Decision trees greedily split one sparse feature per node and struggle with 10,267-dimensional high-cardinality sparse text bags compared to linear hyperplanes that aggregate additive contributions across dozens of tokens simultaneously.

**Q35. How does `LinearFeatureExplainer` compute local token explanations (`Layer-1 XAI`)?**  
For a vectorized input $x$ and predicted class $c^* = \arg\max_c P(y=c|x)$, it calculates $\text{Contrib}(j, c^*) = \beta_{j,c^*} \cdot x_j$ across all active non-zero features ($x_j > 0$), sorting the top-$k$ positive coefficients (`supporting_signals`) and most negative coefficients (`counter_signals`).

**Q36. Follow-Up: Are `LinearFeatureExplainer` explanations approximations like LIME/KernelSHAP?**  
No—because the classifier is linear in TF-IDF + OHE space, $\beta_{j,c^*} \cdot x_j$ is the **exact additive decomposition** of the logit margin for class $c^*$, with zero sampling variance or surrogate error.

**Q37. Why are ML predictions capped or treated cautiously on very short/non-CVE strings (e.g., `"Buffer overflow"`)?**  
Our `OOD_SHORT` parity check showed `"Buffer overflow"` with unknown CPE predicts `CRITICAL` (`0.7511`) because the bigram `"buffer overflow"` carries a strong positive weight without mitigating qualifiers (`"local"`, `"authenticated"`). Therefore Phase 3 ingestion requires `>= 20` characters of advisory text before running ML inference and always keeps ML severity distinct from CVSS and contextual risk.

**Q38. What happens if an advisory in `/analyze` contains a vendor or product never seen during 2016–2021 training?**  
`OneHotEncoder(handle_unknown='ignore', min_frequency=5)` maps unseen CPE vendors/products to an all-zero CPE slice gracefully without raising `ValueError`, falling back cleanly onto the 10,000 text n-gram features.

**Q39. Why use `sublinear_tf=True` inside `TfidfVectorizer`?**  
Sublinear scaling replaces raw term frequency $tf$ with $1 + \log(tf)$, preventing repetitive boilerplate words within long CVE descriptions from disproportionately inflating vector norms.

**Q40. What do the 10,000 + 267 dimensions represent in Config C?**  
10,000 normalized unigram and bigram TF-IDF features (`desc_clean`) concatenated horizontally (`scipy.sparse.hstack`) with 267 One-Hot encoded historical CPE `[vendor, product]` pairs meeting `min_frequency=5`.

**Q41. How does multi-class Logistic Regression produce probabilities across 4 classes?**  
Using softmax over the 4 class linear decision functions $z_c = \beta_c^\top x + b_c$:
$$P(y = c \mid x) = \frac{e^{z_c}}{\sum_{k=0}^{3} e^{z_k}}$$

**Q42. Why is `LOW` recall (`10.10%` on Test) low across every model tested (LR, SVM, XGBoost, LightGBM, RF)?**  
First, `LOW` represents only `1.7%` of training records (`67` samples) and `1.8%` of test records (`99` samples). Second, many `LOW` CVEs share phrasing with `MEDIUM` advisories (differing only by subtle privilege/user-interaction CVSS rules like local read-only info leak), as analyzed in `reports/figures/07_low_class_error_analysis.png`.

**Q43. Could deep transformers or code-aware multi-modal models improve headline metrics over linear TF-IDF?**  
Yes—Lim & Kim (IEEE Access Vol. 13, 2025) report `66.6%` accuracy and `78.0%` CRITICAL F1 combining GraphCodeBERT with TF-IDF + LightGBM, and Spanos & Angelis (J. Systems & Software, 2018) evaluated `99,091` NVD records cleanly with multi-target text mining (while Han et al., IEEE ICSME 2017 pioneered CNN severity classification from prose). However, heavy transformer stacks increase compute/dependency overhead and lose instant analytical linear attributions. Linear TF-IDF establishes a fast (`3.56 ms` warm ML), CPU-only, auditable baseline suited to local/SMB deployment.

**Q44. What is target leakage in cybersecurity ML, and how did you prove zero leakage?**  
Target leakage occurs when features unavailable at prediction time $t = 0$ (such as CVSS attack vector `AV:N`, base scores, NVD reference URL counts, or post-disclosure EPSS/KEV) enter training. We proved zero leakage via: (1) strict column extraction in `pipeline.py`, (2) `assert_zero_leakage(feature_names)`, and (3) API-level `validate_no_forbidden_ml_inputs` rejecting injected leakage fields with HTTP `400`.

**Q45. How does the model ensure deterministic inference across runs?**  
All training uses `SEED = 42`, preprocessing uses fixed serialized vocabularies (`preprocessing_pipeline.joblib`), and runtime inference has zero stochastic dropout or sampling—guaranteeing bit-identical probabilities for identical inputs.

---

## Section D — Dataset and Preprocessing (10 Questions: Q46–Q55)

**Q46. Where did the dataset come from, and how many total raw records were inspected?**  
From the NVD REST API 2.0 across years **2016–2025** (`data/raw/nvd_api_{2016..2025}_sample.json`), totaling **19,064** raw vulnerability records.

**Q47. Why did `19,064` raw records shrink to `11,451` finalized model-ready records?**  
First, excluding entries lacking explicit CVSS v3.1 metrics (such as 5,198 CVSS v3.0-only, 218 CVSS v2.0-only, and 2,340 unscored/`REJECT`/`DISPUTED` records) left `11,525` valid records. Second, cross-split duplicate text purging removed `14` `VAL` and `60` `TEST` exact-text duplicates, leaving **`11,451`** usable records (`4,021` TRAIN / `1,796` VAL / `5,634` TEST).

**Q48. Follow-Up: Why does `docs/final_dataset_specification.md` list `16,724` records while `manifest.json` lists `11,451`?**  
`final_dataset_specification.md` captured an earlier Phase 3B snapshot counting all CVSS v3.x (`v3.0 + v3.1`) records before strict `cvssMetricV31`-only filtering (`pipeline.py`) and cross-split deduplication. `docs/data_lineage_audit.md` explicitly reconciles both numbers transparently.

**Q49. How are ground-truth conflicts between NVD and CNAs resolved?**  
`pipeline.py` inspects `metrics.cvssMetricV31`: if an analyst score with `type == 'Primary'` (`NVD_Primary_v31`) exists, it always takes precedence; otherwise it falls back to `CNA_Secondary_v31`.

**Q50. Why use temporal splits (`2016–2021`, `2022`, `2023–2025`) instead of random `train_test_split`?**  
Random splitting leaks future vulnerability terminology and identical software campaigns into training. Empirical timestamps verify $\max(\text{TRAIN}) = \text{2021-02-02} < \min(\text{VAL}) = \text{2022-01-01}$ and $\max(\text{VAL}) = \text{2022-01-28} < \min(\text{TEST}) = \text{2023-01-01}$.

**Q51. Why does `normalize_minimal` strip URLs (`http://`, `ftp://`) yet keep hyphens like `cross-site-scripting`?**  
Advisory reference URLs (like `github.com/vendor/security/advisories/...`) often leak post-disclosure vendor severity tags or repo signals, whereas compound security tokens (`cross-site-scripting`, `use-after-free`, `out-of-bounds`) carry genuine technical meaning needed by word bigrams.

**Q52. Why keep both `min_df=3` and `max_df=0.90` on `TfidfVectorizer`?**  
`min_df=3` removes typo/one-off CVE identifiers that would bloat vocabulary and overfit, while `max_df=0.90` discards ubiquitous boilerplate words appearing in over 90% of advisories (e.g., `"allows"`, `"vulnerability"`).

**Q53. Why remove duplicate description texts specifically from `VAL` and `TEST` when they appeared in `TRAIN`?**  
Multiple CVEs affecting related software versions sometimes copy identical boilerplate prose. Leaving them in `VAL`/`TEST` rewards pure text memorization rather than generalization to newly worded vulnerabilities.

**Q54. How are CPE vendor and product features extracted safely at $t = 0$?**  
`pipeline.py` parses colon-delimited `cpeMatch.criteria` fields (`parts[3]` vendor, `parts[4]` product) from initial disclosure metadata—never from post-triage CVSS vectors.

**Q55. Are `TEST` (2023–2025) descriptions ever touched during vectorizer vocabulary construction?**  
Never. Both `word_vectorizer.fit_transform` and `cpe_encoder.fit_transform` run strictly on `TRAIN` (`2016–2021`); `VAL` and `TEST` call `.transform()` only.

---

## Section E — Model Evaluation (10 Questions: Q56–Q65)

**Q56. Define Accuracy, Balanced Accuracy, Macro-F1, and Ordinal MAE in the context of 4 severity classes.**  
- **Accuracy:** Overall fraction of exact class matches ($\approx 62.34\%$ on `exp3`).
- **Balanced Accuracy:** Arithmetic mean of per-class recall across `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` ($\approx 46.70\%$).
- **Macro-F1:** Unweighted mean of per-class F1 scores ($\approx 0.4842$), punishing minority-class collapse.
- **Ordinal MAE:** Average absolute index distance $|y_i - \hat{y}_i|$ on `{0,1,2,3}` (`0.4253` means errors average well under half a severity band, usually adjacent classes).

**Q57. Why is Ordinal MAE (`0.4253`) informative alongside Accuracy (`62.34%`)?**  
In cybersecurity triage, misclassifying `HIGH` as `CRITICAL` (distance `1`) is far less dangerous than misclassifying `CRITICAL` as `LOW` (distance `3`). An Ordinal MAE of `0.4253` shows most errors occur between adjacent severity tiers (`MEDIUM` $\leftrightarrow$ `HIGH`).

**Q58. Explain Precision@10, Recall@10, NDCG@10, and KEV@10 in prioritization benchmarking.**  
- **KEV@10:** Count of confirmed exploited CISA KEV CVEs in the top-10 remediation queue slots.
- **Precision@10:** Fraction of top-10 ranked CVEs meeting policy urgency ($r \ge 2$).
- **Recall@10:** Fraction of all $r \ge 2$ urgent cohort CVEs captured within the top 10 slots.
- **NDCG@10:** Position-weighted Discounted Cumulative Gain across graded relevance $r_i \in \{0,1,2,3\}$ normalized by the ideal ranking (`IDCG@10`).

**Q59. What circularity flaw did your Phase 1 `research_audit.md` uncover in earlier prioritization benchmarks?**  
The earlier benchmark passed `is_kev` as a prioritization input rule and then evaluated success purely by counting `is_kev` items in the top 10—circularly grading a model on a feature it already received as input, while masking asset context completely.

**Q60. How did you fix that circularity without overclaiming breach prevention?**  
We separated **Empirical Weaponization Capture (`KEV@10`)** from a graded **Policy Triage Alignment Target ($r \in \{0,1,2,3\}$)** and transparently disclosed in `research_findings.md` that policy alignment measures coherence with operational exposure policy rather than causal breach reduction.

**Q61. Why did your audit refute the preliminary `1.0000` Asset-Centric NDCG@10 figure?**  
`1.0000` occurred when evaluating asset-centric weights across the unpartitioned 150-CVE cohort from which policy intuition was drawn. Partitioning into disjoint $N=75 / N=75$ KEV-stratified halves proved `0.8700` (Default) and `0.9077` (Asset-Centric) on untouched holdout CVEs—refuting `1.0000` as an exploratory artifact.

**Q62. What did the controlled ablation study prove empirically?**  
Removing asset context dropped Policy NDCG@10 by **`-0.1325`** (`0.8887` $\rightarrow$ `0.7562`) and Precision@10 by `-0.2000`; removing internet-exposure/sensitive-data flags dropped NDCG@10 by `-0.0595`; removing CISA KEV dropped `KEV@10` from `10` to **`0`**.

**Q63. How do per-class metrics for `exp3` break down on `TEST` (`N = 5,634`)?**  
`MEDIUM` ($n=2,506$): F1 `0.7115` (P `0.7124`, R `0.7107`); `HIGH` ($n=2,105$): F1 `0.5927` (P `0.5589`, R `0.6309`); `CRITICAL` ($n=924$): F1 `0.4752` (P `0.5384`, R `0.4253`); `LOW` ($n=99$): F1 `0.1575` (P `0.3571`, R `0.1010`).

**Q64. Why did `Without EPSS` show `0.0000` NDCG@10 change in top 10 of the 150-CVE cohort?**  
Because the 150-CVE benchmark included 20 seeded KEV items whose direct KEV boost filled the top-10 slots even when EPSS was disabled; below the top 10—and for emerging un-KEV'd CVEs—EPSS remains vital.

**Q65. What test checks robustness against edge cases and external API outages?**  
`scripts/test_robustness_and_explainability.py` passed 8/8 suites checking network timeouts, malformed feeds, stale cache fallback, unknown CVEs, `[0, 1]`/`[0, 100]` risk bounds, deterministic tie-breaking, and XAI faithfulness.

---

## Section F — Cybersecurity and Vulnerability Management (15 Questions: Q66–Q80)

**Q66. Explain the exact difference between CVSS, EPSS, and CISA KEV.**  
**CVSS** measures theoretical technical severity (`0–10`) if exploited; **EPSS** estimates probability (`0–1`) of exploitation in the wild within 30 days; **CISA KEV** is a binary catalog of CVEs with confirmed historical/active wild exploitation requiring federal/enterprise urgency.

**Q67. Walk through CYBERSEV-AI's exact Contextual Risk Score equation.**  
$$\text{Risk} = w_s S_{\text{ML}} + w_t T + w_a A \in [0.0, 1.0]$$
where $S_{\text{ML}} \in \{0.25, 0.50, 0.75, 1.00\}$, $T = \min(1.0, \text{EPSS} + 0.15 \cdot \mathbb{I}_{\text{KEV}})$ if KEV-listed (else $\text{EPSS}$), and $A = 0.40 \cdot \text{Criticality} + 0.25 \cdot \text{Exposure} + 0.20 \cdot \text{SensitiveData} + 0.15 \cdot \text{EnvMultiplier}$. Engine risk bands are `LOW`, `MODERATE`, `HIGH`, `CRITICAL`, and UI gauges multiply `[0.0, 1.0]` by `100` (`0–100`).

**Q68. Why shouldn't scanner-reported severity (`CRITICAL` from Trivy/Grype) overwrite ML severity or Contextual Risk?**  
Scanner severities reflect static upstream vendor/CVSS feeds blind to internal host exposure and ML $t=0$ prediction. Phase 3 strictly keeps `scanner_severity`, `cvss_severity`, `ml_predicted_severity`, `epss_score`, `is_kev`, `contextual_risk_score`, and SSVC priority separate.

**Q69. How does finding correlation prevent alert fatigue across multiple tools?**  
`src/ingestion/correlation.py` builds a deterministic `correlation_key` per `(org_id, asset/target, CVE, package, ecosystem, installed_version)` enforced by `uq_findings_org_corr_key`, merging Trivy, Grype, and SBOM detections into one deduplicated finding with provenance history instead of creating 3 tickets.

**Q70. What happens when an uploaded CycloneDX or SPDX SBOM component cannot be matched to any CVE?**  
CYBERSEV-AI marks the component cleanly as `UNRESOLVED` with its resolution method/reason (`no_cpe_or_cve_match` / PURL-only metadata) and explicitly discloses that cached CVE coverage does not guarantee zero hidden flaws—never fabricating matches.

**Q71. How does the 13-state Remediation Lifecycle enforce governance over finding closure?**  
`ALLOWED_TRANSITIONS` blocks arbitrary jumps directly to `CLOSED`. A finding must pass through `FIX_SUBMITTED` / `VERIFICATION_PENDING` and record a valid `VerificationRecord` (`SCANNER` newer clean scan or `MANUAL` authorized verifier decision `VERIFIED_FIXED`) before transitioning to `VERIFIED` and `CLOSED` (otherwise returning HTTP `400`).

**Q72. Contrast Scanner-Based Verification vs. Manual Verification in Phase 4.**  
Scanner verification inspects a newer Trivy/Grype scan mapped to the same asset and checks whether the `(CVE, package, installed_version)` pair is absent (`VERIFIED_FIXED`) or still detected (`STILL_VULNERABLE`); Manual verification requires an authorized user, reviewed evidence ID, decision, and justification note.

**Q73. What are CYBERSEV-AI's default SLA windows, and what happens when a finding is reassigned or deferred?**  
Default SLAs are `CRITICAL: 24h`, `HIGH: 7d`, `MEDIUM: 30d`, `LOW: 90d` (customizable per org). Reassignment preserves the original `sla_due_at` deadline (preventing deadline gaming), whereas `DEFERRED` pauses the SLA clock (`sla_paused_at`) and shifts `sla_due_at` forward cleanly upon resume, logging every shift in `sla_history`.

**Q74. How does Risk Acceptance work without hiding organizational exposure?**  
Only an `ADMIN` can approve a `RiskAcceptanceRequestRecord` with business justification, compensating controls, risk owner, and mandatory expiration date. The finding remains visible in reports/analytics under `ACCEPTED_RISK` and automatically reverts to `REOPENED` once expired.

**Q75. What safeguards govern uploaded remediation evidence attachments?**  
Attachments pass extension allowlist, MIME & magic-byte validation, byte-size caps, SHA-256 hashing, non-executable `data/uploads/<org_id>/evidence/` isolation, and strict immutability (updates create new versioned rows referencing `previous_evidence_id`).

**Q76. How do you ensure MTTR and SLA metrics aren't skewed by open or unverified findings?**  
As documented in `ANALYTICS_METRIC_DEFINITIONS.md`, `mttr_hours` and `median_time_to_remediate_hours` evaluate exclusively on `status IN {VERIFIED, CLOSED}` where `COALESCE(verified_at, closed_at) >= first_seen_at`, returning `null` when zero findings are resolved and excluding `ACCEPTED_RISK`/`FALSE_POSITIVE` from SLA compliance denominators.

**Q77. How does `/api/v1/threat-intelligence/overview` stay honest about feed freshness?**  
It compares `fetched_at` timestamps and file mtime against configured freshness windows to label feeds distinctly as `LIVE`, `CACHED`, `STALE`, or `UNAVAILABLE` (for instance surfacing cached CISA KEV as `STALE` when older than the 7-day sync window).

**Q78. Why keep legacy `/queue` and `/analyze` routes alongside `/findings` and `/remediation`?**  
`/analyze` + `/queue` serve the fast research/decision-intelligence CVE workflow (`Phase 1`), whereas `/findings` + `/remediation` serve enterprise multi-scanner/SBOM ingestion and stateful SLA lifecycle management (`Phases 3–4`), preserving full backward compatibility.

**Q79. What does `Forbidden Metric Injection Shield` protect against?**  
Passing `cvss_score`, `cvss_vector`, `epss`, or `cisa_kev` directly to ML endpoints (`/predict`, `/explain`, `/analyze`) is blocked with HTTP `400` (`FORBIDDEN_INPUT`), guaranteeing the ML predictor cannot accidentally score using downstream metadata.

**Q80. What real CVEs validate your end-to-end threat-intel enrichment workflow?**  
Documented reference cases include `CVE-2023-25690` (Apache HTTP Server Request Splitting), `CVE-2024-3400` (Palo Alto PAN-OS Command Injection), `CVE-2021-44228` (Log4Shell RCE), and `CVE-2024-21626` (runc container escape).

---

## Section G — FastAPI, React, Next.js and Database (10 Questions: Q81–Q90)

**Q81. Why did `SBOM` and `Posture Analytics` previously show `"Failed to fetch"` in earlier audits, and how was it solved permanently?**  
Static `next.config.ts` build-time rewrites baked target URLs at compile time and broke across runtime ports/containers, and relative/direct backend calls triggered CORS or missing proxy errors. Replacing build-time rewrites with the Next.js App Router runtime catch-all proxy `frontend/src/app/api/v1/[...path]/route.ts` forwarding to `BACKEND_INTERNAL_URL` made every `/api/v1/*` call same-origin with preserved HTTP status codes and `55s` timeout handling.

**Q82. Why did `next start` fail when `output: "standalone"` was enabled in Next.js 16?**  
Next.js `output: "standalone"` outputs a minimal self-contained server at `.next/standalone/server.js` that expects `.next/static` and `public/` copied alongside it rather than `next start`. `frontend/scripts/start-standalone.mjs` automates that asset sync and executes `server.js` via `npm run start`.

**Q83. How does `frontend/src/lib/api.ts` distinguish auth failures, empty DB states, and real server errors?**  
`apiFetch` checks `res.ok`, throws typed `ApiError` preserving HTTP `status` (`401`/`403`/`404`/`413`/`422`/`500`) and parsed backend detail messages, while UI pages wrap responses using `AuthOrErrorBanner` so `200 OK` with `[]` renders clean empty states rather than error alerts.

**Q84. Why did `RootLayout` change from `LayoutProps<"/">` in `frontend/src/app/layout.tsx`?**  
`LayoutProps<"/">` depends on `.next/types/` generated during `next build` / `next typegen`, causing standalone `npx tsc --noEmit` to fail on a clean directory. Explicitly typing `{ children }: { children: React.ReactNode }` keeps `tsc` deterministic in CI and local checks.

**Q85. How is SQLite configured safely for concurrent local requests without losing data integrity?**  
`backend/app/db/session.py` enables `PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`, and `PRAGMA busy_timeout=5000` on every SQLite connection, while PostgreSQL DSNs activate SQLAlchemy QueuePool (`pool_size=10`, `max_overflow=20`, `pool_pre_ping=True`).

**Q86. Why are Alembic migrations `0001`–`0004` written with `sa.true()` / `sa.false()` and dialect checks?**  
SQLite accepts `1`/`0` boolean server defaults whereas PostgreSQL rejects integer literals on `BOOLEAN` columns (`DatatypeMismatch`). Updating all 4 migrations with SQLAlchemy's dialect-neutral `sa.true()`/`sa.false()` made all `23` tables compile cleanly to `postgresql.dialect()`.

**Q87. Why do `GET /api/v1/assets`, `/findings`, and `/remediation` paginate and sort on the backend rather than in React?**  
Loading thousands of normalized findings or assets into browser state breaks memory/rendering budgets; backend SQL `ORDER BY`, `OFFSET/LIMIT`, and `org_id` filter clauses return bounded payloads alongside exact filtered totals.

**Q88. How did you verify mobile and desktop UI integrity automatically?**  
Using headless Microsoft Edge over CDP (`task-1962`), we loaded all 25 routes at `1440x900` desktop and 12 key routes at `390x844` mobile, verifying zero JS console exceptions, zero broken images, zero `>=500` API responses, working mobile drawer navigation, and zero horizontal overflow (`scrollWidth <= innerWidth`).

**Q89. How does `/api/v1/ready` differ from `/api/v1/health`?**  
`/health` provides lightweight liveness + basic status, whereas `/ready` actively probes database connectivity (`SELECT 1`), ML artifact SHA-256 readiness, and writable storage directories before returning `200 Ready` or `503`.

**Q90. Why is `frontend/src/components/dashboard/RecentAnalysesTable.tsx` still in the repo if `/dashboard` uses live analytics?**  
It is an unused Phase 1 component containing legacy placeholder rows—explicitly inventoried as dead code rather than imported by any route, while `/dashboard` queries `/api/v1/analytics/security-posture` directly.

---

## Section H — Authentication and Security (5 Questions: Q91–Q95)

**Q91. How does CYBERSEV-AI prevent one organization from reading or overwriting another organization's assets or findings?**  
Every authenticated request extracts `org_id` from the signed `HS256` JWT (verified against active DB user & org flags) and applies `WHERE org_id == current_user.org_id` in SQL queries—never trusting client-supplied org parameters. Cross-tenant reads return `404 Not Found` (preventing ID enumeration) and duplicate asset ID collisions across orgs return `409 Conflict`.

**Q92. Why can't public registration (`/api/v1/auth/register`) join an existing organization?**  
Public self-registration always creates a brand-new `OrganizationRecord` and grants `ADMIN` strictly to that new isolated tenant. Additional users inside an org can only be provisioned by that org's `ADMIN` via `POST /api/v1/auth/users`.

**Q93. How are passwords and audit logs protected against credential leakage?**  
Passwords use `bcrypt` (`rounds=12`, minimum 8 characters), and `audit_service.py` applies recursive dictionary sanitization (`sanitize_audit_metadata`) replacing keys like `password`, `token`, `secret`, `api_key`, and `authorization` with `"[REDACTED]"`. `GET /api/v1/audit-logs` is strictly read-only and `ADMIN`-only.

**Q94. How did Phase 2 fix the critical false-positive bug in `/audit` (`audit/page.tsx`)?**  
Earlier code caught `/verify-audit` network errors and silently returned `{ verified: true }` in UI state—falsely passing broken checks. It was fixed to surface actual `TAMPER_DETECTED` or network failure banners loudly.

**Q95. Be completely honest: Is CYBERSEV-AI's PQC audit module real post-quantum cryptography (FIPS 204 ML-DSA-65)?**  
No—`backend/app/services/pqc_service.py` computes canonical **SHA-256 payload hashes + domain-separated SHA-512 integrity digests** (`hashlib.sha512(f"CYBERSEV-INTEGRITY-TAG:{report_hash}")`, no `hmac` secret key) and returns `is_post_quantum_signature: false`. Earlier comments/banners mentioning ML-DSA-65 were cleaned up so the UI and API honestly present it as a simulated FIPS 203/204 placeholder interface ready for future `liboqs` bindings.

---

## Section I — Project Implementation and Limitations (5 Questions: Q96–Q100)

**Q96. What parts of your deployment stack remain `NOT TESTED` today, and why?**  
Live Docker container execution and live PostgreSQL 16 runtime validation remain **`NOT TESTED`** locally because Docker Desktop/Engine is absent on this workstation and local `postgresql-x64-16` enforces password auth (`fe_sendauth: no password supplied`) with no stored credentials. We verified static Compose syntax, 23-table PostgreSQL DDL compilation, pooling, and authored `scripts/validate_postgresql.py` without falsely claiming live runs.

**Q97. What happens if someone restarts the backend after switching `.env` `JWT_SECRET_KEY`?**  
Tokens signed by an earlier ephemeral process secret immediately fail validation, requiring the browser user to re-authenticate cleanly once via `/login` against the persistent gitignored `.env` `JWT_SECRET_KEY`.

**Q98. What are the two main limitations of your SBOM & Report Scheduling modules?**  
1. `/scans` and `/sbom` ingest user-exported JSON files (`Trivy`, `Grype`, `CycloneDX`, `SPDX`) rather than executing scanner CLIs or external OSV APIs directly.  
2. `/reports/schedules` persists configurations and executes on-demand downloads cleanly in `fpdf2`/CSV/JSON, without automatic cron dispatch or external SMTP email servers.

**Q99. What is the single biggest limitation of your ML model itself?**  
Severe class scarcity on `LOW` severity (`~2%` of disclosures $\rightarrow$ `0.1010` recall on `exp3`), plus lexical dependence on advisory wording (`OOD` short phrases like `"Buffer overflow"` predicting `CRITICAL` unless qualified). This directly justifies coupling ML predictions with EPSS, KEV, CVSS (when available), and SSVC context.

**Q100. If given 4 more weeks after capstone defense, what engineering upgrades would you prioritize first?**  
1. Run `scripts/validate_postgresql.py` on an authenticated PostgreSQL 16 instance and execute full `docker-compose.prod.yml` TLS smoke tests.  
2. Add live OSV ecosystem querying during SBOM ingestion for non-CVE package advisories.  
3. Benchmark domain-adapted SecBERT against the text-only bigram LR (`0.5119` Test Macro-F1) on multi-year $t=0$ splits while retaining token attribution.  
4. Move in-memory `RATE_LIMIT_BACKEND` to Redis so Uvicorn scales horizontally across multiple workers.
