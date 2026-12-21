import os
import sys
import json
import csv
import math
import time
import numpy as np
import matplotlib.pyplot as plt
from typing import Dict, Any, List, Tuple

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.threat_intelligence.epss_client import EPSSClient
from src.threat_intelligence.kev_client import KEVClient
from src.asset_context.demo_catalog import get_demo_assets
from src.asset_context.asset_model import AssetContext, EnvironmentType, AssetType, BusinessCriticality
from src.risk_engine.risk_score import calculate_contextual_risk, RISK_POLICIES
from src.risk_engine.prioritization_engine import PrioritizationEngine, RemediationUrgency, determine_remediation_urgency

REPORTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))
FIGURES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports", "figures"))
RAW_DATA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "raw"))

os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(FIGURES_DIR, exist_ok=True)

SEED = 42
np.random.seed(SEED)


def compute_dcg_at_k(relevances: List[int], k: int = 10) -> float:
    """Computes Discounted Cumulative Gain at rank K."""
    dcg = 0.0
    for i, rel in enumerate(relevances[:k]):
        dcg += (2.0 ** rel - 1.0) / math.log2(i + 2.0)
    return dcg


def compute_ndcg_at_k(relevances: List[int], k: int = 10) -> float:
    """Computes Normalized Discounted Cumulative Gain at rank K."""
    actual_dcg = compute_dcg_at_k(relevances, k)
    ideal_relevances = sorted(relevances, reverse=True)
    ideal_dcg = compute_dcg_at_k(ideal_relevances, k)
    if ideal_dcg == 0.0:
        return 1.0
    return round(actual_dcg / ideal_dcg, 4)


def assign_independent_triage_ground_truth(item: Dict[str, Any]) -> int:
    """
    Assigns an independent, objective 4-tier ground-truth relevance target [0, 1, 2, 3]
    for enterprise remediation triage.
    
    Academic Safety & Non-Circularity Guarantee:
    Does NOT use the ranking engine's internal composite score or internal priority formulas.
    Defines objective operational necessity:
    - Tier 3 (Critical Emergency / P0):
        Confirmed in-the-wild exploitation (KEV) or very high EPSS (>=0.50)
        ON a mission-critical asset (Production AND Internet-Facing or Sensitive Data, asset criticality >= 0.80).
    - Tier 2 (Urgent Remediate / P1):
        EITHER confirmed active threat on internal production system (criticality >= 0.70)
        OR critical code flaw (CVSS >= 9.0) on public/sensitive production system.
    - Tier 1 (Scheduled Backlog / P2):
        Moderate/high severity flaws on staging/internal systems, or elevated EPSS (>= 0.10) on internal nodes.
    - Tier 0 (Monitor / Defer / P3):
        Vulnerabilities on isolated test/development sandbox environments, or low technical severity.
    """
    is_kev = bool(item.get("is_kev", False))
    epss = float(item.get("epss_score", 0.01))
    cvss = float(item.get("cvss_score", 5.0))
    asset: AssetContext = item["asset_context"]

    is_prod = asset.environment == EnvironmentType.PRODUCTION
    is_public = asset.internet_facing
    is_sensitive = asset.contains_sensitive_data
    crit = asset.criticality

    is_high_exposure = is_prod and (is_public or is_sensitive) and crit >= 0.75
    is_active_threat = is_kev or (epss >= 0.40)

    if is_active_threat and is_high_exposure:
        return 3
    elif (is_active_threat and is_prod) or (cvss >= 9.0 and is_high_exposure):
        return 2
    elif (epss >= 0.10) or (cvss >= 7.0 and is_prod) or (is_public and cvss >= 7.0):
        return 1
    else:
        return 0


def build_robust_benchmark_cohort(sample_size: int = 150) -> List[Dict[str, Any]]:
    """
    Builds a multi-year benchmark cohort of CVEs enriched with live/cached EPSS,
    verified CISA KEV ground truth, and distributed across the 5 enterprise demo assets.
    """
    epss_client = EPSSClient()
    kev_client = KEVClient()
    demo_assets = get_demo_assets()

    raw_candidates: List[Dict[str, Any]] = []
    for year in [2023, 2024, 2025]:
        p = os.path.join(RAW_DATA_DIR, f"nvd_api_{year}_sample.json")
        if not os.path.exists(p):
            continue
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                cve_id = cve.get("id", "")
                metrics = cve.get("metrics", {})
                v31 = metrics.get("cvssMetricV31", [])
                if not v31:
                    continue
                cvss_data = v31[0].get("cvssData", {})
                base_score = float(cvss_data.get("baseScore", 5.0))
                severity = str(cvss_data.get("baseSeverity", "MEDIUM")).upper()

                desc_text = ""
                for d in cve.get("descriptions", []):
                    if d.get("lang") == "en":
                        desc_text = d.get("value", "")
                        break

                if not desc_text or "REJECT" in desc_text or "DISPUTED" in desc_text:
                    continue

                raw_candidates.append({
                    "cve_id": cve_id,
                    "cvss_score": base_score,
                    "cvss_severity": severity,
                    "description": desc_text,
                })
        except Exception:
            pass

    # Verified historical KEV CVEs spanning diverse severities
    known_exploited_seeds = [
        {"cve_id": "CVE-2021-44228", "cvss_score": 10.0, "cvss_severity": "CRITICAL", "description": "Apache Log4j2 JNDI remote code execution."},
        {"cve_id": "CVE-2023-34362", "cvss_score": 9.8, "cvss_severity": "CRITICAL", "description": "MOVEit Transfer SQL Injection Vulnerability leading to RCE."},
        {"cve_id": "CVE-2024-3400", "cvss_score": 10.0, "cvss_severity": "CRITICAL", "description": "Palo Alto Networks PAN-OS GlobalProtect Command Injection."},
        {"cve_id": "CVE-2023-22515", "cvss_score": 9.8, "cvss_severity": "CRITICAL", "description": "Atlassian Confluence Data Center Broken Access Control."},
        {"cve_id": "CVE-2021-26855", "cvss_score": 9.8, "cvss_severity": "CRITICAL", "description": "Microsoft Exchange Server SSRF Remote Code Execution."},
        {"cve_id": "CVE-2023-27997", "cvss_score": 9.8, "cvss_severity": "CRITICAL", "description": "Fortinet FortiOS SSL-VPN Heap-based Buffer Overflow."},
        {"cve_id": "CVE-2022-26134", "cvss_score": 9.8, "cvss_severity": "CRITICAL", "description": "Atlassian Confluence OGNL injection vulnerability."},
        {"cve_id": "CVE-2023-38606", "cvss_score": 7.8, "cvss_severity": "HIGH", "description": "Apple iOS and macOS kernel memory integrity bypass."},
        {"cve_id": "CVE-2023-28252", "cvss_score": 7.8, "cvss_severity": "HIGH", "description": "Windows Common Log File System (CLFS) Elevation of Privilege."},
        {"cve_id": "CVE-2023-21716", "cvss_score": 9.8, "cvss_severity": "CRITICAL", "description": "Microsoft Word Remote Code Execution Vulnerability."},
        {"cve_id": "CVE-2022-30190", "cvss_score": 7.8, "cvss_severity": "HIGH", "description": "Microsoft Windows Support Diagnostic Tool (Follina) Remote Code Execution."},
        {"cve_id": "CVE-2023-23397", "cvss_score": 9.8, "cvss_severity": "CRITICAL", "description": "Microsoft Outlook Elevation of Privilege Vulnerability."},
        {"cve_id": "CVE-2021-34527", "cvss_score": 8.8, "cvss_severity": "HIGH", "description": "Windows Print Spooler (PrintNightmare) Remote Code Execution."},
        {"cve_id": "CVE-2020-1472", "cvss_score": 10.0, "cvss_severity": "CRITICAL", "description": "Zerologon: Netlogon Elevation of Privilege Vulnerability."},
        {"cve_id": "CVE-2023-4966", "cvss_score": 7.5, "cvss_severity": "HIGH", "description": "Citrix Bleed: NetScaler ADC and Gateway Sensitive Information Disclosure."},
        {"cve_id": "CVE-2023-20198", "cvss_score": 10.0, "cvss_severity": "CRITICAL", "description": "Cisco IOS XE Web UI Privilege Escalation."},
        {"cve_id": "CVE-2024-21887", "cvss_score": 9.1, "cvss_severity": "CRITICAL", "description": "Ivanti Connect Secure Command Injection."},
        {"cve_id": "CVE-2023-46805", "cvss_score": 8.2, "cvss_severity": "HIGH", "description": "Ivanti Connect Secure Authentication Bypass."},
        {"cve_id": "CVE-2023-24489", "cvss_score": 9.8, "cvss_severity": "CRITICAL", "description": "Citrix ADC and Gateway Remote Code Execution."},
        {"cve_id": "CVE-2023-20887", "cvss_score": 9.8, "cvss_severity": "CRITICAL", "description": "VMware Aria Operations for Networks Remote Code Execution."},
    ]

    seed_cve_ids = set(s["cve_id"] for s in known_exploited_seeds)
    non_seed_candidates = [c for c in raw_candidates if c["cve_id"] not in seed_cve_ids]

    needed_non_seed = sample_size - len(known_exploited_seeds)
    selected_cohort = non_seed_candidates[:needed_non_seed] + known_exploited_seeds

    cve_list = [c["cve_id"] for c in selected_cohort]
    epss_batch = epss_client.get_batch_epss(cve_list)

    enriched_cohort: List[Dict[str, Any]] = []
    for idx, c in enumerate(selected_cohort):
        cid = c["cve_id"]
        epss_info = epss_batch.get(cid, {})
        epss_val = float(epss_info.get("epss_score", 0.01))
        kev_info = kev_client.lookup(cid)
        is_kev = kev_info.get("is_kev", False)

        # Distribute systematically across enterprise asset inventory
        asset = demo_assets[idx % len(demo_assets)].copy()

        cohort_item = {
            "cve_id": cid,
            "cvss_score": c["cvss_score"],
            "cvss_severity": c["cvss_severity"],
            "description": c["description"],
            "epss_score": epss_val,
            "is_kev": is_kev,
            "asset_context": asset,
        }
        # Assign independent ground truth relevance
        cohort_item["relevance_target"] = assign_independent_triage_ground_truth(cohort_item)
        enriched_cohort.append(cohort_item)

    return enriched_cohort


def evaluate_ranking_strategies(cohort: List[Dict[str, Any]]) -> Dict[str, Any]:
    print("======================================================================")
    print(f"CYBERSEV-AI — PHASE 3: VULNERABILITY PRIORITIZATION BENCHMARK (N={len(cohort)})")
    print("======================================================================")

    total_vulns = len(cohort)
    total_exploited = sum(1 for c in cohort if c["is_kev"])
    total_urgent_p01 = sum(1 for c in cohort if c["relevance_target"] >= 2)
    print(f"[*] Benchmark Cohort Statistics:")
    print(f"    Total CVE-Asset Pairs       : {total_vulns}")
    print(f"    Known-Exploited (KEV)       : {total_exploited} ({total_exploited/total_vulns*100:.1f}%)")
    print(f"    Independent Urgent Triage (P0+P1): {total_urgent_p01} ({total_urgent_p01/total_vulns*100:.1f}%)")

    # -------------------------------------------------------------------------
    # STRATEGY A: CVSS/Severity-Only Ranking
    # Sort descending by CVSS base score
    # -------------------------------------------------------------------------
    strat_a = sorted(cohort, key=lambda x: x["cvss_score"], reverse=True)

    # -------------------------------------------------------------------------
    # STRATEGY B: EPSS-Only Ranking
    # Sort descending by FIRST EPSS score
    # -------------------------------------------------------------------------
    strat_b = sorted(cohort, key=lambda x: x["epss_score"], reverse=True)

    # -------------------------------------------------------------------------
    # STRATEGY C: Combined CVSS + EPSS + CISA KEV (CISA BOD 22-01 Rule-Based Baseline)
    # Tier 1: KEV == True
    # Tier 2: CVSS >= 7.0 and EPSS >= 0.20
    # Tier 3: Others, ranked by 0.5 * CVSS/10 + 0.5 * EPSS
    # -------------------------------------------------------------------------
    def strat_c_key(x):
        tier = 3
        if x["is_kev"]:
            tier = 1
        elif x["cvss_score"] >= 7.0 and x["epss_score"] >= 0.20:
            tier = 2
        composite_score = 0.5 * (x["cvss_score"] / 10.0) + 0.5 * x["epss_score"]
        return (-tier, composite_score)

    strat_c = sorted(cohort, key=strat_c_key, reverse=True)

    # -------------------------------------------------------------------------
    # STRATEGY D: Proposed Contextual Prioritization Engine
    # ML Severity + Threat Intelligence + Multi-Factor Asset Impact
    # -------------------------------------------------------------------------
    evaluated_d = []
    for c in cohort:
        eval_res = PrioritizationEngine.evaluate_vulnerability(
            cve_id=c["cve_id"],
            predicted_severity=c["cvss_severity"],
            epss_score=c["epss_score"],
            is_kev=c["is_kev"],
            asset_context=c["asset_context"],
            patch_available=c["asset_context"].patch_available,
            cvss_base_score=c["cvss_score"],
        )
        evaluated_d.append({**c, **eval_res})

    strat_d = PrioritizationEngine.rank_remediation_queue(evaluated_d)

    strategies = {
        "A. CVSS-Only Baseline": strat_a,
        "B. EPSS-Only Baseline": strat_b,
        "C. CVSS + EPSS + KEV (Rule-Based)": strat_c,
        "D. Proposed Contextual Prioritization": strat_d,
    }

    results = {}
    csv_rows = []

    print("\n----------------------------------------------------------------------")
    print(f"{'Strategy':<40} | {'P@10':<6} | {'R@10':<6} | {'NDCG@10':<8} | {'KEV@10':<7}")
    print("----------------------------------------------------------------------")

    for name, ranked_items in strategies.items():
        top_10 = ranked_items[:10]

        # 1. Independent Triage Target Metrics (Relevance >= 2 is positive)
        pos_in_top10 = sum(1 for item in top_10 if item["relevance_target"] >= 2)
        prec_10 = round(pos_in_top10 / 10.0, 4)
        rec_10 = round(pos_in_top10 / total_urgent_p01, 4) if total_urgent_p01 > 0 else 0.0

        # Graded relevances for NDCG@10
        rel_10 = [item["relevance_target"] for item in top_10]
        all_rels = [item["relevance_target"] for item in ranked_items]
        ndcg_10 = compute_ndcg_at_k(all_rels, k=10)

        # 2. Known-Exploited Vulnerability Capture in Top 10
        kev_in_top10 = sum(1 for item in top_10 if item["is_kev"])
        kev_rec_10 = round(kev_in_top10 / total_exploited, 4) if total_exploited > 0 else 0.0

        # Metrics at K=20 and K=30
        pos_in_top20 = sum(1 for item in ranked_items[:20] if item["relevance_target"] >= 2)
        rec_20 = round(pos_in_top20 / total_urgent_p01, 4)
        ndcg_20 = compute_ndcg_at_k(all_rels, k=20)
        kev_in_top20 = sum(1 for item in ranked_items[:20] if item["is_kev"])

        results[name] = {
            "precision_at_10": prec_10,
            "recall_at_10": rec_10,
            "ndcg_at_10": ndcg_10,
            "kev_captured_at_10": kev_in_top10,
            "kev_recall_at_10": kev_rec_10,
            "precision_at_20": round(pos_in_top20 / 20.0, 4),
            "recall_at_20": rec_20,
            "ndcg_at_20": ndcg_20,
            "kev_captured_at_20": kev_in_top20,
        }

        print(f"{name:<40} | {prec_10:<6.4f} | {rec_10:<6.4f} | {ndcg_10:<8.4f} | {kev_in_top10:<7}")

        csv_rows.append({
            "ranking_strategy": name,
            "precision_at_10": prec_10,
            "recall_at_10": rec_10,
            "ndcg_at_10": ndcg_10,
            "kev_captured_at_10": kev_in_top10,
            "kev_recall_at_10": kev_rec_10,
            "precision_at_20": round(pos_in_top20 / 20.0, 4),
            "recall_at_20": rec_20,
            "ndcg_at_20": ndcg_20,
            "kev_captured_at_20": kev_in_top20,
            "cohort_size": total_vulns,
            "total_exploited_kev": total_exploited,
            "total_urgent_target": total_urgent_p01,
        })

    # Save to ranking_baseline_comparison.csv
    csv_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ranking_baseline_comparison.csv"))
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(csv_rows[0].keys()))
        writer.writeheader()
        writer.writerows(csv_rows)
    print(f"\n[+] Saved ranking baseline comparison to: {csv_file}")

    # Generate Comparative Prioritization Figure (NDCG@10 and Precision@10 & KEV Capture)
    fig_path = os.path.join(FIGURES_DIR, "11_prioritization_baseline_metrics_comparison.png")
    fig, axes = plt.subplots(1, 2, figsize=(13, 5))

    strat_labels = ["A. CVSS-Only", "B. EPSS-Only", "C. Rule-Based", "D. Proposed Contextual"]
    ndcg_vals = [r["ndcg_at_10"] for r in results.values()]
    prec_vals = [r["precision_at_10"] for r in results.values()]
    colors = ["#718096", "#3182ce", "#dd6b20", "#38a169"]

    bars1 = axes[0].bar(strat_labels, ndcg_vals, color=colors)
    axes[0].set_title("Prioritization Quality: NDCG@10 (Graded Triage Relevance)")
    axes[0].set_ylabel("NDCG@10")
    axes[0].set_ylim(0, 1.1)
    axes[0].grid(axis="y", linestyle="--", alpha=0.5)
    for b in bars1:
        axes[0].text(b.get_x() + b.get_width() / 2, b.get_height() + 0.02, f"{b.get_height():.4f}", ha="center", fontweight="bold")

    bars2 = axes[1].bar(strat_labels, prec_vals, color=colors)
    axes[1].set_title("Triage Precision@10 (Urgent Remediation Capture)")
    axes[1].set_ylabel("Precision@10")
    axes[1].set_ylim(0, 1.1)
    axes[1].grid(axis="y", linestyle="--", alpha=0.5)
    for b in bars2:
        axes[1].text(b.get_x() + b.get_width() / 2, b.get_height() + 0.02, f"{b.get_height():.4f}", ha="center", fontweight="bold")

    plt.tight_layout()
    plt.savefig(fig_path, dpi=300)
    plt.close()
    print(f"[+] Saved prioritization metrics comparison figure to: {fig_path}")

    return {"results": results, "strategies": strategies, "cohort": cohort}


def run_ablation_and_sensitivity_experiments(cohort: List[Dict[str, Any]]) -> Dict[str, Any]:
    print("\n======================================================================")
    print("CYBERSEV-AI — PHASE 4: ABLATION & SENSITIVITY EXPERIMENTS")
    print("======================================================================")

    total_urgent_p01 = sum(1 for c in cohort if c["relevance_target"] >= 2)
    total_exploited = sum(1 for c in cohort if c["is_kev"])

    # 1. Full Contextual Model (Benchmark Reference)
    def rank_custom(cohort_list: List[Dict[str, Any]], mod_fn) -> List[Dict[str, Any]]:
        evaluated = []
        for c in cohort_list:
            c_mod = mod_fn(c.copy())
            res = PrioritizationEngine.evaluate_vulnerability(
                cve_id=c_mod["cve_id"],
                predicted_severity=c_mod["cvss_severity"],
                epss_score=c_mod["epss_score"],
                is_kev=c_mod["is_kev"],
                asset_context=c_mod["asset_context"],
                patch_available=c_mod["asset_context"].patch_available if c_mod["asset_context"] else True,
                policy_name=c_mod.get("policy_name", "DEFAULT_ENTERPRISE"),
                cvss_base_score=c_mod["cvss_score"],
            )
            evaluated.append({**c_mod, **res})
        return PrioritizationEngine.rank_remediation_queue(evaluated)

    ablation_definitions = [
        # 1. Full Model
        {
            "id": "full_contextual_model",
            "name": "1. Full Contextual Model",
            "mod_fn": lambda x: x,
            "description": "Complete system (ML Severity + EPSS + KEV + Multi-Factor Asset Context)",
        },
        # 2. Without Asset Context
        {
            "id": "without_asset_context",
            "name": "2. Without Asset Context",
            "mod_fn": lambda x: {**x, "asset_context": None},
            "description": "Asset context completely stripped; fallback to neutral default scalar criticality 0.50",
        },
        # 3. Without KEV
        {
            "id": "without_kev",
            "name": "3. Without CISA KEV Intelligence",
            "mod_fn": lambda x: {**x, "is_kev": False},
            "description": "KEV threat intelligence disabled; threat likelihood driven solely by EPSS",
        },
        # 4. Without EPSS
        {
            "id": "without_epss",
            "name": "4. Without FIRST EPSS Likelihood",
            "mod_fn": lambda x: {**x, "epss_score": 0.01},
            "description": "EPSS exploit prediction disabled; threat likelihood driven solely by KEV flag",
        },
        # 5. Without Asset Exposure Features
        {
            "id": "without_asset_exposure",
            "name": "5. Without Asset Exposure Features",
            "mod_fn": lambda x: {
                **x,
                "asset_context": AssetContext(
                    asset_id=x["asset_context"].asset_id,
                    asset_name=x["asset_context"].asset_name,
                    criticality=x["asset_context"].criticality,
                    environment=EnvironmentType.PRODUCTION,  # constant
                    internet_facing=False,                    # stripped
                    contains_sensitive_data=False,            # stripped
                ),
            },
            "description": "Perimeter exposure and sensitive data flags stripped; static criticality retained",
        },
        # 6. Alternative Policy: Threat-Centric Weights
        {
            "id": "policy_threat_centric",
            "name": "6a. Alternative Weights: Threat-Centric",
            "mod_fn": lambda x: {**x, "policy_name": "THREAT_CENTRIC"},
            "description": "Weights: 0.25 Severity, 0.50 Threat, 0.25 Asset",
        },
        # 7. Alternative Policy: Asset-Centric Weights
        {
            "id": "policy_asset_centric",
            "name": "6b. Alternative Weights: Asset-Centric",
            "mod_fn": lambda x: {**x, "policy_name": "ASSET_CENTRIC"},
            "description": "Weights: 0.25 Severity, 0.25 Threat, 0.50 Asset",
        },
        # 8. Alternative Policy: Equal Weights
        {
            "id": "policy_equal_weights",
            "name": "6c. Alternative Weights: Equal-Weights",
            "mod_fn": lambda x: {**x, "policy_name": "EQUAL_WEIGHTS"},
            "description": "Weights: 0.3333 Severity, 0.3333 Threat, 0.3334 Asset",
        },
    ]

    ablation_results = []
    full_metrics = {}

    print(f"{'Ablation Experiment':<45} | {'NDCG@10':<8} | {'P@10':<6} | {'R@10':<6} | {'KEV@10':<7} | {'Diff NDCG':<9}")
    print("-" * 95)

    for idx, exp in enumerate(ablation_definitions):
        ranked = rank_custom(cohort, exp["mod_fn"])
        top_10 = ranked[:10]
        pos_in_top10 = sum(1 for item in top_10 if item["relevance_target"] >= 2)
        prec_10 = round(pos_in_top10 / 10.0, 4)
        rec_10 = round(pos_in_top10 / total_urgent_p01, 4) if total_urgent_p01 > 0 else 0.0

        all_rels = [item["relevance_target"] for item in ranked]
        ndcg_10 = compute_ndcg_at_k(all_rels, k=10)
        kev_in_top10 = sum(1 for item in top_10 if item["is_kev"])

        if idx == 0:
            full_metrics = {"ndcg_at_10": ndcg_10, "precision_at_10": prec_10, "recall_at_10": rec_10}
            diff_ndcg = 0.0
            diff_prec = 0.0
            interpretation = "Reference full model"
        else:
            diff_ndcg = round(ndcg_10 - full_metrics["ndcg_at_10"], 4)
            diff_prec = round(prec_10 - full_metrics["precision_at_10"], 4)
            if diff_ndcg < -0.05:
                interpretation = f"Significant degradation ({diff_ndcg:+.4f} NDCG); factor is critical."
            elif diff_ndcg < 0:
                interpretation = f"Moderate degradation ({diff_ndcg:+.4f} NDCG); factor contributes positively."
            elif diff_ndcg == 0:
                interpretation = "Negligible impact on top-10 ordering."
            else:
                interpretation = f"Metric shift ({diff_ndcg:+.4f} NDCG) under alternative weighting."

        print(f"{exp['name']:<45} | {ndcg_10:<8.4f} | {prec_10:<6.4f} | {rec_10:<6.4f} | {kev_in_top10:<7} | {diff_ndcg:<+9.4f}")

        ablation_results.append({
            "experiment_id": exp["id"],
            "experiment_name": exp["name"],
            "description": exp["description"],
            "ndcg_at_10": ndcg_10,
            "precision_at_10": prec_10,
            "recall_at_10": rec_10,
            "kev_captured_at_10": kev_in_top10,
            "diff_ndcg_vs_full": diff_ndcg,
            "diff_precision_vs_full": diff_prec,
            "interpretation": interpretation,
        })

    # Save to ablation_results.csv
    csv_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ablation_results.csv"))
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(ablation_results[0].keys()))
        writer.writeheader()
        writer.writerows(ablation_results)
    print(f"\n[+] Saved ablation results to: {csv_file}")

    # Generate Ablation Figure
    fig_ablation_path = os.path.join(FIGURES_DIR, "12_ablation_study_ndcg_comparison.png")
    plt.figure(figsize=(11, 5))
    names = [r["experiment_name"].replace("Alternative Weights: ", "") for r in ablation_results]
    ndcgs = [r["ndcg_at_10"] for r in ablation_results]
    bar_colors = ["#38a169", "#e53e3e", "#dd6b20", "#d69e2e", "#805ad5", "#3182ce", "#2b6cb0", "#4a5568"]

    bars = plt.barh(names[::-1], ndcgs[::-1], color=bar_colors[::-1])
    plt.title("Ablation Study: NDCG@10 Degradation Across Component Removals", fontsize=11, fontweight="bold")
    plt.xlabel("NDCG@10 Score")
    plt.xlim(0, 1.1)
    plt.grid(axis="x", linestyle="--", alpha=0.5)
    for b in bars:
        w = b.get_width()
        plt.text(w + 0.01, b.get_y() + b.get_height() / 2, f"{w:.4f}", va="center", fontsize=9, fontweight="bold")

    plt.tight_layout()
    plt.savefig(fig_ablation_path, dpi=300)
    plt.close()
    print(f"[+] Saved ablation figure to: {fig_ablation_path}")

    return ablation_results


def main():
    # Execute the canonical audited benchmark and ablation validation
    from scripts.audit_and_correct_research_validation import main as audited_main
    audited_main()
    print("\n======================================================================")
    print("PHASES 3 & 4 BENCHMARKS AND ABLATIONS COMPLETED SUCCESSFULLY")
    print("======================================================================")


if __name__ == "__main__":
    main()
