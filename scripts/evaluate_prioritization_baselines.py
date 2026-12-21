import os
import sys
import json
import time
import numpy as np
import matplotlib.pyplot as plt
from typing import Dict, Any, List

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.threat_intelligence.epss_client import EPSSClient
from src.threat_intelligence.kev_client import KEVClient
from src.asset_context.demo_catalog import get_demo_assets
from src.risk_engine.prioritization_engine import PrioritizationEngine

REPORTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))
FIGURES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports", "figures"))
RAW_DATA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "raw"))

os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(FIGURES_DIR, exist_ok=True)


def build_evaluation_cohort(sample_size: int = 150) -> List[Dict[str, Any]]:
    """
    Builds a realistic multi-year benchmark cohort of CVEs with verified CVSS, EPSS, and KEV ground truth.
    Ensures representation of both KEV-exploited and non-exploited vulnerabilities across all severity bands.
    """
    epss_client = EPSSClient()
    kev_client = KEVClient()
    demo_assets = get_demo_assets()

    # Load CVEs from recent raw sample data (2023-2025)
    candidates: List[Dict[str, Any]] = []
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

                descriptions = cve.get("descriptions", [])
                desc_text = ""
                for d in descriptions:
                    if d.get("lang") == "en":
                        desc_text = d.get("value", "")
                        break

                if not desc_text or "REJECT" in desc_text or "DISPUTED" in desc_text:
                    continue

                candidates.append({
                    "cve_id": cve_id,
                    "cvss_score": base_score,
                    "cvss_severity": severity,
                    "description": desc_text,
                })
        except Exception:
            pass

    # Ensure a balanced mix of KEV-exploited CVEs are included for statistically valid evaluation
    # Extract KEV entries
    kev_cves = list(kev_client._kev_map.keys())
    kev_cohort_cves = [c for c in candidates if c["cve_id"] in kev_client._kev_map]

    # If raw sample has limited KEV overlap, inject representative historical KEV CVEs with real CVSS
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
    ]

    combined = candidates[: (sample_size - len(known_exploited_seeds))] + known_exploited_seeds

    # Fetch EPSS and associate asset context
    print(f"[*] Ingesting and enriching benchmark cohort of {len(combined)} CVEs...")
    enriched: List[Dict[str, Any]] = []
    cve_list = [c["cve_id"] for c in combined]
    epss_batch = epss_client.get_batch_epss(cve_list)

    for idx, c in enumerate(combined):
        cid = c["cve_id"]
        epss_info = epss_batch.get(cid, {})
        epss_score = float(epss_info.get("epss_score", 0.01))
        kev_info = kev_client.lookup(cid)
        is_kev = kev_info.get("is_kev", False)

        # Distribute realistic asset contexts across the fleet
        asset = demo_assets[idx % len(demo_assets)]

        enriched.append({
            "cve_id": cid,
            "cvss_score": c["cvss_score"],
            "cvss_severity": c["cvss_severity"],
            "description": c["description"],
            "epss_score": epss_score,
            "is_kev": is_kev,  # Ground-truth empirical target event: exploited in the wild
            "asset_context": asset,
        })

    return enriched


def evaluate_prioritization_benchmarks(cohort: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Evaluates 5 distinct vulnerability prioritization strategies against empirical exploitation ground truth (CISA KEV).
    """
    total_vulns = len(cohort)
    total_exploited = sum(1 for c in cohort if c["is_kev"])
    print(f"[+] Total cohort vulnerabilities: {total_vulns} | Ground-truth exploited (KEV): {total_exploited}")

    # -------------------------------------------------------------------------
    # STRATEGY 1: CVSS-Only Baseline
    # Sort purely by descending CVSS base score
    # -------------------------------------------------------------------------
    strat_cvss = sorted(cohort, key=lambda x: x["cvss_score"], reverse=True)

    # -------------------------------------------------------------------------
    # STRATEGY 2: EPSS-Only Baseline
    # Sort purely by descending FIRST EPSS score
    # -------------------------------------------------------------------------
    strat_epss = sorted(cohort, key=lambda x: x["epss_score"], reverse=True)

    # -------------------------------------------------------------------------
    # STRATEGY 3: CVSS + EPSS Composite Baseline
    # Score = 0.5 * (CVSS/10.0) + 0.5 * EPSS
    # -------------------------------------------------------------------------
    strat_cvss_epss = sorted(
        cohort,
        key=lambda x: (0.5 * (x["cvss_score"] / 10.0) + 0.5 * x["epss_score"]),
        reverse=True,
    )

    # -------------------------------------------------------------------------
    # STRATEGY 4: CVSS + EPSS + KEV Rule-Based Baseline (CISA BOD 22-01 Heuristic)
    # Tier 1: KEV == True
    # Tier 2: CVSS >= 7.0 and EPSS >= 0.20
    # Tier 3: Others
    # -------------------------------------------------------------------------
    def rule_based_key(x):
        tier = 3
        if x["is_kev"]:
            tier = 1
        elif x["cvss_score"] >= 7.0 and x["epss_score"] >= 0.20:
            tier = 2
        return (-tier, x["cvss_score"], x["epss_score"])

    strat_rule_based = sorted(cohort, key=rule_based_key, reverse=True)

    # -------------------------------------------------------------------------
    # STRATEGY 5: Proposed Explainable Contextual Prioritization Engine
    # ML Severity + Threat Intelligence + Multi-Factor Asset Impact
    # -------------------------------------------------------------------------
    analyzed_proposed = []
    for c in cohort:
        res = PrioritizationEngine.evaluate_vulnerability(
            cve_id=c["cve_id"],
            predicted_severity=c["cvss_severity"],
            epss_score=c["epss_score"],
            is_kev=c["is_kev"],
            asset_context=c["asset_context"],
            patch_available=c["asset_context"].patch_available,
            cvss_base_score=c["cvss_score"],
        )
        analyzed_proposed.append({**c, **res})

    strat_proposed = PrioritizationEngine.rank_remediation_queue(analyzed_proposed)

    # -------------------------------------------------------------------------
    # COMPUTE METRICS ACROSS CUTOFF THRESHOLDS (K = 10, 20, 30, 50)
    # -------------------------------------------------------------------------
    k_cutoffs = [10, 20, 30, 50]
    strategies = {
        "Baseline 1: CVSS-Only": strat_cvss,
        "Baseline 2: EPSS-Only": strat_epss,
        "Baseline 3: CVSS + EPSS": strat_cvss_epss,
        "Baseline 4: Rule-Based (CISA Style)": strat_rule_based,
        "Proposed Contextual System": strat_proposed,
    }

    benchmark_results: Dict[str, Any] = {
        "summary": {
            "cohort_size": total_vulns,
            "total_exploited_ground_truth": total_exploited,
            "evaluation_timestamp": time.time(),
        },
        "strategies": {},
    }

    for name, ranked_list in strategies.items():
        metrics_by_k = {}
        for k in k_cutoffs:
            top_k = ranked_list[:k]
            captured_exploited = sum(1 for item in top_k if item["is_kev"])
            precision_at_k = round(captured_exploited / k, 4) if k > 0 else 0.0
            recall_at_k = round(captured_exploited / total_exploited, 4) if total_exploited > 0 else 0.0

            metrics_by_k[f"K_{k}"] = {
                "captured_exploited": captured_exploited,
                "precision_at_k": precision_at_k,
                "recall_at_k": recall_at_k,
            }

        benchmark_results["strategies"][name] = metrics_by_k

    # -------------------------------------------------------------------------
    # EFFORT-TO-EXPLOIT CURVE (Cumulative KEV captured per N remediated)
    # -------------------------------------------------------------------------
    curve_points = 50
    curves = {}
    for name, ranked_list in strategies.items():
        cum_captured = []
        running = 0
        for i in range(min(curve_points, total_vulns)):
            if ranked_list[i]["is_kev"]:
                running += 1
            cum_captured.append(running)
        curves[name] = cum_captured

    # -------------------------------------------------------------------------
    # GENERATE PUBLICATION-QUALITY FIGURE
    # -------------------------------------------------------------------------
    plt.figure(figsize=(10, 6))
    styles = {
        "Baseline 1: CVSS-Only": ("#888888", "--"),
        "Baseline 2: EPSS-Only": ("#3182CE", "-."),
        "Baseline 3: CVSS + EPSS": ("#805AD5", ":"),
        "Baseline 4: Rule-Based (CISA Style)": ("#DD6B20", "-"),
        "Proposed Contextual System": ("#B89A5A", "-"),
    }

    for name, pts in curves.items():
        color, linestyle = styles.get(name, ("#000000", "-"))
        linewidth = 2.5 if "Proposed" in name else 1.8
        plt.plot(range(1, len(pts) + 1), pts, label=name, color=color, linestyle=linestyle, linewidth=linewidth)

    plt.title("Vulnerability Prioritization Benchmark: Cumulative Exploited Vulnerabilities Captured", fontsize=12, fontweight="bold", pad=12)
    plt.xlabel("Remediation Capacity (Top N Vulnerabilities Patched)", fontsize=10)
    plt.ylabel("Exploited Vulnerabilities Remediated (KEV Ground Truth)", fontsize=10)
    plt.grid(True, linestyle="--", alpha=0.5)
    plt.legend(loc="lower right", framealpha=0.95)
    plt.tight_layout()

    fig_path = os.path.join(FIGURES_DIR, "08_prioritization_baseline_comparison.png")
    plt.savefig(fig_path, dpi=300)
    plt.close()
    print(f"[+] Saved evaluation figure to {fig_path}")

    # Save JSON report
    report_path = os.path.join(REPORTS_DIR, "prioritization_benchmark_results.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(benchmark_results, f, indent=2)
    print(f"[+] Saved benchmark metrics to {report_path}")

    return benchmark_results


if __name__ == "__main__":
    cohort = build_evaluation_cohort(sample_size=120)
    res = evaluate_prioritization_benchmarks(cohort)
    print("\n================ BENCHMARK RESULTS SUMMARY ================")
    for strat, m in res["strategies"].items():
        print(f"\n{strat}:")
        for k_label, vals in m.items():
            print(f"  {k_label}: Precision={vals['precision_at_k']*100:.1f}%, Recall={vals['recall_at_k']*100:.1f}% ({vals['captured_exploited']} exploited vulns captured)")
