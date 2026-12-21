import pytest
import os
import sys
import numpy as np
from typing import Dict, Any

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.asset_context.asset_model import AssetContext, EnvironmentType
from src.asset_context.demo_catalog import get_demo_assets
from src.risk_engine.risk_score import calculate_contextual_risk
from src.risk_engine.prioritization_engine import PrioritizationEngine, RemediationUrgency
from src.threat_intelligence.epss_client import EPSSClient
from src.threat_intelligence.kev_client import KEVClient
from scripts.run_prioritization_and_ablation_benchmarks import (
    compute_ndcg_at_k,
    compute_dcg_at_k,
    assign_independent_triage_ground_truth,
    build_robust_benchmark_cohort,
)


class TestResearchValidationSuite:
    """Automated QA and research validation test suite for CYBERSEV-AI capstone."""

    def test_01_ndcg_at_k_calculation(self):
        """Validates that compute_ndcg_at_k handles ideal, degraded, and zero cases accurately."""
        # Perfect ordering
        ideal_order = [3, 3, 2, 2, 1, 1, 0, 0, 0, 0]
        assert compute_ndcg_at_k(ideal_order, k=10) == 1.0

        # Sub-optimal ordering
        subopt_order = [0, 0, 1, 1, 2, 2, 3, 3, 0, 0]
        ndcg_subopt = compute_ndcg_at_k(subopt_order, k=10)
        assert 0.0 < ndcg_subopt < 1.0

        # Empty/zero relevance
        all_zeros = [0] * 10
        assert compute_ndcg_at_k(all_zeros, k=10) == 1.0

    def test_02_independent_triage_ground_truth_non_circularity(self):
        """Verifies that ground truth relevance target evaluates environmental asset risk objectively."""
        demo_assets = get_demo_assets()
        prod_dmz = [a for a in demo_assets if a.asset_id == "ASSET-PROD-DMZ-01"][0]
        dev_sandbox = [a for a in demo_assets if a.asset_id == "ASSET-DEV-TEST-01"][0]

        # Case A: Actively exploited vulnerability on mission-critical public server -> Critical Tier 3
        vuln_prod = {
            "cve_id": "CVE-2024-3400",
            "cvss_score": 10.0,
            "epss_score": 0.85,
            "is_kev": True,
            "asset_context": prod_dmz,
        }
        rel_prod = assign_independent_triage_ground_truth(vuln_prod)
        assert rel_prod == 3

        # Case B: The exact same actively exploited vulnerability on an isolated dev sandbox machine -> Tier 0 or 1
        vuln_dev = {
            "cve_id": "CVE-2024-3400",
            "cvss_score": 10.0,
            "epss_score": 0.85,
            "is_kev": True,
            "asset_context": dev_sandbox,
        }
        rel_dev = assign_independent_triage_ground_truth(vuln_dev)
        assert rel_dev < rel_prod
        assert rel_dev <= 1

    def test_03_prioritization_engine_resolves_ties_deterministically(self):
        """Ensures that identical composite priority scores are sorted deterministically using secondary keys."""
        items = [
            {
                "cve_id": "CVE-LOW-RISK",
                "composite_priority_score": 250.0,
                "contextual_risk": {"risk_score": 0.40, "risk_band": "MODERATE"},
                "epss_score": 0.05,
                "is_kev": False,
                "urgency": {"urgency": "High"},
            },
            {
                "cve_id": "CVE-HIGH-RISK",
                "composite_priority_score": 250.0,
                "contextual_risk": {"risk_score": 0.70, "risk_band": "HIGH"},
                "epss_score": 0.05,
                "is_kev": False,
                "urgency": {"urgency": "High"},
            },
        ]
        ranked = PrioritizationEngine.rank_remediation_queue(items)
        assert ranked[0]["cve_id"] == "CVE-HIGH-RISK"
        assert ranked[1]["cve_id"] == "CVE-LOW-RISK"

    def test_04_simulated_demo_assets_are_explicitly_labeled(self):
        """Verifies that all enterprise demo assets are flagged as simulated records."""
        assets = get_demo_assets()
        assert len(assets) >= 5
        for a in assets:
            assert a.is_simulated_demo_data is True
            assert "is_simulated_demo_data" in a.to_dict()
            assert a.to_dict()["is_simulated_demo_data"] is True

    def test_05_missing_epss_degrades_gracefully(self):
        """Ensures EPSS client returns honest null scores for missing/invalid entries without exceptions."""
        client = EPSSClient()
        fallback = client.get_epss("NOT-A-CVE-STRING")
        assert fallback["epss_score"] is None
        assert fallback["epss_available"] is False
        assert fallback["availability_status"] == "INVALID_INPUT"

        not_found = client.get_epss("CVE-9999-99999")
        assert not_found["epss_score"] is None
        assert not_found["epss_available"] is False
        assert not_found["availability_status"] in ["NOT_FOUND", "UNAVAILABLE"]

    def test_06_contextual_risk_score_bounds(self):
        """Verifies that contextual risk is bounded strictly in [0.0, 1.0] across policies."""
        for policy in ["DEFAULT_ENTERPRISE", "THREAT_CENTRIC", "ASSET_CENTRIC", "EQUAL_WEIGHTS"]:
            res = calculate_contextual_risk(
                predicted_severity="CRITICAL",
                epss_score=0.95,
                is_kev=True,
                asset_criticality=0.90,
                policy_name=policy,
            )
            assert 0.0 <= res["risk_score"] <= 1.0
            assert res["risk_band"] in ["LOW", "MODERATE", "HIGH", "CRITICAL"]
