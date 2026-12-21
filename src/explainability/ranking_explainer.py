from typing import Dict, Any, List, Optional


class PrioritizationExplainer:
    """
    Second Layer Explainability: Explains Prioritization & Contextual Risk Decisions.
    Decomposes the final triage ranking into human-auditable factor contributions.
    Distinct from the ML Model Explainer (which explains token text attributions).
    """

    @staticmethod
    def explain_prioritization(prioritized_item: Dict[str, Any]) -> Dict[str, Any]:
        """
        Decomposes why a vulnerability received its specific priority, risk score, and urgency tier.
        """
        cve_id = prioritized_item.get("cve_id", "CVE-UNKNOWN")
        urgency = prioritized_item.get("urgency", {}).get("urgency", "Planned")
        risk_score = prioritized_item.get("contextual_risk", {}).get("risk_score", 0.0)
        risk_band = prioritized_item.get("contextual_risk", {}).get("risk_band", "LOW")
        sev = prioritized_item.get("predicted_severity", "LOW")
        epss = prioritized_item.get("epss_score")
        is_kev = prioritized_item.get("is_kev", False)
        asset_info = prioritized_item.get("asset_context") or {}

        positive_factors: List[Dict[str, Any]] = []
        mitigating_factors: List[Dict[str, Any]] = []

        # 1. Technical Severity Factor
        if sev in ["CRITICAL", "HIGH"]:
            positive_factors.append({
                "factor": f"Technical Severity ({sev})",
                "impact": "High code flaw severity identified by ML inference from disclosure advisory.",
                "weight_effect": "+Elevates baseline impact",
            })
        else:
            mitigating_factors.append({
                "factor": f"Technical Severity ({sev})",
                "impact": "Flaw has moderate or bounded technical exploitation impact.",
                "weight_effect": "-Lowers baseline impact",
            })

        # 2. Threat Intelligence Factors
        if is_kev:
            positive_factors.append({
                "factor": "Active CISA KEV Exploitation",
                "impact": "Vulnerability is documented by CISA as actively weaponized in real cyber attacks.",
                "weight_effect": "+Forces escalation to top tier",
            })
        else:
            mitigating_factors.append({
                "factor": "No Known KEV Exploitation",
                "impact": "Vulnerability is not listed in active CISA Known Exploited Vulnerabilities catalog.",
                "weight_effect": "-Reduces likelihood pressure",
            })

        if epss is None:
            mitigating_factors.append({
                "factor": "FIRST EPSS Score Unavailable",
                "impact": "Empirical EPSS probability is not currently published or unavailable; threat weighting excluded EPSS without substitution.",
                "weight_effect": "Neutral (EPSS excluded; weights renormalized)",
            })
        elif epss >= 0.50:
            positive_factors.append({
                "factor": f"High FIRST EPSS Score ({epss*100:.1f}%)",
                "impact": "Empirical model predicts very high probability of in-the-wild exploitation activity.",
                "weight_effect": "+Elevates threat likelihood",
            })
        elif epss >= 0.10:
            positive_factors.append({
                "factor": f"Moderate FIRST EPSS Score ({epss*100:.1f}%)",
                "impact": "Elevated exploit probability relative to global CVE median (~0.05%).",
                "weight_effect": "+Moderate likelihood pressure",
            })
        else:
            mitigating_factors.append({
                "factor": f"Minimal FIRST EPSS Score ({epss*100:.1f}%)",
                "impact": "Empirical exploitation probability is below the 10th percentile.",
                "weight_effect": "-Low exploitation probability",
            })

        # 3. Environmental Asset Exposure Factors
        if asset_info.get("internet_facing"):
            positive_factors.append({
                "factor": "Perimeter Internet-Facing Exposure",
                "impact": f"Target host '{asset_info.get('asset_name', 'Host')}' is directly reachable from public networks.",
                "weight_effect": "+Removes network isolation boundary",
            })
        else:
            mitigating_factors.append({
                "factor": "Internal Network Isolation",
                "impact": "Host is behind internal firewall boundaries; requires lateral movement to reach.",
                "weight_effect": "-Reduces attack surface",
            })

        if asset_info.get("contains_sensitive_data"):
            positive_factors.append({
                "factor": "Sensitive Data Stored on Host",
                "impact": "Asset contains PII, financial, or proprietary business data, magnifying breach severity.",
                "weight_effect": "+Increases business risk",
            })
        else:
            mitigating_factors.append({
                "factor": "No Sensitive Data Stored",
                "impact": "Host does not process confidential PII or financial assets, limiting data exfiltration impact.",
                "weight_effect": "-Lowers business impact",
            })

        env = asset_info.get("environment", "Production")
        if env == "Production":
            positive_factors.append({
                "factor": "Production Environment",
                "impact": "Compromise affects live customer-facing business operations.",
                "weight_effect": "+Maximum environment multiplier",
            })
        else:
            mitigating_factors.append({
                "factor": f"Non-Production Tier ({env})",
                "impact": f"Asset is isolated in {env} tier with no direct operational revenue dependency.",
                "weight_effect": "-Reduces operational consequence",
            })

        # Plain language summary
        if positive_factors:
            primary_driver = positive_factors[0]["factor"]
            secondary_driver = positive_factors[1]["factor"] if len(positive_factors) > 1 else "asset context"
            driver_clause = f"Triage decision driven primarily by {primary_driver} and {secondary_driver}."
        else:
            mitigating_driver = mitigating_factors[0]["factor"] if mitigating_factors else "low baseline exposure"
            driver_clause = f"Triage decision mitigated primarily by {mitigating_driver}."

        summary = (
            f"Assigned to {urgency.upper()} tier with Contextual Risk {risk_score*100:.1f}/100 ({risk_band}). "
            f"{driver_clause}"
        )

        return {
            "cve_id": cve_id,
            "assigned_urgency": urgency,
            "risk_score_100": round(risk_score * 100, 1),
            "risk_band": risk_band,
            "plain_language_summary": summary,
            "escalating_factors": positive_factors,
            "mitigating_factors": mitigating_factors,
        }

    def explain_priority(
        self,
        risk_score: float,
        predicted_severity: str,
        epss_score: Optional[float],
        is_kev: bool,
        asset_context: Any = None,
        rank: Any = None,
        total_items: Any = None
    ) -> Dict[str, Any]:
        """Convenience method accepting decomposed parameters."""
        asset_dict = {}
        if hasattr(asset_context, "to_dict"):
            asset_dict = asset_context.to_dict()
        elif isinstance(asset_context, dict):
            asset_dict = asset_context

        item = {
            "cve_id": asset_dict.get("cve_id", "CVE-TARGET"),
            "urgency": {"urgency": "Immediate" if (is_kev or risk_score >= 0.8) else "High"},
            "contextual_risk": {"risk_score": risk_score, "risk_band": "CRITICAL" if risk_score >= 0.75 else "HIGH"},
            "predicted_severity": predicted_severity,
            "epss_score": epss_score,
            "is_kev": is_kev,
            "asset_context": asset_dict
        }
        res = self.explain_prioritization(item)
        if rank is not None:
            res["rank"] = rank
            res["total_items"] = total_items
        return res
