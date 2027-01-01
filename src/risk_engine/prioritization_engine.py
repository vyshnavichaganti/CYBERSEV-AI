import time
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field

from src.asset_context.asset_model import AssetContext, EnvironmentType
from src.risk_engine.risk_score import calculate_contextual_risk


class RemediationUrgency(str, Enum):
    IMMEDIATE = "Immediate"  # Out-of-band / 24-48h SLA
    URGENT = "Urgent"        # 7-day SLA
    HIGH = "High"            # 14-day SLA
    MEDIUM = "Medium"        # 30-day SLA
    PLANNED = "Planned"      # 90-day maintenance cycle


URGENCY_SLA_DAYS = {
    RemediationUrgency.IMMEDIATE: 2,
    RemediationUrgency.URGENT: 7,
    RemediationUrgency.HIGH: 14,
    RemediationUrgency.MEDIUM: 30,
    RemediationUrgency.PLANNED: 90,
}


def determine_remediation_urgency(
    risk_score: float,
    predicted_severity: str,
    epss_score: Optional[float],
    is_kev: bool,
    asset_context: Optional[AssetContext] = None,
    patch_available: bool = True,
) -> Dict[str, Any]:
    """
    Evaluates evidence-based remediation urgency and SLA timeline.
    
    Urgency Triggers:
    - Immediate: Confirmed CISA KEV exploitation on Internet-Facing / Production asset,
                 OR Risk Score >= 0.80 with active exploit signal (EPSS >= 0.50).
    - Urgent: High/Critical Risk on Production asset OR KEV listed on internal asset (Risk >= 0.65).
    - High: Moderate-to-High Risk (>= 0.45) with elevated EPSS (>= 0.10) or Staging environment.
    - Medium: Moderate Risk (>= 0.25) managed during standard 30-day patch cycle.
    - Planned: Low Risk (< 0.25) managed under standard routine maintenance.
    """
    sev_upper = str(predicted_severity).strip().upper()
    is_prod = asset_context.environment == EnvironmentType.PRODUCTION if asset_context else False
    is_exposed = asset_context.internet_facing if asset_context else False
    is_critical_asset = (asset_context.criticality >= 0.75) if asset_context else False
    epss_available = epss_score is not None

    is_active_threat = is_kev or (epss_available and epss_score >= 0.50)

    if (is_kev and (is_exposed or is_prod or is_critical_asset)) or (risk_score >= 0.80 and is_active_threat):
        urgency = RemediationUrgency.IMMEDIATE
        if is_kev:
            rationale = "Active exploitation documented in CISA KEV on mission-critical or internet-exposed asset. Out-of-band response required."
        else:
            epss_pct = f"{epss_score * 100:.1f}%" if epss_available and epss_score is not None else "elevated"
            rationale = (
                f"Critical contextual risk ({risk_score * 100:.0f}/100) with high empirical exploitation likelihood "
                f"(FIRST EPSS {epss_pct}; not listed in CISA KEV). Out-of-band response required."
            )
    elif (risk_score >= 0.60) or is_kev or (sev_upper == "CRITICAL" and is_prod):
        urgency = RemediationUrgency.URGENT
        if is_kev:
            rationale = "Active exploitation documented in CISA KEV on internal asset. Scheduled expedited remediation required."
        else:
            rationale = (
                "High contextual exposure on production or critical asset environment (not listed in CISA KEV). "
                "Scheduled expedited remediation required."
            )
    elif (risk_score >= 0.40) or (epss_available and epss_score >= 0.10) or (sev_upper in ["HIGH", "CRITICAL"]):
        urgency = RemediationUrgency.HIGH
        rationale = "Elevated technical severity or moderate exploitation likelihood. Address within standard sprint window."
    elif (risk_score >= 0.25) or (sev_upper == "MEDIUM"):
        urgency = RemediationUrgency.MEDIUM
        rationale = "Moderate risk without verified threat indicators. Address in routine 30-day maintenance patch cycle."
    else:
        urgency = RemediationUrgency.PLANNED
        rationale = "Low technical severity and minimal exposure. Retain under routine monitoring and quarterly review."

    sla = URGENCY_SLA_DAYS[urgency]
    target_date = datetime.fromtimestamp(time.time() + sla * 86400, timezone.utc).strftime("%Y-%m-%d")

    return {
        "urgency": urgency.value,
        "sla_days": sla,
        "max_remediation_window_days": sla,
        "target_remediation_date": target_date,
        "rationale": rationale,
        "is_active_threat": is_active_threat,
        "is_production_exposed": is_prod and is_exposed,
        "patch_available": patch_available,
    }


def generate_delayed_remediation_impact(
    cve_id: str,
    predicted_severity: str,
    epss_score: Optional[float],
    is_kev: bool,
    urgency: str,
    asset_context: Optional[AssetContext] = None,
    patch_available: bool = True,
) -> Dict[str, Any]:
    """
    Generates transparent impact analysis explaining the consequences of delaying remediation.
    
    Academic Safety Rule:
    Never states 'this vulnerability will definitely be exploited'.
    Uses precise risk terminology: 'higher exploitation likelihood', 'increased exposure window',
    'elevated potential impact'.
    """
    asset_name = asset_context.asset_name if asset_context else "Target Asset"
    is_exposed = asset_context.internet_facing if asset_context else False
    is_sensitive = asset_context.contains_sensitive_data if asset_context else False

    impact_points: List[str] = []

    if is_kev:
        impact_points.append(
            "Known exploitation evidence: Threat actors are actively weaponizing this flaw in the wild (CISA KEV catalog entry verified)."
        )
    elif epss_score is not None and epss_score >= 0.20:
        impact_points.append(
            f"Elevated empirical exploit probability: FIRST EPSS projects a {epss_score * 100:.1f}% likelihood of exploitation activity within 30 days."
        )
    elif epss_score is None:
        impact_points.append(
            "EPSS exploit prediction is currently unavailable; remediation impact is evaluated conservatively from technical severity and asset exposure."
        )

    if is_exposed:
        impact_points.append(
            "Perimeter exposure: Asset is directly reachable via the public Internet, removing network isolation barriers for remote adversaries."
        )

    if is_sensitive:
        impact_points.append(
            "Business consequence: Asset stores or processes confidential enterprise data, increasing risk of unauthorized exfiltration upon compromise."
        )

    if not patch_available:
        impact_points.append(
            "No vendor patch currently available: Delaying compensating controls leaves host completely unmitigated against exploitation attempts."
        )

    if not impact_points:
        impact_points.append(
            "Minimal immediate threat indicators observed; exposure remains bounded to standard operational lifecycle."
        )

    summary_statement = (
        f"Delaying remediation for {cve_id} on '{asset_name}' ({urgency} tier) extends the enterprise exposure window. "
        + (" ".join(impact_points))
    )

    compensating_control_required = not patch_available or (is_kev and is_exposed)

    return {
        "cve_id": cve_id,
        "urgency": urgency,
        "summary_statement": summary_statement,
        "impact_statement": summary_statement,
        "exposure_factors": impact_points,
        "compensating_control_required": compensating_control_required,
        "compensating_guidance": (
            "Deploy virtual patching WAF rule, restrict inbound firewall ports to internal VPN, or isolate host network segment."
            if compensating_control_required
            else "Standard vendor package update satisfies remediation policy."
        ),
    }


class PairwiseComparisonResult(dict):
    def __str__(self) -> str:
        return self.get("comparison_summary", "")

    def __repr__(self) -> str:
        return self.get("comparison_summary", "")


class PrioritizationEngine:
    """
    Enterprise Prioritization and Remediation Queue Engine.
    Combines ML Severity, Threat Intelligence (EPSS + KEV), and Multi-Factor Asset Context.
    """

    def __init__(self, policy_name: str = "DEFAULT_ENTERPRISE"):
        self.policy_name = policy_name

    def rank_queue(self, candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Evaluates and ranks a cohort of candidate vulnerability-asset pairs.
        """
        evaluated_items = []
        for c in candidates:
            asset = c.get("asset")
            eval_res = self.evaluate_vulnerability(
                cve_id=c["cve_id"],
                predicted_severity=c.get("predicted_severity", "MEDIUM"),
                epss_score=c.get("epss_score"),
                is_kev=c.get("is_kev", False),
                asset_context=asset,
                patch_available=c.get("patch_available", True),
                policy_name=self.policy_name,
                cvss_base_score=c.get("cvss_score")
            )
            eval_res["id"] = c.get("id", f"{c['cve_id']}::{getattr(asset, 'asset_id', 'unknown')}")
            eval_res["description"] = c.get("description", "")
            eval_res["asset"] = asset
            eval_res["cwe_id"] = c.get("cwe_id")
            eval_res["severity_source"] = c.get("severity_source")
            eval_res["ml_predicted_severity"] = c.get("ml_predicted_severity")
            eval_res["risk_score"] = eval_res["contextual_risk"]["risk_score"]
            eval_res["risk_band"] = eval_res["contextual_risk"]["risk_band"]
            eval_res["urgency_info"] = eval_res["urgency"]
            evaluated_items.append(eval_res)

        ranked = self.rank_remediation_queue(evaluated_items)
        for item in ranked:
            item["priority_rank"] = item.get("queue_rank", 1)
        return ranked

    @staticmethod
    def evaluate_vulnerability(
        cve_id: str,
        predicted_severity: str,
        epss_score: Optional[float],
        is_kev: bool,
        asset_context: Optional[AssetContext] = None,
        patch_available: bool = True,
        policy_name: str = "DEFAULT_ENTERPRISE",
        cvss_base_score: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Evaluates an individual vulnerability-asset pair."""
        # 1. Contextual Risk Calculation
        risk_info = calculate_contextual_risk(
            predicted_severity=predicted_severity,
            epss_score=epss_score,
            asset_criticality=asset_context.criticality if asset_context else 0.50,
            is_kev=is_kev,
            asset_context=asset_context,
            policy_name=policy_name,
        )

        risk_score = risk_info["risk_score"]

        # 2. Remediation Urgency Assessment
        urgency_info = determine_remediation_urgency(
            risk_score=risk_score,
            predicted_severity=predicted_severity,
            epss_score=epss_score,
            is_kev=is_kev,
            asset_context=asset_context,
            patch_available=patch_available,
        )

        # 3. Delayed Remediation Impact Analysis
        delayed_impact = generate_delayed_remediation_impact(
            cve_id=cve_id,
            predicted_severity=predicted_severity,
            epss_score=epss_score,
            is_kev=is_kev,
            urgency=urgency_info["urgency"],
            asset_context=asset_context,
            patch_available=patch_available,
        )

        # 4. Composite Priority Score for Ordering:
        urgency_rank_map = {
            RemediationUrgency.IMMEDIATE.value: 5,
            RemediationUrgency.URGENT.value: 4,
            RemediationUrgency.HIGH.value: 3,
            RemediationUrgency.MEDIUM.value: 2,
            RemediationUrgency.PLANNED.value: 1,
        }
        u_rank = urgency_rank_map.get(urgency_info["urgency"], 1)
        epss_priority_term = (epss_score * 25.0) if epss_score is not None else 0.0
        composite_priority_score = (u_rank * 100.0) + (risk_score * 50.0) + epss_priority_term + (25.0 if is_kev else 0.0)

        return {
            "cve_id": cve_id,
            "cvss_base_score": cvss_base_score,
            "predicted_severity": predicted_severity,
            "epss_score": round(epss_score, 5) if epss_score is not None else None,
            "epss_available": epss_score is not None,
            "is_kev": is_kev,
            "asset_context": asset_context.to_summary_dict() if asset_context else None,
            "contextual_risk": risk_info,
            "urgency": urgency_info,
            "delayed_impact": delayed_impact,
            "composite_priority_score": round(composite_priority_score, 2),
        }

    @staticmethod
    def rank_remediation_queue(
        items: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Ranks an entire queue of analyzed vulnerabilities.
        Sorts descending by composite priority score, assigns sequential rank and comparative explanations.
        """
        sorted_items = sorted(
            items,
            key=lambda x: (
                x.get("composite_priority_score", 0),
                x.get("contextual_risk", {}).get("risk_score", 0),
                x.get("epss_score") if x.get("epss_score") is not None else -1.0,
            ),
            reverse=True,
        )

        # Assign rank and comparative commentary
        for idx, item in enumerate(sorted_items):
            item["queue_rank"] = idx + 1
            if idx == 0:
                urg_str = item.get("urgency", {}).get("urgency", "Planned") if isinstance(item.get("urgency"), dict) else str(item.get("urgency", "Planned"))
                risk_val = item.get("contextual_risk", {}).get("risk_score", 0.0) if isinstance(item.get("contextual_risk"), dict) else 0.0
                kev_val = item.get("is_kev", False)
                item["rank_rationale"] = (
                    f"Highest remediation priority in backlog due to {urg_str} tier "
                    f"(Risk: {risk_val*100:.1f}/100, KEV: {kev_val})."
                )
            else:
                prev_item = sorted_items[idx - 1]
                prev_urg = prev_item.get("urgency", {}).get("urgency", "Planned") if isinstance(prev_item.get("urgency"), dict) else str(prev_item.get("urgency", "Planned"))
                curr_urg = item.get("urgency", {}).get("urgency", "Planned") if isinstance(item.get("urgency"), dict) else str(item.get("urgency", "Planned"))
                prev_risk = prev_item.get("contextual_risk", {}).get("risk_score", 0.0) if isinstance(prev_item.get("contextual_risk"), dict) else 0.0
                curr_risk = item.get("contextual_risk", {}).get("risk_score", 0.0) if isinstance(item.get("contextual_risk"), dict) else 0.0
                prev_cve = prev_item.get("cve_id", "CVE")
                item["rank_rationale"] = (
                    f"Ranked below #{prev_item.get('queue_rank', idx)} ({prev_cve}) because "
                    f"{prev_cve} has higher urgency ({prev_urg} vs {curr_urg}) "
                    f"or higher composite risk ({prev_risk*100:.1f} vs {curr_risk*100:.1f})."
                )

        return sorted_items

    @staticmethod
    def explain_pairwise_comparison(item_a: Dict[str, Any], item_b: Dict[str, Any]) -> Dict[str, Any]:
        """
        Explains clearly why Vulnerability A is prioritized above Vulnerability B.
        """
        score_a = item_a.get("composite_priority_score", 0)
        score_b = item_b.get("composite_priority_score", 0)
        cve_a = item_a.get("cve_id", "CVE-A")
        cve_b = item_b.get("cve_id", "CVE-B")

        if score_a >= score_b:
            high_item, low_item = item_a, item_b
            high_cve, low_cve = cve_a, cve_b
        else:
            high_item, low_item = item_b, item_a
            high_cve, low_cve = cve_b, cve_a

        reasons = []
        if high_item.get("is_kev") and not low_item.get("is_kev"):
            reasons.append(f"{high_cve} is actively weaponized in CISA KEV while {low_cve} has no confirmed in-the-wild exploitation")

        high_epss = high_item.get("epss_score")
        low_epss = low_item.get("epss_score")
        if high_epss is not None and low_epss is not None and high_epss > low_epss + 0.10:
            reasons.append(
                f"{high_cve} has significantly higher EPSS exploit probability ({high_epss*100:.1f}% vs {low_epss*100:.1f}%)"
            )

        asset_a = high_item.get("asset_context")
        asset_b = low_item.get("asset_context")
        if hasattr(asset_a, "to_dict"):
            asset_a = asset_a.to_dict()
        if hasattr(asset_b, "to_dict"):
            asset_b = asset_b.to_dict()
        if not isinstance(asset_a, dict):
            asset_a = {}
        if not isinstance(asset_b, dict):
            asset_b = {}

        if asset_a.get("internet_facing") and not asset_b.get("internet_facing"):
            reasons.append(f"{high_cve} resides on an internet-facing host while {low_cve} is isolated internally")

        if asset_a.get("criticality", 0) > asset_b.get("criticality", 0) + 0.20:
            reasons.append(
                f"{high_cve} affects a higher-criticality host ({asset_a.get('asset_name', 'Host A')})"
            )

        if not reasons:
            reasons.append(
                f"{high_cve} has higher composite contextual risk ({high_item.get('contextual_risk', {}).get('risk_score', 0)*100:.1f} vs {low_item.get('contextual_risk', {}).get('risk_score', 0)*100:.1f})"
            )

        summary = f"{high_cve} is prioritized above {low_cve} because: " + "; ".join(reasons) + "."
        return PairwiseComparisonResult({
            "higher_priority_cve": high_cve,
            "lower_priority_cve": low_cve,
            "comparison_summary": summary,
            "elevating_factors": reasons,
            "mitigating_factors": [
                f"{low_cve} has lower immediate threat indicators or resides in a more isolated network tier."
            ],
            "policy_rationale": "Enterprise risk policy elevates active in-the-wild weaponization and public internet exposure above static vulnerability severity."
        })
