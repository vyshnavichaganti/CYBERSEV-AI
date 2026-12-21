from typing import Dict, Any, Optional

def determine_ssvc_priority(
    risk_score: float,
    predicted_severity: str,
    epss_score: Optional[float],
    is_kev: bool,
    asset_criticality: float
) -> Dict[str, Any]:
    """
    CYBERSEV-AI Operational SSVC-Inspired Prioritization Layer.
    Maps risk, exploitation signals (KEV/EPSS), and asset criticality to operational actions:
    - ACT     : Immediate remediation required (Active exploitation on mission-critical assets).
    - ATTEND  : Scheduled remediation within standard SLA window.
    - TRACK*  : Close monitoring required (High asset value or elevated threat vector).
    - TRACK   : Routine security maintenance tracking.
    """
    sev_upper = str(predicted_severity).strip().upper()
    epss_available = epss_score is not None

    is_active_threat = is_kev or (epss_available and epss_score >= 0.50)
    is_high_value_asset = (asset_criticality >= 0.70)
    
    if (is_kev and is_high_value_asset) or (risk_score >= 0.75) or (sev_upper == 'CRITICAL' and is_active_threat):
        priority = 'ACT'
        rationale = "Active exploitation or critical risk on mission-critical asset requiring immediate action."
    elif (risk_score >= 0.50) or (sev_upper in ['HIGH', 'CRITICAL']) or is_active_threat:
        priority = 'ATTEND'
        rationale = "High severity or active exploitation requiring scheduled remediation within SLA window."
    elif is_high_value_asset or (epss_available and epss_score >= 0.10):
        priority = 'TRACK*'
        rationale = "Elevated asset criticality or moderate exploitation likelihood requiring close monitoring."
    else:
        priority = 'TRACK'
        rationale = (
            "Standard vulnerability tracking (EPSS score unavailable; evaluated from severity, KEV, and asset context)."
            if not epss_available
            else "Standard vulnerability tracking under routine maintenance."
        )
        
    return {
        'priority': priority,
        'framework': 'CYBERSEV-AI operational SSVC-inspired prioritization layer',
        'rationale': rationale,
        'active_exploitation_flag': is_active_threat,
        'critical_asset_flag': is_high_value_asset,
        'epss_available': epss_available,
    }
