from typing import Dict, Any, Optional
from src.asset_context.asset_model import AssetContext

SEVERITY_WEIGHT_MAP = {
    "LOW": 0.25,
    "MEDIUM": 0.50,
    "HIGH": 0.75,
    "CRITICAL": 1.00,
}

RISK_POLICIES = {
    "DEFAULT_ENTERPRISE": {
        "description": "Established enterprise baseline weighting technical severity (0.40), exploitation likelihood (0.35), and asset context (0.25).",
        "w_severity": 0.40,
        "w_threat": 0.35,
        "w_asset": 0.25,
    },
    "THREAT_CENTRIC": {
        "description": "Exploit-priority policy emphasizing verified threat signals and active in-the-wild exploitation activity.",
        "w_severity": 0.25,
        "w_threat": 0.50,
        "w_asset": 0.25,
    },
    "ASSET_CENTRIC": {
        "description": "Mission-critical defense weighting business impact, sensitive data, and internal crown jewel protection highest.",
        "w_severity": 0.25,
        "w_threat": 0.25,
        "w_asset": 0.50,
    },
    "EQUAL_WEIGHTS": {
        "description": "Equal-weight triage model treating technical severity, threat signals, and asset context uniformly.",
        "w_severity": 0.3333,
        "w_threat": 0.3333,
        "w_asset": 0.3334,
    },
}


def calculate_contextual_risk(
    predicted_severity: str,
    epss_score: Optional[float] = None,
    asset_criticality: float = 0.50,
    is_kev: bool = False,
    asset_context: Optional[AssetContext] = None,
    policy_name: str = "DEFAULT_ENTERPRISE",
) -> Dict[str, Any]:
    """
    Dedicated Contextual Risk Calculation Engine.
    
    Explicitly separates:
    - Technical Severity (S): Intrinsic code flaw severity from ML prediction in [0.25, 1.0].
    - Threat Likelihood (T): Empirical exploitability from EPSS in [0.0, 1.0] and/or confirmed KEV.
    - Asset Impact (A): Multi-factor asset exposure, data sensitivity, and criticality in [0.0, 1.0].
    
    When `epss_score` is None (missing/unavailable), no fake probability is substituted:
    if KEV is confirmed, KEV drives active threat likelihood (1.0); otherwise weights are
    explicitly renormalized over observed Technical Severity and Asset Impact.
    """
    sev_clean = str(predicted_severity).strip().upper()
    if sev_clean not in SEVERITY_WEIGHT_MAP:
        raise ValueError(
            f"Invalid severity label '{predicted_severity}'. Expected one of {list(SEVERITY_WEIGHT_MAP.keys())}"
        )

    sev_score = SEVERITY_WEIGHT_MAP[sev_clean]

    # Asset Impact: Uses multi-factor AssetContext if provided, else falls back to normalized scalar
    if asset_context is not None:
        asset_impact = asset_context.calculate_asset_impact_factor()
    else:
        asset_impact = max(0.0, min(1.0, float(asset_criticality)))

    # Resolve policy weights
    policy = RISK_POLICIES.get(policy_name, RISK_POLICIES["DEFAULT_ENTERPRISE"])
    w_sev = policy["w_severity"]
    w_threat = policy["w_threat"]
    w_asset = policy["w_asset"]

    epss_available = epss_score is not None
    missing_signals = []
    if epss_available:
        epss_clean: Optional[float] = max(0.0, min(1.0, float(epss_score)))
        threat_likelihood: Optional[float] = max(0.0, min(1.0, epss_clean + (0.15 if is_kev else 0.0)))
        threat_input = threat_likelihood if is_kev else epss_clean
        eff_w_sev, eff_w_threat, eff_w_asset = w_sev, w_threat, w_asset
        raw_risk = (eff_w_sev * sev_score) + (eff_w_threat * threat_input) + (eff_w_asset * asset_impact)
        epss_handling = "KEV_BOOSTED_EPSS" if is_kev else "DIRECT_EPSS"
    else:
        epss_clean = None
        missing_signals = ["EPSS"]
        if is_kev:
            threat_likelihood = 1.0
            eff_w_sev, eff_w_threat, eff_w_asset = w_sev, w_threat, w_asset
            raw_risk = (eff_w_sev * sev_score) + (eff_w_threat * threat_likelihood) + (eff_w_asset * asset_impact)
            epss_handling = "KEV_CONFIRMED_NO_EPSS"
        else:
            threat_likelihood = None
            obs_total = w_sev + w_asset
            if obs_total > 0:
                eff_w_sev = round(w_sev / obs_total, 6)
                eff_w_asset = round(w_asset / obs_total, 6)
            else:
                eff_w_sev = 0.5
                eff_w_asset = 0.5
            eff_w_threat = 0.0
            raw_risk = (eff_w_sev * sev_score) + (eff_w_asset * asset_impact)
            epss_handling = "EXCLUDED_UNAVAILABLE_RENORMALIZED"

    risk_score = round(max(0.0, min(1.0, float(raw_risk))), 4)

    # Standardized risk band thresholds across backend and UI
    if risk_score < 0.25:
        risk_band = "LOW"
    elif risk_score < 0.50:
        risk_band = "MODERATE"
    elif risk_score < 0.75:
        risk_band = "HIGH"
    else:
        risk_band = "CRITICAL"

    return {
        # Legacy-compatible keys (nullable exploitation_component when EPSS unavailable)
        "severity_component": round(sev_score, 2),
        "exploitation_component": round(epss_clean, 4) if epss_clean is not None else None,
        "asset_component": round(asset_impact, 2),
        "risk_score": risk_score,
        "risk_band": risk_band,
        # Extended transparent metadata
        "epss_available": epss_available,
        "epss_handling": epss_handling,
        "missing_signals": missing_signals,
        "threat_likelihood": round(threat_likelihood, 4) if threat_likelihood is not None else None,
        "is_kev_boosted": is_kev,
        "policy_used": policy_name,
        "policy_weights": {
            "w_severity": w_sev,
            "w_threat": w_threat,
            "w_asset": w_asset,
            "severity": w_sev,
            "threat": w_threat,
            "exploitation": w_threat,
            "asset": w_asset,
        },
        "effective_weights": {
            "w_severity": eff_w_sev,
            "w_threat": eff_w_threat,
            "w_asset": eff_w_asset,
        },
        "description": "Contextual risk score representing estimated organizational exposure under the selected policy.",
    }
