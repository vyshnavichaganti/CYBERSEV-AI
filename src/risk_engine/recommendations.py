from typing import Dict, Any, List, Optional
from src.threat_intelligence.cwe_registry import CWERegistry


class RecommendationEngine:
    """
    Evidence-based Security Remediation and Compensating Controls Engine.
    Generates actionable, context-aware remediation guidance based on verified threat intelligence,
    asset environment, and exposure parameters.
    """

    @staticmethod
    def generate_recommendations(
        cve_id: str,
        predicted_severity: str = "MEDIUM",
        epss_score: Optional[float] = None,
        is_kev: bool = False,
        urgency: str = "High",
        cwe_id: Optional[str] = None,
        asset_info: Optional[Dict[str, Any]] = None,
        asset_context: Optional[Any] = None,
        patch_available: bool = True,
        due_date: Optional[str] = None,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Synthesizes technical evidence into prioritized security actions.
        """
        if asset_context is not None:
            if hasattr(asset_context, "to_dict"):
                asset_info = asset_context.to_dict()
            elif isinstance(asset_context, dict):
                asset_info = asset_context

        asset_name = asset_info.get("asset_name", "Target Host") if asset_info else "Target Host"
        is_exposed = asset_info.get("internet_facing", False) if asset_info else False
        software = product or (asset_info.get("affected_software", "software component") if asset_info else "software component")

        # 1. Primary Remediation Action
        if patch_available:
            if urgency in ["Immediate", "Urgent"]:
                primary_action = (
                    f"Deploy authorized vendor patch/version upgrade for {software} out-of-band. "
                    f"Validate in staging immediately and promote to '{asset_name}'."
                )
            else:
                primary_action = (
                    f"Schedule vendor software update for {software} within standard maintenance cycle. "
                    f"Verify release notes and backward compatibility."
                )
        else:
            primary_action = (
                f"NO VENDOR PATCH CURRENTLY AVAILABLE: Implement compensating controls and isolate '{asset_name}' "
                f"to mitigate zero-day exploitation exposure until official vendor fix is released."
            )

        # 2. Defensive Compensating Controls
        compensating_controls: List[str] = []
        if is_exposed:
            compensating_controls.append(
                "Perimeter Restriction: Restrict external inbound ingress via firewall ACLs or allowlist IP ranges."
            )
            compensating_controls.append(
                "WAF Virtual Patching: Deploy signature-based Web Application Firewall (WAF) rule blocking exploit payloads."
            )

        if is_kev:
            compensating_controls.append(
                "Threat Hunting: Query SIEM/EDR telemetry for indicators of compromise (IOCs) associated with this CVE."
            )
            compensating_controls.append(
                "Credential Hygiene: Rotate administrative API tokens and service credentials associated with the affected asset."
            )

        # 3. CWE-Specific Technical Guidance
        cwe_info = CWERegistry.get(cwe_id) if cwe_id else None
        cwe_guidance = None
        if cwe_info:
            cwe_guidance = {
                "cwe_id": cwe_info["cwe_id"],
                "cwe_name": cwe_info["name"],
                "category": cwe_info["category"],
                "technical_mitigations": cwe_info.get("mitigations", []),
            }
        elif predicted_severity in ["CRITICAL", "HIGH"]:
            compensating_controls.append(
                "Host Hardening: Enforce process isolation, disable unnecessary sub-services, and restrict shell execution rights."
            )

        if not compensating_controls:
            compensating_controls.append(
                "Standard Host Defense: Maintain endpoint monitoring and verify standard OS firewall policies."
            )

        # 4. Verification and Telemetry Monitoring
        monitoring_guidance = (
            f"Configure SOC alerts for anomalous execution patterns from {software} on '{asset_name}'. "
            f"Monitor application error rates and unexpected outbound network traffic."
        )

        # 5. SLA Due Date Timeline
        sla_statement = (
            f"Remediation policy SLA: Must be resolved within statutory deadline"
            + (f" (CISA Mandated Due Date: {due_date})." if due_date and is_kev else ".")
        )

        action_dict = {
            "title": primary_action,
            "description": primary_action,
            "status": "PATCH_AVAILABLE" if patch_available else "NO_PATCH_AVAILABLE",
        }

        return {
            "cve_id": cve_id,
            "primary_action": action_dict,
            "primary_action_text": primary_action,
            "compensating_controls": compensating_controls,
            "cwe_specific_mitigation": cwe_guidance,
            "monitoring_guidance": monitoring_guidance,
            "sla_statement": sla_statement,
            "patch_status": "PATCH_AVAILABLE" if patch_available else "NO_PATCH_AVAILABLE",
            "threat_alert_level": "EMERGENCY" if (is_kev and is_exposed) else ("ELEVATED" if is_kev or (epss_score is not None and epss_score > 0.20) else "STANDARD"),
        }
