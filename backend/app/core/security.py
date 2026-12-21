from typing import Dict, Any, Set
from backend.app.core.exceptions import CyberSevAPIException

FORBIDDEN_CVSS_INPUT_KEYS: Set[str] = {
    'base_score', 'cvss_score', 'cvss_severity', 'vector_string', 'vectorstring',
    'attack_vector', 'attack_complexity', 'privileges_required', 'user_interaction',
    'scope', 'cvss_scope', 'confidentiality_impact', 'integrity_impact', 'availability_impact',
    'exploitability_subscore', 'impact_subscore', 'epss', 'cisa_kev'
}

def validate_no_forbidden_ml_inputs(input_dict: Dict[str, Any]):
    """
    Sanitizes API input parameters to enforce strict t=0 ML feature isolation.
    Rejects forbidden CVSS base metrics, EPSS, or KEV flags supplied in ML feature input space.
    """
    for key in input_dict.keys():
        key_clean = key.lower().strip()
        if key_clean in FORBIDDEN_CVSS_INPUT_KEYS:
            raise CyberSevAPIException(
                message=f"SECURITY LEAKAGE REJECTION: Input parameter '{key}' is a forbidden ML feature!",
                status_code=400,
                error_code="FORBIDDEN_INPUT"
            )
    return True


