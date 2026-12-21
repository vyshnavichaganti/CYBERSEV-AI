import numpy as np
from collections import Counter
from typing import List, Dict, Tuple, Set

TARGET_MAP = {
    'LOW': 0,
    'MEDIUM': 1,
    'HIGH': 2,
    'CRITICAL': 3
}

REVERSE_TARGET_MAP = {v: k for k, v in TARGET_MAP.items()}

# Exact Forbidden Structural CVSS / Metadata Column Names
EXACT_FORBIDDEN_LEAKAGE_COLUMNS: Set[str] = {
    'base_score', 'cvss_base_score', 'cvss_score', 'cvss_severity', 'vector_string', 'vectorstring',
    'attack_vector', 'attack_complexity', 'privileges_required', 'user_interaction',
    'cvss_scope', 'confidentiality_impact', 'integrity_impact', 'availability_impact',
    'exploitability_subscore', 'impact_subscore', 'epss', 'epss_score', 'cisa_kev',
    'reference_count', 'reference_urls', 'modified_date', 'lastmodified'
}

def encode_target(severities: List[str]) -> np.ndarray:
    """Encodes ordinal string severity labels into integers 0..3."""
    encoded = []
    for sev in severities:
        sev_upper = str(sev).strip().upper()
        if sev_upper not in TARGET_MAP:
            raise ValueError(f"Invalid target severity label: '{sev}'. Expected one of {list(TARGET_MAP.keys())}")
        encoded.append(TARGET_MAP[sev_upper])
    return np.array(encoded, dtype=np.int64)

class FrequencyCategoricalEncoder:
    """
    Frequency / Top-N Categorical Encoder fitted STRICTLY on Training data.
    Maps rare categories (below top_n) to 'OTHER'.
    """
    def __init__(self, top_n: int = 50):
        self.top_n = top_n
        self.vocabulary_: Set[str] = set()
        self.is_fitted: bool = False

    def fit(self, categories: List[str]):
        counts = Counter([str(c).strip().lower() for c in categories if c])
        top_cats = [cat for cat, _ in counts.most_common(self.top_n)]
        self.vocabulary_ = set(top_cats)
        self.is_fitted = True
        return self

    def transform(self, categories: List[str]) -> List[str]:
        if not self.is_fitted:
            raise RuntimeError("Encoder must be fitted on Training set before transforming.")
        return [
            cat_str if cat_str in self.vocabulary_ else 'OTHER'
            for cat_str in (str(c).strip().lower() for c in categories)
        ]

def assert_zero_leakage(feature_names: List[str]):
    """
    Sanity check function enforcing that NO forbidden structural leakage column is present.
    """
    for fname in feature_names:
        fname_clean = fname.lower().strip()
        if fname_clean in EXACT_FORBIDDEN_LEAKAGE_COLUMNS:
            raise ValueError(f"CRITICAL TARGET LEAKAGE DETECTED: Column '{fname}' is an explicitly forbidden leakage feature!")
    return True
