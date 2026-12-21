"""
CYBERSEV-AI Threat Intelligence Subsystem
Provides real-world integrations with FIRST EPSS, CISA KEV, NVD API 2.0, and CWE registries.
"""

from src.threat_intelligence.epss_client import (
    EPSSClient,
    get_epss_client,
    override_epss_client,
    reset_epss_client,
)
from src.threat_intelligence.kev_client import (
    KEVClient,
    get_kev_client,
    override_kev_client,
    reset_kev_client,
)
from src.threat_intelligence.nvd_client import (
    NVDClient,
    get_nvd_client,
    override_nvd_client,
    reset_nvd_client,
    reset_nvd_rate_limit_state,
)
from src.threat_intelligence.cwe_registry import CWERegistry


def reset_all_threat_intel_clients() -> None:
    """Closes and resets all shared threat intelligence client singletons and overrides."""
    reset_nvd_client()
    reset_epss_client()
    reset_kev_client()


__all__ = [
    "NVDClient",
    "EPSSClient",
    "KEVClient",
    "CWERegistry",
    "get_nvd_client",
    "get_epss_client",
    "get_kev_client",
    "override_nvd_client",
    "override_epss_client",
    "override_kev_client",
    "reset_nvd_client",
    "reset_epss_client",
    "reset_kev_client",
    "reset_nvd_rate_limit_state",
    "reset_all_threat_intel_clients",
]
