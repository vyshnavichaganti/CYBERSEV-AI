from typing import Dict, Any, Optional
from src.threat_intelligence.kev_client import KEVClient, CATALOG_PATH, get_kev_client


class KEVLookup:
    """
    CISA Known Exploited Vulnerabilities (KEV) Catalog Lookup Component.
    Provides temporal exploitation status without feeding into ML severity model.
    Seamlessly wraps the shared KEVClient while preserving backward compatibility.
    """

    def __init__(self, catalog_path: Optional[str] = None):
        self._use_shared = catalog_path is None
        if self._use_shared:
            self._owned_client: Optional[KEVClient] = None
            client = get_kev_client()
            self.catalog_path = client.catalog_path
        else:
            self._owned_client = KEVClient(catalog_path=catalog_path, auto_sync=False)
            client = self._owned_client
            self.catalog_path = catalog_path
        self.is_loaded = client.is_loaded
        self.kev_map = client._kev_map

    @property
    def _client(self) -> KEVClient:
        return get_kev_client() if self._use_shared else self._owned_client

    def lookup(self, cve_id: str) -> Dict[str, Any]:
        """Looks up CISA KEV status for a given CVE ID."""
        client = self._client
        res = client.lookup(cve_id)
        self.is_loaded = client.is_loaded
        self.kev_map = client._kev_map
        return res
