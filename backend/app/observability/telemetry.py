import logging
import uuid
from typing import Dict, Any

logger = logging.getLogger("cybersev.telemetry")

def generate_request_id() -> str:
    """Generates a UUIDv4 request correlation identifier."""
    return str(uuid.uuid4())

def log_telemetry_event(event_type: str, request_id: str, payload: Dict[str, Any]):
    """
    Logs structured telemetry event with correlated request ID without exposing sensitive payloads or secrets.
    """
    safe_payload = {
        "event": event_type,
        "request_id": request_id,
        "data": {k: v for k, v in payload.items() if k not in ["description", "cvss_vector", "api_key", "token"]}
    }
    logger.info(f"TELEMETRY: {safe_payload}")
