import logging
import json
import os
import time
from typing import Any, Dict, Optional

_LOG_LEVEL_NAME = os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO"
_LOG_LEVEL = getattr(logging, _LOG_LEVEL_NAME, logging.INFO)

logging.basicConfig(
    level=_LOG_LEVEL,
    format="%(asctime)s [%(levelname)s] %(name)s %(message)s",
)

logger = logging.getLogger("cybersev_api")

_SENSITIVE_LOG_KEYS = {
    "password",
    "password_hash",
    "token",
    "access_token",
    "secret",
    "jwt_secret_key",
    "api_key",
    "authorization",
    "cookie",
    "database_url",
}


def sanitize_log_dict(extra: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not extra:
        return {}
    cleaned: Dict[str, Any] = {}
    for k, v in extra.items():
        if str(k).lower() in _SENSITIVE_LOG_KEYS:
            cleaned[k] = "[REDACTED]"
        else:
            cleaned[k] = v
    return cleaned


def log_structured_request(
    request_id: str,
    endpoint: str,
    status_code: int,
    duration_ms: float,
    extra: Optional[dict] = None,
):
    payload: Dict[str, Any] = {
        "timestamp": time.time(),
        "request_id": request_id,
        "endpoint": endpoint,
        "status_code": status_code,
        "duration_ms": round(duration_ms, 2),
    }
    if extra:
        payload.update(sanitize_log_dict(extra))
    logger.info(json.dumps(payload))
