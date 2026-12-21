import time
import uuid
from starlette.middleware.base import BaseHTTPMiddleware
from fastapi import Request
from backend.app.core.logging import log_structured_request

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start_time = time.time()
        
        # Get or generate request ID
        request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
        request.state.request_id = request_id
        
        response = await call_next(request)
        
        duration_ms = (time.time() - start_time) * 1000
        response.headers["X-Request-ID"] = request_id
        
        log_structured_request(
            request_id=request_id,
            endpoint=request.url.path,
            status_code=response.status_code,
            duration_ms=duration_ms
        )
        
        route_obj = request.scope.get("route")
        metric_endpoint = getattr(route_obj, "path", None) or "UNMATCHED_ROUTE"

        from backend.app.observability.metrics import metrics_collector
        metrics_collector.record_request(
            endpoint=metric_endpoint,
            status_code=response.status_code,
            duration_ms=duration_ms
        )
        
        return response

