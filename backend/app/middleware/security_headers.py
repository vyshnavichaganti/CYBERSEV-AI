from starlette.middleware.base import BaseHTTPMiddleware
from fastapi import Request
from backend.app.core.config import is_trusted_proxy_ip, settings


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), payment=()"

        path = request.url.path
        if not path.startswith("/docs") and not path.startswith("/redoc"):
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"

        if (
            "/auth/" in path
            or path.endswith("/audit")
            or "/audit-logs" in path
            or path.endswith("/download")
        ):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"

        peer_ip = request.client.host if request.client else None
        trust_forwarded = settings.TRUST_PROXY_HEADERS and is_trusted_proxy_ip(peer_ip)
        proto = request.headers.get("X-Forwarded-Proto", "").lower() if trust_forwarded else request.url.scheme
        if settings.ENABLE_HSTS or (settings.ENVIRONMENT == "production" and proto == "https"):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        return response
