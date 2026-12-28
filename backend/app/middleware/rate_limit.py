import ipaddress
import logging
import math
import threading
import time
from collections import defaultdict
from typing import Optional

from fastapi import HTTPException, status
from fastapi.requests import HTTPConnection
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app.core.auth import decode_access_token
from backend.app.core.config import is_trusted_proxy_ip, parse_trusted_proxy_networks, settings

logger = logging.getLogger("cybersev_rate_limit")


class _PayloadTooLargeError(Exception):
    def __init__(self, limit: int):
        self.limit = limit


def _parse_ip(raw: str) -> Optional[str]:
    text = (raw or "").strip()
    if not text:
        return None
    # Handle bracketed IPv6 or ip:port forms cleanly if encountered
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1 and "." in text:
        text = text.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _extract_host_without_port(raw_host: str) -> str:
    host = (raw_host or "").strip().lower()
    if not host:
        return ""
    if host.startswith("["):
        end_idx = host.find("]")
        return host[1:end_idx] if end_idx != -1 else host
    if host.count(":") == 1:
        return host.split(":", 1)[0]
    return host


_HEALTH_PROBE_PATHS = {"/health", "/ready", "/api/v1/health", "/api/v1/ready"}


def _is_private_or_loopback_probe_host(host_only: str) -> bool:
    """Allow internal loopback/RFC1918 health probes without loosening domain Host validation."""
    if not host_only:
        return False
    try:
        ip_obj = ipaddress.ip_address(host_only)
    except ValueError:
        return False
    return bool(ip_obj.is_loopback or ip_obj.is_private)


class TrustedHostValidationMiddleware:
    """
    ASGI Host header guard validating incoming `Host` against `settings.ALLOWED_HOSTS`.
    Prevents HTTP Host header injection / cache-poisoning attacks while permitting
    internal container/cloud loopback or RFC1918 IP probes on read-only health/ready paths.
    """

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        allowed = {h.strip().lower() for h in settings.ALLOWED_HOSTS if h and h.strip()}
        if "*" not in allowed:
            conn = HTTPConnection(scope)
            raw_host = conn.headers.get("host", "")
            host_only = _extract_host_without_port(raw_host)
            is_health_probe = (
                scope.get("type") == "http"
                and scope.get("method", "GET").upper() in ("GET", "HEAD")
                and scope.get("path", "") in _HEALTH_PROBE_PATHS
            )
            host_valid = bool(host_only and host_only in allowed) or (
                is_health_probe and _is_private_or_loopback_probe_host(host_only)
            )
            if not host_valid:
                resp = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "error": {
                            "code": "INVALID_HOST_HEADER",
                            "message": "Invalid Host header.",
                        }
                    },
                )
                await resp(scope, receive, send)
                return

        await self.app(scope, receive, send)


class RateLimitMiddleware:
    """
    Pure-ASGI sliding-window rate limiter, trusted-proxy client IP resolver, and
    streaming/Content-Length request body size guard.

    - Resolves X-Forwarded-For strictly right-to-left skipping only explicit
      `TRUSTED_PROXY_CIDRS` entries when `TRUST_PROXY_HEADERS=True` AND the TCP peer IP
      belongs to `TRUSTED_PROXY_CIDRS`.
    - Bounds BOTH declared Content-Length (rejecting negative/malformed/oversized) AND
      chunked/streaming request bodies via an ASGI `receive` byte counter.
    """

    MAX_TRACKED_IPS = 10000
    READ_CATEGORIES = {
        "assets",
        "audit",
        "audit-logs",
        "auth",
        "analytics",
        "cve",
        "decisions",
        "findings",
        "intelligence",
        "models",
        "notifications",
        "queue",
        "remediation",
        "reports",
        "risk",
        "scans",
        "sbom",
        "threat-intelligence",
    }

    def __init__(self, app: ASGIApp):
        self.app = app
        self.requests = defaultdict(list)
        self.auth_requests = defaultdict(list)
        self._lock = threading.Lock()
        if settings.RATE_LIMIT_BACKEND != "memory":
            logger.warning(
                "RATE_LIMIT_BACKEND='%s' requested; falling back to process-local memory store "
                "until external Redis store is configured.",
                settings.RATE_LIMIT_BACKEND,
            )

    def _resolve_client_key(self, conn: HTTPConnection) -> str:
        peer_raw = conn.client.host if conn.client else "127.0.0.1"
        peer_ip = _parse_ip(peer_raw) or "127.0.0.1"

        if not settings.TRUST_PROXY_HEADERS or not is_trusted_proxy_ip(peer_ip):
            return peer_ip

        try:
            trusted_nets = parse_trusted_proxy_networks(settings.TRUSTED_PROXY_CIDRS)
        except ValueError:
            return peer_ip

        forwarded_for = conn.headers.get("x-forwarded-for")
        if forwarded_for:
            # Walk right-to-left (closest proxy hop outward): ignore spoofed leftmost prefixes
            hops = [part.strip() for part in forwarded_for.split(",") if part.strip()]
            for hop in reversed(hops):
                hop_ip = _parse_ip(hop)
                if hop_ip is None:
                    # Malformed non-IP entry in chain: refuse spoofed value
                    return peer_ip
                ip_obj = ipaddress.ip_address(hop_ip)
                if any(ip_obj in net for net in trusted_nets):
                    continue
                return hop_ip
            # All XFF hops were trusted proxies
            return _parse_ip(hops[-1]) or peer_ip if hops else peer_ip

        real_ip = conn.headers.get("x-real-ip")
        if real_ip:
            parsed_real = _parse_ip(real_ip)
            if parsed_real:
                return parsed_real

        return peer_ip

    def _resolve_rate_limit_principal(self, conn: HTTPConnection, peer_key: str) -> str:
        authorization = conn.headers.get("authorization", "")
        scheme, separator, token = authorization.partition(" ")
        if not separator or scheme.lower() != "bearer" or not token.strip():
            return peer_key

        try:
            payload = decode_access_token(token.strip())
        except HTTPException:
            return peer_key

        user_id = payload.get("sub")
        org_id = payload.get("org_id")
        if not isinstance(user_id, str) or not user_id or not isinstance(org_id, str) or not org_id:
            return peer_key
        return f"user:{org_id}:{user_id}"

    def _read_category(self, path: str) -> str:
        segments = path.strip("/").split("/")
        if len(segments) >= 3 and segments[:2] == ["api", "v1"]:
            category = segments[2]
            if category in self.READ_CATEGORIES:
                return category
        return "other"

    def _check_bucket(
        self,
        bucket: defaultdict,
        key: str,
        max_requests: int,
        now: float,
        window_start: float,
    ) -> tuple[bool, int]:
        recent = [t for t in bucket[key] if t > window_start]
        if not recent and key in bucket:
            del bucket[key]
        if len(bucket) > self.MAX_TRACKED_IPS:
            stale_keys = [
                k for k, ts_list in bucket.items()
                if not ts_list or ts_list[-1] <= window_start
            ]
            for k in stale_keys:
                del bucket[k]

        if len(recent) >= max_requests:
            bucket[key] = recent
            retry_after = max(1, math.ceil(recent[0] + (now - window_start) - now))
            return False, retry_after

        recent.append(now)
        bucket[key] = recent
        return True, 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path.endswith("/health") or path.endswith("/ready"):
            await self.app(scope, receive, send)
            return

        conn = HTTPConnection(scope)
        content_type = conn.headers.get("content-type", "").lower()
        limit = (
            settings.MAX_REQUEST_BODY_BYTES
            if "multipart/form-data" in content_type
            else settings.MAX_JSON_BODY_BYTES
        )

        # 1. Validate declared Content-Length (reject negative, non-numeric, or oversized)
        content_length = conn.headers.get("content-length")
        if content_length is not None:
            try:
                size_bytes = int(content_length)
            except ValueError:
                resp = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "error": {
                            "code": "INVALID_CONTENT_LENGTH",
                            "message": "Invalid Content-Length header.",
                        }
                    },
                )
                await resp(scope, receive, send)
                return
            if size_bytes < 0:
                resp = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "error": {
                            "code": "INVALID_CONTENT_LENGTH",
                            "message": "Content-Length header cannot be negative.",
                        }
                    },
                )
                await resp(scope, receive, send)
                return
            if size_bytes > limit:
                resp = JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={
                        "error": {
                            "code": "PAYLOAD_TOO_LARGE",
                            "message": f"Request payload exceeds maximum allowed size ({limit} bytes).",
                        }
                    },
                )
                await resp(scope, receive, send)
                return

        # 2. Sliding-window rate limiting
        client_key = self._resolve_client_key(conn)
        principal_key = self._resolve_rate_limit_principal(conn, client_key)
        now = time.time()
        window_start = now - settings.RATE_LIMIT_WINDOW_SECONDS
        is_auth_route = path.endswith("/auth/login") or path.endswith("/auth/register")
        is_read_request = scope.get("method", "GET").upper() in ("GET", "HEAD", "OPTIONS")

        with self._lock:
            if is_auth_route:
                allowed_auth, retry_after = self._check_bucket(
                    self.auth_requests,
                    client_key,
                    settings.AUTH_RATE_LIMIT_REQUESTS,
                    now,
                    window_start,
                )
                if not allowed_auth:
                    resp = JSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        headers={"Retry-After": str(retry_after)},
                        content={
                            "error": {
                                "code": "AUTH_RATE_LIMIT_EXCEEDED",
                                "message": (
                                    f"Authentication rate limit exceeded. Maximum {settings.AUTH_RATE_LIMIT_REQUESTS} "
                                    f"attempts per {settings.RATE_LIMIT_WINDOW_SECONDS} seconds."
                                ),
                            }
                        },
                    )
                    await resp(scope, receive, send)
                    return

            if is_read_request:
                read_category = self._read_category(path)
                read_buckets = (
                    (
                        f"{principal_key}|read:all",
                        settings.READ_RATE_LIMIT_REQUESTS,
                        "Read request rate limit exceeded",
                    ),
                    (
                        f"{principal_key}|read:{read_category}",
                        settings.READ_CATEGORY_RATE_LIMIT_REQUESTS,
                        f"Read request rate limit exceeded for the {read_category} API category",
                    ),
                )
                for key, limit_count, message in read_buckets:
                    allowed, retry_after = self._check_bucket(
                        self.requests,
                        key,
                        limit_count,
                        now,
                        window_start,
                    )
                    if not allowed:
                        resp = JSONResponse(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            headers={"Retry-After": str(retry_after)},
                            content={
                                "error": {
                                    "code": "RATE_LIMIT_EXCEEDED",
                                    "message": (
                                        f"{message}. Maximum {limit_count} requests per "
                                        f"{settings.RATE_LIMIT_WINDOW_SECONDS} seconds. "
                                        f"Retry after {retry_after} seconds."
                                    ),
                                }
                            },
                        )
                        await resp(scope, receive, send)
                        return
            else:
                allowed_general, retry_after = self._check_bucket(
                    self.requests,
                    client_key,
                    settings.RATE_LIMIT_REQUESTS,
                    now,
                    window_start,
                )
                if not allowed_general:
                    resp = JSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        headers={"Retry-After": str(retry_after)},
                        content={
                            "error": {
                                "code": "RATE_LIMIT_EXCEEDED",
                                "message": (
                                    f"Mutation rate limit exceeded. Maximum {settings.RATE_LIMIT_REQUESTS} "
                                    f"requests per {settings.RATE_LIMIT_WINDOW_SECONDS} seconds. "
                                    f"Retry after {retry_after} seconds."
                                ),
                            }
                        },
                    )
                    await resp(scope, receive, send)
                    return

        # 3. Streaming body-size enforcement (blocks chunked / Transfer-Encoding bypasses)
        received_bytes = 0
        response_started = False

        async def _bounded_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"") or b""
                received_bytes += len(chunk)
                if received_bytes > limit:
                    raise _PayloadTooLargeError(limit)
            return message

        async def _tracking_send(message: Message) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _bounded_receive, _tracking_send)
        except _PayloadTooLargeError as exc:
            if response_started:
                raise
            resp = JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={
                    "error": {
                        "code": "PAYLOAD_TOO_LARGE",
                        "message": f"Streamed request payload exceeds maximum allowed size ({exc.limit} bytes).",
                    }
                },
            )
            await resp(scope, receive, send)
