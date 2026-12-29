"""Tenant-scoped artifact storage service supporting private Supabase Storage and local disk."""

import logging
import os
import re
import shutil
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx
from fastapi import HTTPException

from backend.app.core.config import settings

logger = logging.getLogger("cybersev_object_storage")

SUPABASE_URI_SCHEME = "supabase://"
DEFAULT_SUPABASE_BUCKET = "cybersev-artifacts"
_VALID_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$")
_VALID_CATEGORIES = {"scans", "sbom", "evidence", "reports"}
_TRANSIENT_HTTP_STATUSES = {429, 500, 502, 503, 504}


class StorageError(Exception):
    """Base storage failure carrying safe HTTP status and credential-free detail."""

    status_code: int = 502

    def __init__(self, message: str, *, status_code: int = 502):
        super().__init__(message)
        self.status_code = status_code


class StorageObjectNotFoundError(StorageError):
    """Raised when an expected artifact object does not exist or fails tenant ownership check."""

    def __init__(self, message: str = "Artifact not found in storage."):
        super().__init__(message, status_code=404)


class StorageConflictError(StorageError):
    """Raised when attempting an exclusive write to an existing object key."""

    def __init__(self, message: str = "Target upload identifier already exists."):
        super().__init__(message, status_code=409)


class StorageConfigurationError(StorageError):
    """Raised when Supabase Storage is selected without valid backend configuration."""

    def __init__(self, message: str = "Object storage is misconfigured."):
        super().__init__(message, status_code=503)


def is_supabase_storage_uri(stored_ref: Optional[str]) -> bool:
    return bool(stored_ref and isinstance(stored_ref, str) and stored_ref.startswith(SUPABASE_URI_SCHEME))


def sanitize_org_segment(org_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "_", (org_id or "").strip()) or "org"


def _validate_object_name(object_name: str) -> str:
    cleaned = (object_name or "").strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Invalid artifact filename.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise HTTPException(status_code=400, detail="Invalid artifact filename control characters.")
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned:
        raise HTTPException(status_code=400, detail="Invalid artifact path components.")
    return cleaned


def validate_bucket_name(bucket: str) -> str:
    cleaned = (bucket or "").strip()
    if not _VALID_BUCKET_RE.match(cleaned):
        raise StorageConfigurationError("Invalid SUPABASE_STORAGE_BUCKET name.")
    return cleaned


def build_object_key(org_id: str, category: str, filename: str) -> str:
    cat_clean = (category or "").strip().lower()
    if cat_clean not in _VALID_CATEGORIES:
        raise ValueError(f"Unsupported storage category '{category}'.")
    safe_org = sanitize_org_segment(org_id)
    safe_name = _validate_object_name(filename)
    key = f"{safe_org}/{cat_clean}/{safe_name}"
    if len(key) > 450:
        raise ValueError("Resolved storage object key exceeds maximum length.")
    return key


def parse_supabase_storage_uri(stored_ref: str) -> Tuple[str, str]:
    if not is_supabase_storage_uri(stored_ref):
        raise StorageObjectNotFoundError("Invalid Supabase storage reference.")
    remainder = stored_ref[len(SUPABASE_URI_SCHEME) :]
    if "/" not in remainder:
        raise StorageObjectNotFoundError("Malformed Supabase storage reference.")
    bucket, key = remainder.split("/", 1)
    if not bucket or not key or ".." in key.split("/") or key.startswith("/"):
        raise StorageObjectNotFoundError("Malformed Supabase storage object key.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in remainder):
        raise StorageObjectNotFoundError("Invalid characters in storage reference.")
    return validate_bucket_name(bucket), key


def _encode_object_path(object_key: str) -> str:
    return "/".join(quote(part, safe="-_.~") for part in object_key.split("/") if part)


def _key_matches_org(object_key: str, expected_org_id: str) -> bool:
    safe_org = sanitize_org_segment(expected_org_id)
    return object_key.startswith(f"{safe_org}/")


class ObjectStorageService:
    """
    Unified tenant-scoped binary storage backed by a private Supabase Storage bucket
    when configured (`SUPABASE_URL` + `SUPABASE_SERVICE_ROLE_KEY`) or local filesystem
    during local development and isolated test runs.
    """

    def __init__(self, *, max_retries: int = 2, backoff_base_seconds: float = 0.25):
        self._lock = threading.Lock()
        self._http_client: Optional[httpx.Client] = None
        self._max_retries = max_retries
        self._backoff_base_seconds = backoff_base_seconds

    def _resolve_config(self) -> Dict[str, Any]:
        backend_pref = (
            os.getenv("STORAGE_BACKEND", settings.STORAGE_BACKEND).strip().lower() or "auto"
        )
        sb_url = (os.getenv("SUPABASE_URL", settings.SUPABASE_URL) or "").strip().rstrip("/")
        sb_key = (
            os.getenv("SUPABASE_SERVICE_ROLE_KEY", settings.SUPABASE_SERVICE_ROLE_KEY) or ""
        ).strip()
        bucket = (
            os.getenv("SUPABASE_STORAGE_BUCKET", settings.SUPABASE_STORAGE_BUCKET).strip()
            or DEFAULT_SUPABASE_BUCKET
        )
        timeout = float(
            os.getenv(
                "SUPABASE_STORAGE_TIMEOUT_SECONDS",
                str(settings.SUPABASE_STORAGE_TIMEOUT_SECONDS),
            )
        )
        return {
            "backend_pref": backend_pref,
            "supabase_url": sb_url,
            "service_role_key": sb_key,
            "bucket": bucket,
            "timeout": timeout,
        }

    def active_backend(self) -> str:
        cfg = self._resolve_config()
        pref = cfg["backend_pref"]
        if pref == "local":
            return "local"
        if pref == "supabase":
            if not cfg["supabase_url"] or not cfg["service_role_key"]:
                raise StorageConfigurationError(
                    "Supabase Storage requested but SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY is missing."
                )
            return "supabase"
        if pref == "auto":
            if cfg["supabase_url"] and cfg["service_role_key"]:
                return "supabase"
            return "local"
        raise StorageConfigurationError(f"Unsupported STORAGE_BACKEND '{pref}'.")

    def _require_supabase_config(self) -> Dict[str, Any]:
        cfg = self._resolve_config()
        if not cfg["supabase_url"] or not cfg["service_role_key"]:
            raise StorageConfigurationError(
                "Supabase Storage is not configured in backend environment variables."
            )
        if not (
            cfg["supabase_url"].startswith("https://")
            or cfg["supabase_url"].startswith("http://")
        ):
            raise StorageConfigurationError("Invalid SUPABASE_URL format.")
        cfg["bucket"] = validate_bucket_name(cfg["bucket"])
        return cfg

    def _get_client(self, timeout: float) -> httpx.Client:
        with self._lock:
            if self._http_client is None or self._http_client.is_closed:
                self._http_client = httpx.Client(timeout=timeout)
            return self._http_client

    def close(self) -> None:
        with self._lock:
            if self._http_client is not None and not self._http_client.is_closed:
                self._http_client.close()
            self._http_client = None

    def _supabase_headers(self, service_key: str, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = {
            "Authorization": f"Bearer {service_key}",
            "apikey": service_key,
        }
        if extra:
            headers.update(extra)
        return headers

    def _request_supabase(
        self,
        method: str,
        path: str,
        *,
        cfg: Dict[str, Any],
        content: Optional[bytes] = None,
        json_body: Any = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> httpx.Response:
        url = f"{cfg['supabase_url']}{path}"
        headers = self._supabase_headers(cfg["service_role_key"], extra_headers)
        client = self._get_client(cfg["timeout"])
        last_exc_name = "RequestError"

        for attempt in range(self._max_retries + 1):
            try:
                resp = client.request(
                    method,
                    url,
                    headers=headers,
                    content=content,
                    json=json_body,
                    timeout=cfg["timeout"],
                )
                if resp.status_code in _TRANSIENT_HTTP_STATUSES and attempt < self._max_retries:
                    time.sleep(min(self._backoff_base_seconds * (2 ** attempt), 2.0))
                    continue
                return resp
            except httpx.HTTPError as exc:
                last_exc_name = type(exc).__name__
                if attempt < self._max_retries:
                    time.sleep(min(self._backoff_base_seconds * (2 ** attempt), 2.0))
                    continue
                logger.error("Supabase Storage %s %s failed: %s", method, path, last_exc_name)
                raise StorageError(
                    f"Supabase Storage communication failed ({last_exc_name}).",
                    status_code=503,
                ) from exc

        raise StorageError(
            f"Supabase Storage communication failed ({last_exc_name}).",
            status_code=503,
        )

    @staticmethod
    def _is_supabase_not_found(resp: httpx.Response) -> bool:
        if resp.status_code == 404:
            return True
        if resp.status_code == 400:
            lowered = (resp.text or "").lower()
            return "not_found" in lowered or "object not found" in lowered or "statuscode\":\"404" in lowered
        return False

    @staticmethod
    def _is_supabase_duplicate(resp: httpx.Response) -> bool:
        if resp.status_code == 409:
            return True
        if resp.status_code == 400:
            lowered = (resp.text or "").lower()
            return "already exists" in lowered or "duplicate" in lowered
        return False

    def put_bytes(
        self,
        *,
        org_id: str,
        category: str,
        filename: str,
        raw_bytes: bytes,
        content_type: str = "application/octet-stream",
        local_subdir: Optional[str] = None,
        storage_root: Optional[str] = None,
        overwrite: bool = False,
    ) -> str:
        """Stores bytes into private Supabase Storage or local organization directory."""
        mode = self.active_backend()
        if mode == "supabase":
            cfg = self._require_supabase_config()
            bucket = cfg["bucket"]
            key = build_object_key(org_id, category, filename)
            encoded = _encode_object_path(key)
            resp = self._request_supabase(
                "POST",
                f"/storage/v1/object/{bucket}/{encoded}",
                cfg=cfg,
                content=raw_bytes,
                extra_headers={
                    "Content-Type": content_type or "application/octet-stream",
                    "x-upsert": "true" if overwrite else "false",
                },
            )
            if self._is_supabase_duplicate(resp):
                raise StorageConflictError("Target upload identifier already exists.")
            if resp.status_code not in (200, 201):
                logger.error(
                    "Supabase Storage upload failed for bucket=%s key=%s status=%s",
                    bucket,
                    key,
                    resp.status_code,
                )
                raise StorageError(
                    f"Object storage upload failed (HTTP {resp.status_code}).",
                    status_code=502,
                )
            uri = f"{SUPABASE_URI_SCHEME}{bucket}/{key}"
            if len(uri) > 512:
                raise StorageError("Stored object reference exceeds column limit.", status_code=400)
            return uri

        from backend.app.services import upload_security

        org_dir = upload_security._resolve_org_storage_dir(
            org_id,
            subdir=local_subdir,
            storage_root=storage_root,
        )
        if overwrite:
            real_dir = os.path.realpath(org_dir)
            safe_name = _validate_object_name(filename)
            stored_path = os.path.abspath(os.path.join(real_dir, safe_name))
            if os.path.commonpath([real_dir, stored_path]) != real_dir:
                raise HTTPException(status_code=400, detail="Invalid target upload path.")
            if os.path.islink(stored_path):
                raise HTTPException(status_code=400, detail="Refusing to write to symbolic link.")
            with open(stored_path, "wb") as f:
                f.write(raw_bytes)
            return stored_path
        return upload_security._write_new_file_exclusively(org_dir, filename, raw_bytes)

    def get_bytes(
        self,
        stored_ref: Optional[str],
        *,
        expected_org_id: Optional[str] = None,
    ) -> bytes:
        """Retrieves verified bytes while enforcing organization ownership on stored references."""
        if not stored_ref or not str(stored_ref).strip():
            raise StorageObjectNotFoundError("Artifact reference is missing.")

        ref = str(stored_ref).strip()
        if is_supabase_storage_uri(ref):
            cfg = self._require_supabase_config()
            bucket, key = parse_supabase_storage_uri(ref)
            if expected_org_id and not _key_matches_org(key, expected_org_id):
                raise StorageObjectNotFoundError("Artifact not found for this organization.")
            encoded = _encode_object_path(key)
            resp = self._request_supabase(
                "GET",
                f"/storage/v1/object/authenticated/{bucket}/{encoded}",
                cfg=cfg,
            )
            if self._is_supabase_not_found(resp):
                raise StorageObjectNotFoundError("Artifact is missing from object storage.")
            if resp.status_code != 200:
                logger.error(
                    "Supabase Storage download failed for bucket=%s key=%s status=%s",
                    bucket,
                    key,
                    resp.status_code,
                )
                raise StorageError(
                    f"Object storage download failed (HTTP {resp.status_code}).",
                    status_code=502,
                )
            return bytes(resp.content)

        # Local filesystem read (supports legacy/test temp paths while enforcing org scope inside UPLOAD_BASE_DIR)
        from backend.app.services import upload_security

        abs_ref = os.path.abspath(ref)
        real_base = os.path.realpath(upload_security.UPLOAD_BASE_DIR)
        real_ref = os.path.realpath(abs_ref)
        if expected_org_id and os.path.exists(real_base):
            try:
                if os.path.commonpath([real_base, real_ref]) == real_base:
                    rel = os.path.relpath(real_ref, real_base)
                    # Enforce tenant isolation whenever file lives inside an org subdirectory
                    if os.sep in rel:
                        top_seg = rel.split(os.sep, 1)[0]
                        if top_seg != sanitize_org_segment(expected_org_id):
                            raise StorageObjectNotFoundError("Artifact not found for this organization.")
            except ValueError:
                pass
        if not os.path.exists(abs_ref) or not os.path.isfile(abs_ref):
            raise StorageObjectNotFoundError("Artifact is missing from local storage.")
        with open(abs_ref, "rb") as f:
            return f.read()

    def exists(
        self,
        stored_ref: Optional[str],
        *,
        expected_org_id: Optional[str] = None,
    ) -> bool:
        if not stored_ref or not str(stored_ref).strip():
            return False
        ref = str(stored_ref).strip()
        if is_supabase_storage_uri(ref):
            cfg = self._require_supabase_config()
            bucket, key = parse_supabase_storage_uri(ref)
            if expected_org_id and not _key_matches_org(key, expected_org_id):
                return False
            encoded = _encode_object_path(key)
            resp = self._request_supabase(
                "HEAD",
                f"/storage/v1/object/authenticated/{bucket}/{encoded}",
                cfg=cfg,
            )
            if resp.status_code == 405:
                resp = self._request_supabase(
                    "GET",
                    f"/storage/v1/object/authenticated/{bucket}/{encoded}",
                    cfg=cfg,
                    extra_headers={"Range": "bytes=0-0"},
                )
            if resp.status_code in (200, 206):
                return True
            if self._is_supabase_not_found(resp):
                return False
            raise StorageError(
                f"Object storage existence check failed (HTTP {resp.status_code}).",
                status_code=502,
            )

        abs_ref = os.path.abspath(ref)
        return os.path.exists(abs_ref) and os.path.isfile(abs_ref)

    def delete_object(
        self,
        stored_ref: Optional[str],
        *,
        expected_org_id: Optional[str] = None,
    ) -> bool:
        if not stored_ref or not str(stored_ref).strip():
            return False
        ref = str(stored_ref).strip()
        if is_supabase_storage_uri(ref):
            cfg = self._require_supabase_config()
            bucket, key = parse_supabase_storage_uri(ref)
            if expected_org_id and not _key_matches_org(key, expected_org_id):
                raise StorageObjectNotFoundError("Artifact not found for this organization.")
            encoded = _encode_object_path(key)
            resp = self._request_supabase(
                "DELETE",
                f"/storage/v1/object/{bucket}/{encoded}",
                cfg=cfg,
            )
            if self._is_supabase_not_found(resp):
                return False
            if resp.status_code not in (200, 204):
                logger.error(
                    "Supabase Storage delete failed for bucket=%s key=%s status=%s",
                    bucket,
                    key,
                    resp.status_code,
                )
                raise StorageError(
                    f"Object storage delete failed (HTTP {resp.status_code}).",
                    status_code=502,
                )
            return True

        abs_ref = os.path.abspath(ref)
        if os.path.exists(abs_ref) and os.path.isfile(abs_ref):
            os.remove(abs_ref)
            return True
        return False

    def delete_org_artifacts(self, org_id: str, local_root: Optional[str] = None) -> Dict[str, Any]:
        """Removes all stored artifacts belonging exclusively to `org_id`."""
        from backend.app.services import upload_security

        safe_org = sanitize_org_segment(org_id)
        deleted_remote = 0
        removed_local = False

        if self.active_backend() == "supabase":
            cfg = self._require_supabase_config()
            bucket = cfg["bucket"]
            prefixes_to_delete: List[str] = []
            for cat in ("scans", "sbom", "evidence", "reports"):
                folder = f"{safe_org}/{cat}"
                list_resp = self._request_supabase(
                    "POST",
                    f"/storage/v1/object/list/{bucket}",
                    cfg=cfg,
                    json_body={"prefix": f"{folder}/", "limit": 1000, "offset": 0},
                )
                if list_resp.status_code == 200:
                    items = list_resp.json()
                    if isinstance(items, list):
                        for item in items:
                            name = item.get("name") if isinstance(item, dict) else None
                            if name and item.get("id") is not None:
                                prefixes_to_delete.append(f"{folder}/{name}")
            if prefixes_to_delete:
                del_resp = self._request_supabase(
                    "DELETE",
                    f"/storage/v1/object/{bucket}",
                    cfg=cfg,
                    json_body={"prefixes": prefixes_to_delete},
                )
                if del_resp.status_code in (200, 204):
                    deleted_remote = len(prefixes_to_delete)

        base_uploads = os.path.realpath(local_root or upload_security.UPLOAD_BASE_DIR)
        org_dir = os.path.abspath(os.path.join(base_uploads, safe_org))
        if os.path.commonpath([base_uploads, org_dir]) == base_uploads and os.path.exists(org_dir):
            shutil.rmtree(org_dir, ignore_errors=True)
            removed_local = True

        return {
            "backend": self.active_backend(),
            "deleted_remote_objects": deleted_remote,
            "removed_local_dir": removed_local,
        }

    def check_health(self, *, local_root: Optional[str] = None) -> Dict[str, Any]:
        """Checks active storage accessibility without exposing URLs or service-role keys."""
        try:
            mode = self.active_backend()
        except StorageConfigurationError:
            return {"backend": "supabase", "accessible": False}

        if mode == "supabase":
            try:
                cfg = self._require_supabase_config()
                bucket = cfg["bucket"]
                resp = self._request_supabase(
                    "GET",
                    f"/storage/v1/bucket/{bucket}",
                    cfg=cfg,
                )
                if resp.status_code == 200:
                    payload = {}
                    try:
                        payload = resp.json() if resp.content else {}
                    except Exception:
                        payload = {}
                    # Private bucket expected (public must be False/None)
                    is_public = bool(payload.get("public")) if isinstance(payload, dict) else False
                    return {
                        "backend": "supabase",
                        "bucket": bucket,
                        "private": not is_public,
                        "accessible": True,
                    }
                return {
                    "backend": "supabase",
                    "bucket": bucket,
                    "accessible": False,
                    "error": f"HTTP_{resp.status_code}",
                }
            except StorageError as exc:
                return {
                    "backend": "supabase",
                    "accessible": False,
                    "error": type(exc).__name__,
                }

        from backend.app.services import upload_security

        target_root = local_root or upload_security.UPLOAD_BASE_DIR
        try:
            os.makedirs(target_root, exist_ok=True)
            return {
                "backend": "local",
                "accessible": bool(os.access(target_root, os.W_OK)),
            }
        except Exception:
            return {"backend": "local", "accessible": False}


object_storage = ObjectStorageService()
