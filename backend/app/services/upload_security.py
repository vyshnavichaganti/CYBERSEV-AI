import hashlib
import json
import os
import re
from typing import Any, Dict, Optional, Tuple
from fastapi import HTTPException, UploadFile

from backend.app.services.object_storage import StorageError, object_storage

DEFAULT_MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
MAX_JSON_DEPTH = 32
ALLOWED_EXTENSIONS = {".json"}
ALLOWED_MIME_TYPES = {
    "application/json",
    "text/json",
    "text/plain",
    "application/octet-stream",
    "application/vnd.cyclonedx+json",
    "application/spdx+json",
    "",
}
UPLOAD_BASE_DIR = os.path.abspath(
    os.getenv(
        "UPLOAD_STORAGE_DIR",
        os.path.join(os.path.dirname(__file__), "..", "..", "..", "data", "uploads"),
    )
)


EVIDENCE_ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".pdf", ".txt", ".log", ".json", ".md", ".csv"}
EVIDENCE_ALLOWED_MIME_TYPES = {
    "image/png",
    "image/jpeg",
    "application/pdf",
    "text/plain",
    "text/json",
    "text/markdown",
    "text/csv",
    "application/json",
    "application/octet-stream",
    "",
}
_EVIDENCE_SPECIFIC_MIME_MAP = {
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".pdf": {"application/pdf"},
    ".json": {"application/json", "text/json", "text/plain"},
    ".csv": {"text/csv", "text/plain"},
    ".md": {"text/markdown", "text/plain"},
    ".txt": {"text/plain"},
    ".log": {"text/plain"},
}
_GENERIC_MIME_TYPES = {"", "application/octet-stream"}

_DISALLOWED_BINARY_SIGNATURES: Tuple[Tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "ZIP archive"),
    (b"PK\x05\x06", "ZIP archive"),
    (b"\x1f\x8b", "GZIP archive"),
    (b"BZh", "BZIP2 archive"),
    (b"\xfd7zXZ\x00", "XZ archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"MZ", "Windows PE/MZ executable"),
    (b"\x7fELF", "ELF executable"),
    (b"\xca\xfe\xba\xbe", "Mach-O binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O binary"),
    (b"%PDF-", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
)


def _validate_raw_filename(raw_name: Optional[str], default_name: str) -> str:
    """
    Rejects explicit path traversal sequences, directory separators, drive prefixes,
    and control/null-byte characters before any path normalization occurs.
    """
    if raw_name is None or not str(raw_name).strip():
        return default_name
    candidate = str(raw_name).strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate) or "%00" in candidate.lower():
        raise HTTPException(
            status_code=400,
            detail="Invalid filename: control characters or null bytes are not allowed.",
        )
    if (
        "/" in candidate
        or "\\" in candidate
        or ".." in candidate.replace("\\", "/").split("/")
        or re.match(r"^[A-Za-z]:", candidate)
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid filename: path traversal or directory components are not permitted.",
        )
    return candidate


def sanitize_filename(raw_name: Optional[str], default_ext: Optional[str] = ".json") -> str:
    base = os.path.basename((raw_name or "upload").replace("\\", "/"))
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    if not cleaned:
        cleaned = f"upload{default_ext or ''}"
    if default_ext and not cleaned.lower().endswith(default_ext):
        cleaned = f"{cleaned}{default_ext}"
    return cleaned[:180]


def _resolve_org_storage_dir(
    org_id: str,
    subdir: Optional[str] = None,
    storage_root: Optional[str] = None,
) -> str:
    root_dir = os.path.abspath(storage_root or UPLOAD_BASE_DIR)
    os.makedirs(root_dir, exist_ok=True)
    real_root = os.path.realpath(root_dir)
    if os.path.islink(root_dir):
        raise HTTPException(status_code=400, detail="Invalid upload storage root.")

    safe_org = re.sub(r"[^A-Za-z0-9_-]+", "_", (org_id or "").strip()) or "org"
    parts = [real_root, safe_org]
    if subdir:
        safe_sub = re.sub(r"[^A-Za-z0-9_-]+", "_", subdir.strip())
        if safe_sub:
            parts.append(safe_sub)
    target_dir = os.path.abspath(os.path.join(*parts))
    if os.path.commonpath([real_root, target_dir]) != real_root:
        raise HTTPException(status_code=400, detail="Invalid organization storage path.")
    os.makedirs(target_dir, exist_ok=True)
    real_target = os.path.realpath(target_dir)
    if os.path.islink(target_dir) or os.path.commonpath([real_root, real_target]) != real_root:
        raise HTTPException(status_code=400, detail="Invalid organization storage path.")
    return real_target


def _write_new_file_exclusively(org_dir: str, filename: str, raw_bytes: bytes) -> str:
    real_dir = os.path.realpath(org_dir)
    stored_path = os.path.abspath(os.path.join(real_dir, filename))
    if os.path.commonpath([real_dir, stored_path]) != real_dir:
        raise HTTPException(status_code=400, detail="Invalid target upload path.")
    if os.path.islink(stored_path):
        raise HTTPException(status_code=400, detail="Refusing to write to symbolic link.")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(stored_path, flags, 0o600)
    except FileExistsError:
        raise HTTPException(status_code=409, detail="Target upload identifier already exists.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw_bytes)
    except Exception:
        if os.path.exists(stored_path):
            try:
                os.remove(stored_path)
            except OSError:
                pass
        raise
    return stored_path


async def _read_bounded_upload(file: UploadFile, max_bytes: int, empty_msg: str, too_large_msg: str) -> bytes:
    chunks = []
    total = 0
    chunk_size = 65536
    while True:
        to_read = min(chunk_size, (max_bytes + 1) - total)
        if to_read <= 0:
            raise HTTPException(status_code=413, detail=too_large_msg)
        chunk = await file.read(to_read)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail=too_large_msg)
    raw_bytes = b"".join(chunks)
    if len(raw_bytes) == 0:
        raise HTTPException(status_code=400, detail=empty_msg)
    return raw_bytes


def _detect_disallowed_binary_signature(raw_bytes: bytes) -> Optional[str]:
    for sig, label in _DISALLOWED_BINARY_SIGNATURES:
        if raw_bytes.startswith(sig):
            return label
    return None


def _reject_non_finite_json(val: str) -> None:
    raise ValueError(f"Non-standard JSON numeric constant '{val}' is not allowed.")


def _verify_evidence_content(ext: str, raw_bytes: bytes) -> None:
    """Validates binary headers or text/JSON content for remediation evidence files."""
    if ext == ".pdf":
        if not raw_bytes.startswith(b"%PDF-"):
            raise HTTPException(status_code=400, detail="Invalid PDF evidence file header.")
        return
    if ext == ".png":
        if not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(status_code=400, detail="Invalid PNG evidence file header.")
        return
    if ext in (".jpg", ".jpeg"):
        if not raw_bytes.startswith(b"\xff\xd8\xff"):
            raise HTTPException(status_code=400, detail="Invalid JPEG evidence file header.")
        return

    disallowed = _detect_disallowed_binary_signature(raw_bytes)
    if disallowed:
        raise HTTPException(
            status_code=400,
            detail=f"Evidence file content ({disallowed}) does not match declared '{ext}' file type.",
        )
    if b"\x00" in raw_bytes:
        raise HTTPException(status_code=400, detail="Binary null bytes are not permitted in text/JSON evidence files.")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Text/JSON evidence file must be valid UTF-8.")

    if ext == ".json":
        try:
            parsed = json.loads(text, parse_constant=_reject_non_finite_json)
        except (json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Malformed JSON evidence file: {exc}")
        if not isinstance(parsed, (dict, list)):
            raise HTTPException(status_code=400, detail="JSON evidence must be a JSON object or array.")


async def validate_and_store_evidence_attachment(
    file: UploadFile,
    org_id: str,
    evidence_id: str,
    max_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    storage_root: Optional[str] = None,
) -> Dict[str, Any]:
    """Validates and safely persists non-executable remediation evidence attachments."""
    validated_name = _validate_raw_filename(file.filename, "evidence.txt")
    ext = os.path.splitext(validated_name.lower())[1]
    if ext not in EVIDENCE_ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported evidence file extension '{ext or 'none'}'. Allowed: {sorted(EVIDENCE_ALLOWED_EXTENSIONS)}.",
        )

    content_type = (file.content_type or "").split(";")[0].strip().lower()
    if content_type not in EVIDENCE_ALLOWED_MIME_TYPES:
        raise HTTPException(
            status_code=415,
            detail=f"Unsupported evidence MIME type '{content_type}'.",
        )
    if content_type not in _GENERIC_MIME_TYPES:
        expected_mimes = _EVIDENCE_SPECIFIC_MIME_MAP.get(ext, set())
        if content_type not in expected_mimes:
            raise HTTPException(
                status_code=415,
                detail=f"Evidence MIME type '{content_type}' does not match '{ext}' extension.",
            )

    raw_bytes = await _read_bounded_upload(
        file,
        max_bytes,
        empty_msg="Uploaded evidence file is empty.",
        too_large_msg=f"Evidence file exceeds maximum allowed size of {max_bytes} bytes.",
    )
    _verify_evidence_content(ext, raw_bytes)

    safe_name = sanitize_filename(validated_name, default_ext=None)
    safe_evd_id = re.sub(r"[^A-Za-z0-9_-]+", "_", evidence_id)
    file_hash = hashlib.sha256(raw_bytes).hexdigest()
    try:
        stored_path = object_storage.put_bytes(
            org_id=org_id,
            category="evidence",
            filename=f"{safe_evd_id}_{safe_name}",
            raw_bytes=raw_bytes,
            content_type=content_type or "application/octet-stream",
            local_subdir="evidence",
            storage_root=storage_root,
            overwrite=False,
        )
    except StorageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))

    return {
        "filename": safe_name,
        "file_hash": file_hash,
        "file_size_bytes": len(raw_bytes),
        "stored_path": stored_path,
        "content_type": content_type or "application/octet-stream",
    }


def _check_json_depth(obj: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iterative depth check to reject deeply nested JSON bombs without recursion overflow."""
    stack = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise HTTPException(
                status_code=400,
                detail=f"Uploaded JSON exceeds maximum nesting depth of {max_depth}.",
            )
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


async def validate_and_store_json_upload(
    file: UploadFile,
    org_id: str,
    job_id: str,
    max_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    storage_root: Optional[str] = None,
    *,
    category: str = "scans",
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Validates filename safety, extension, MIME type, byte size, magic-byte disguised
    binaries/archives, strict UTF-8 JSON syntax, and nesting depth before storing
    exclusively inside an organization-isolated storage directory.
    """
    validated_name = _validate_raw_filename(file.filename, "report.json")
    ext = os.path.splitext(validated_name.lower())[1]
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file extension '{ext or 'none'}'. Only .json files are accepted.",
        )

    content_type = (file.content_type or "").split(";")[0].strip().lower()
    if content_type not in ALLOWED_MIME_TYPES:
        raise HTTPException(
            status_code=415,
            detail=f"Unsupported MIME type '{content_type}'. Expected JSON content.",
        )

    raw_bytes = await _read_bounded_upload(
        file,
        max_bytes,
        empty_msg="Uploaded file is empty.",
        too_large_msg=f"Uploaded file exceeds maximum allowed size of {max_bytes} bytes.",
    )

    disallowed = _detect_disallowed_binary_signature(raw_bytes)
    if disallowed:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported binary or archive payload ({disallowed}) uploaded with .json extension.",
        )
    if b"\x00" in raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded JSON file contains invalid binary null bytes.")

    try:
        text = raw_bytes.decode("utf-8")
        payload = json.loads(text, parse_constant=_reject_non_finite_json)
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Uploaded file must be UTF-8 encoded JSON.")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Malformed JSON file: {exc.msg}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Malformed JSON file: {exc}")

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Root JSON document must be an object.")

    _check_json_depth(payload, MAX_JSON_DEPTH)

    safe_name = sanitize_filename(validated_name, default_ext=".json")
    safe_job_id = re.sub(r"[^A-Za-z0-9_-]+", "_", job_id)
    file_hash = hashlib.sha256(raw_bytes).hexdigest()

    try:
        stored_path = object_storage.put_bytes(
            org_id=org_id,
            category=category,
            filename=f"{safe_job_id}_{safe_name}",
            raw_bytes=raw_bytes,
            content_type=content_type or "application/json",
            local_subdir=None,
            storage_root=storage_root,
            overwrite=False,
        )
    except StorageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))

    meta = {
        "filename": safe_name,
        "file_hash": file_hash,
        "file_size_bytes": len(raw_bytes),
        "stored_path": stored_path,
        "content_type": content_type or "application/json",
    }
    return payload, meta
