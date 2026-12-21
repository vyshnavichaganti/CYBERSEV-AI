import os
import tempfile
import threading
from typing import Dict

_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: Dict[str, threading.RLock] = {}


def get_path_lock(target_path: str) -> threading.RLock:
    """Returns a reentrant lock keyed by normalized absolute path to serialize cache/catalog I/O."""
    norm = os.path.normcase(os.path.abspath(target_path))
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(norm)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[norm] = lock
        return lock


def atomic_write_text(target_path: str, content: str, encoding: str = "utf-8") -> None:
    """
    Atomically writes text to `target_path` by writing to a temporary file inside the
    same directory, flushing, syncing, closing, and calling `os.replace()`.
    Cleans up the temporary file if any error occurs before replacement succeeds.
    """
    abs_path = os.path.abspath(target_path)
    parent_dir = os.path.dirname(abs_path)
    os.makedirs(parent_dir, exist_ok=True)
    base_name = os.path.basename(abs_path)

    tmp_path: str | None = None
    with get_path_lock(abs_path):
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding=encoding,
                dir=parent_dir,
                prefix=f".{base_name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = tmp_file.name
                tmp_file.write(content)
                tmp_file.flush()
                try:
                    os.fsync(tmp_file.fileno())
                except OSError:
                    # fsync may not be supported on some virtual filesystems
                    pass
            os.replace(tmp_path, abs_path)
            tmp_path = None
        finally:
            if tmp_path is not None and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
