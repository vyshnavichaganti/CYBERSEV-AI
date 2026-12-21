import logging
import os
import time
from typing import Any, Dict, Generator, Optional
from urllib.parse import parse_qs, urlsplit
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker, declarative_base

logger = logging.getLogger("cybersev_db")

DB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "data"))
os.makedirs(DB_DIR, exist_ok=True)
SQLITE_DB_PATH = os.path.join(DB_DIR, "cybersev.db")


def redact_database_url(raw_url: Optional[str]) -> str:
    """Returns a credential-redacted summary of a database URL for safe error messages/logs."""
    if not raw_url or not isinstance(raw_url, str) or "://" not in raw_url:
        return "<unconfigured-or-malformed>"
    scheme, rest = raw_url.strip().split("://", 1)
    if scheme.lower().startswith("sqlite"):
        return f"{scheme}://<local-sqlite>"
    if "@" in rest:
        host_and_path = rest.split("@", 1)[1]
        return f"{scheme}://***@{host_and_path.split('?', 1)[0]}"
    return f"{scheme}://{rest.split('?', 1)[0]}"


def normalize_database_url(
    raw_url: Optional[str],
    *,
    environment: Optional[str] = None,
    allow_sqlite: Optional[bool] = None,
    default_sqlite_path: str = SQLITE_DB_PATH,
) -> str:
    """
    Normalizes database URLs consistently for both SQLAlchemy and Alembic:
    - Accepts `postgres://` and `postgresql://` (preserving credentials, host, port, db, query/SSL)
      and rewrites the scheme to `postgresql+psycopg://` for psycopg v3.
    - Leaves `postgresql+psycopg://` untouched (no double-prefixing).
    - Preserves `sqlite:///...` and `sqlite:///:memory:` in non-production environments.
    - Refuses missing or SQLite URLs when strict production mode is active.
    - Raises ValueError without leaking credentials on unsupported or malformed URLs.
    """
    env_name = (
        (environment if environment is not None else os.getenv("ENVIRONMENT", "development"))
        .strip()
        .lower()
        or "development"
    )
    insecure_override = os.getenv("ALLOW_INSECURE_DEV_DEFAULTS", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    sqlite_allowed = (
        allow_sqlite
        if allow_sqlite is not None
        else (env_name != "production" or insecure_override)
    )

    if raw_url is None or not isinstance(raw_url, str) or not raw_url.strip():
        if not sqlite_allowed:
            raise ValueError(
                "Production database configuration error: DATABASE_URL must be explicitly set "
                "to a PostgreSQL connection string (SQLite fallback is disabled in production)."
            )
        return f"sqlite:///{default_sqlite_path}"

    text_url = raw_url.strip()
    if "://" not in text_url:
        raise ValueError("Malformed database URL: missing '://' scheme separator.")

    scheme_raw, rest = text_url.split("://", 1)
    scheme = scheme_raw.strip().lower()

    if scheme in ("sqlite", "sqlite+pysqlite"):
        if not sqlite_allowed:
            raise ValueError(
                "Production database configuration error: SQLite DATABASE_URL is not permitted "
                "when ENVIRONMENT=production."
            )
        rest_clean = rest.strip()
        if not rest_clean or rest_clean == "/":
            raise ValueError("Malformed SQLite database URL: missing database path.")
        return f"{scheme}://{rest_clean}"

    if scheme in ("postgres", "postgresql", "postgresql+psycopg"):
        rest_clean = rest.strip()
        if not rest_clean:
            raise ValueError("Malformed PostgreSQL database URL: missing host and database name.")
        try:
            parsed = urlsplit(f"postgresql://{rest_clean}")
            _ = parsed.port
        except ValueError as exc:
            raise ValueError(
                f"Malformed PostgreSQL database URL ({redact_database_url(text_url)}): invalid port or authority."
            ) from exc

        query_params = parse_qs(parsed.query)
        has_host = bool(parsed.hostname) or bool(query_params.get("host"))
        db_name = parsed.path.lstrip("/")
        if not has_host:
            raise ValueError(
                f"Malformed PostgreSQL database URL ({redact_database_url(text_url)}): missing hostname."
            )
        if not db_name:
            raise ValueError(
                f"Malformed PostgreSQL database URL ({redact_database_url(text_url)}): missing database name."
            )
        return f"postgresql+psycopg://{rest_clean}"

    raise ValueError(
        f"Unsupported database URL scheme '{scheme}'. Expected postgres://, postgresql://, "
        f"postgresql+psycopg://, or sqlite:///."
    )


def create_database_engine(database_url: Optional[str] = None):
    """Creates a SQLAlchemy engine from a normalized database URL."""
    resolved = normalize_database_url(database_url)
    if resolved.startswith("sqlite"):
        eng = create_engine(
            resolved,
            connect_args={"check_same_thread": False, "timeout": 15},
            pool_pre_ping=True,
            echo=False,
        )

        @event.listens_for(eng, "connect")
        def _set_sqlite_pragma(dbapi_connection, connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

        return eng

    return create_engine(
        resolved,
        pool_size=int(os.getenv("DB_POOL_SIZE", "10")),
        max_overflow=int(os.getenv("DB_MAX_OVERFLOW", "20")),
        pool_recycle=int(os.getenv("DB_POOL_RECYCLE_SECONDS", "1800")),
        pool_timeout=int(os.getenv("DB_POOL_TIMEOUT_SECONDS", "30")),
        pool_pre_ping=True,
        echo=False,
    )


DATABASE_URL = normalize_database_url(os.getenv("DATABASE_URL"))
IS_SQLITE = DATABASE_URL.startswith("sqlite")
IS_POSTGRES = DATABASE_URL.startswith("postgresql+psycopg")

engine = create_database_engine(DATABASE_URL)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db() -> Generator:
    """FastAPI dependency yielding database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_database_health(session_factory=None) -> Dict[str, Any]:
    """Executes lightweight `SELECT 1` connectivity check without leaking DSN credentials."""
    factory = session_factory or SessionLocal
    started = time.perf_counter()
    db = factory()
    try:
        db.execute(text("SELECT 1"))
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return {
            "connected": True,
            "dialect": engine.dialect.name,
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        logger.error("Database connectivity probe failed: %s", type(exc).__name__)
        return {
            "connected": False,
            "dialect": engine.dialect.name,
            "error": type(exc).__name__,
        }
    finally:
        db.close()
