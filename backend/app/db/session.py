import logging
import os
import re
import time
from typing import Any, Dict, Generator, Optional, Tuple
from urllib.parse import parse_qs, quote, urlsplit
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker, declarative_base

logger = logging.getLogger("cybersev_db")

DB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "data"))
os.makedirs(DB_DIR, exist_ok=True)
SQLITE_DB_PATH = os.path.join(DB_DIR, "cybersev.db")

_SAFE_USERINFO_TOKEN_RE = re.compile(
    r"^(?:[A-Za-z0-9\-._~!$&'()*+,;=]|%[0-9A-Fa-f]{2})*$"
)


def _encode_userinfo_component(raw: str) -> str:
    """Percent-encodes raw URL userinfo delimiters (@, :, /, #, ?, %, etc.) without double-encoding valid escapes."""
    if not raw or _SAFE_USERINFO_TOKEN_RE.match(raw):
        return raw
    return quote(raw, safe="-._~!$&'()*+,;=")


def _split_postgres_rest(rest_clean: str) -> Tuple[Optional[str], str]:
    """
    Splits `<userinfo>@<host[:port]/db?query>` right-to-left so unencoded `@`, `:`, `/`, `#`, `?`,
    or `[` `]` inside a password never mis-split host/port/path authority.
    """
    if "@" not in rest_clean:
        return None, rest_clean

    at_indices = [i for i, ch in enumerate(rest_clean) if ch == "@"]
    for idx in reversed(at_indices):
        userinfo_cand = rest_clean[:idx]
        target_cand = rest_clean[idx + 1 :]
        if not target_cand:
            continue
        try:
            parsed = urlsplit(f"postgresql://{target_cand}")
            _ = parsed.port
        except ValueError:
            continue
        if parsed.fragment or "@" in parsed.netloc:
            continue
        query_params = parse_qs(parsed.query)
        has_host = bool(parsed.hostname) or bool(query_params.get("host"))
        has_db = bool(parsed.path.lstrip("/"))
        if has_host and has_db:
            return userinfo_cand, target_cand

    last_at = at_indices[-1]
    return rest_clean[:last_at], rest_clean[last_at + 1 :]


def redact_database_url(raw_url: Optional[str]) -> str:
    """Returns a credential-redacted summary of a database URL for safe error messages/logs."""
    if not raw_url or not isinstance(raw_url, str) or "://" not in raw_url:
        return "<unconfigured-or-malformed>"
    scheme, rest = raw_url.strip().split("://", 1)
    if scheme.lower().startswith("sqlite"):
        return f"{scheme}://<local-sqlite>"
    if "@" in rest:
        _, host_and_path = _split_postgres_rest(rest)
        clean_target = host_and_path.split("?", 1)[0].split("#", 1)[0]
        return f"{scheme}://***@{clean_target}"
    clean_target = rest.split("?", 1)[0].split("#", 1)[0]
    return f"{scheme}://{clean_target}"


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

        userinfo, target_part = _split_postgres_rest(rest_clean)
        if not target_part:
            raise ValueError(
                f"Malformed PostgreSQL database URL ({redact_database_url(text_url)}): missing host and database name."
            )

        try:
            parsed = urlsplit(f"postgresql://{target_part}")
            _ = parsed.port
        except ValueError as exc:
            raise ValueError(
                f"Malformed PostgreSQL database URL ({redact_database_url(text_url)}): invalid port or authority."
            ) from exc

        if parsed.fragment or "@" in parsed.netloc:
            raise ValueError(
                f"Malformed PostgreSQL database URL ({redact_database_url(text_url)}): invalid port or authority."
            )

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

        if userinfo is not None:
            if not userinfo:
                raise ValueError(
                    f"Malformed PostgreSQL database URL ({redact_database_url(text_url)}): empty credentials block."
                )
            if ":" in userinfo:
                raw_user, raw_pass = userinfo.split(":", 1)
                if not raw_user:
                    raise ValueError(
                        f"Malformed PostgreSQL database URL ({redact_database_url(text_url)}): missing username."
                    )
                safe_userinfo = f"{_encode_userinfo_component(raw_user)}:{_encode_userinfo_component(raw_pass)}"
            else:
                safe_userinfo = _encode_userinfo_component(userinfo)
            normalized_rest = f"{safe_userinfo}@{target_part}"
        else:
            normalized_rest = target_part

        return f"postgresql+psycopg://{normalized_rest}"

    raise ValueError(
        f"Unsupported database URL scheme '{scheme}'. Expected postgres://, postgresql://, "
        f"postgresql+psycopg://, or sqlite:///."
    )


def is_supabase_database_url(raw_url: Optional[str]) -> bool:
    """Returns True when the database URL targets a Supabase host or pooler endpoint."""
    if not raw_url or not isinstance(raw_url, str) or "://" not in raw_url:
        return False
    scheme, rest = raw_url.strip().split("://", 1)
    if scheme.lower().startswith("sqlite"):
        return False
    try:
        _, target_part = _split_postgres_rest(rest.strip())
        parsed = urlsplit(f"postgresql://{target_part}")
        host = (parsed.hostname or "").strip().lower()
    except ValueError:
        return False
    return (
        host.endswith(".supabase.co")
        or host.endswith(".supabase.com")
        or host == "supabase.co"
        or host == "supabase.com"
    )


def build_postgres_connect_args(resolved_url: str) -> Dict[str, Any]:
    """Builds safe psycopg connection options for managed PostgreSQL and Supabase poolers."""
    connect_args: Dict[str, Any] = {}
    try:
        _, rest = resolved_url.split("://", 1)
        _, target_part = _split_postgres_rest(rest.strip())
        parsed = urlsplit(f"postgresql://{target_part}")
    except ValueError:
        return connect_args

    query_lower = {k.lower(): v for k, v in parse_qs(parsed.query).items()}
    if is_supabase_database_url(resolved_url) and "sslmode" not in query_lower:
        connect_args["sslmode"] = "require"

    disable_prepared = os.getenv("DB_DISABLE_PREPARED_STATEMENTS", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    try:
        port = parsed.port
    except ValueError:
        port = None
    if disable_prepared or port == 6543:
        # Supavisor / PgBouncer transaction pooling forbids server-side prepared statements.
        connect_args["prepare_threshold"] = None

    return connect_args


def get_postgres_engine_kwargs(resolved_url: str) -> Dict[str, Any]:
    """Computes pool sizing and connection kwargs tuned for direct PostgreSQL or Supabase Free poolers."""
    supabase_target = is_supabase_database_url(resolved_url)
    default_pool_size = "5" if supabase_target else "10"
    default_max_overflow = "5" if supabase_target else "20"
    default_recycle = "300" if supabase_target else "1800"

    kwargs: Dict[str, Any] = {
        "pool_size": int(os.getenv("DB_POOL_SIZE", default_pool_size)),
        "max_overflow": int(os.getenv("DB_MAX_OVERFLOW", default_max_overflow)),
        "pool_recycle": int(os.getenv("DB_POOL_RECYCLE_SECONDS", default_recycle)),
        "pool_timeout": int(os.getenv("DB_POOL_TIMEOUT_SECONDS", "30")),
        "pool_pre_ping": True,
        "echo": False,
    }
    connect_args = build_postgres_connect_args(resolved_url)
    if connect_args:
        kwargs["connect_args"] = connect_args
    return kwargs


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

    return create_engine(resolved, **get_postgres_engine_kwargs(resolved))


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
