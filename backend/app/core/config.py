import hashlib
import ipaddress
import json
import logging
import os
import secrets
from urllib.parse import urlparse
from pydantic import BaseModel
from typing import Dict, List, Union

if os.getenv("CYBERSEV_SKIP_STARTUP_INIT", "").strip().lower() not in ("1", "true", "yes"):
    try:
        from dotenv import load_dotenv

        _ROOT_ENV_PATH = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "..", ".env")
        )
        if os.path.exists(_ROOT_ENV_PATH):
            load_dotenv(_ROOT_ENV_PATH, override=False)
    except ImportError:
        pass

logger = logging.getLogger("cybersev_config")

_EPHEMERAL_DEV_SECRET = secrets.token_urlsafe(32)
_EPHEMERAL_DEV_AUDIT_KEY = secrets.token_urlsafe(48)

def _derive_domain_separated_audit_key(jwt_secret: str) -> str:
    return hashlib.sha512(
        b"CYBERSEV-AUDIT-HMAC-KEY-DERIVATION-V1:" + jwt_secret.encode("utf-8")
    ).hexdigest()


def _parse_previous_audit_keys(raw: str) -> Dict[str, str]:
    text = (raw or "").strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            loaded = json.loads(text)
            if isinstance(loaded, dict):
                return {
                    str(k).strip(): str(v).strip()
                    for k, v in loaded.items()
                    if str(k).strip() and str(v).strip()
                }
        except Exception:
            return {}
    parsed: Dict[str, str] = {}
    for entry in text.split(","):
        if ":" in entry:
            k, v = entry.split(":", 1)
            k_clean, v_clean = k.strip(), v.strip()
            if k_clean and v_clean:
                parsed[k_clean] = v_clean
    return parsed

_KNOWN_WEAK_SECRETS = {
    "",
    "cybersev-dev-only-override-in-prod-env",
    "change-me",
    "changeme",
    "replace-with-strong-32-char-secret",
    "secret",
    "dev-secret",
    "test-secret",
}


def _env_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None or not val.strip():
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


PRODUCTION_VERCEL_ORIGIN = "https://cybersev-ai.vercel.app"
_DEFAULT_LOCAL_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://[::1]:3000",
]


def _resolve_allowed_origins(raw_origins: str | None = None) -> List[str]:
    """Resolves allowed CORS origins, preserving local defaults and explicit Vercel production origin."""
    text = (
        raw_origins
        if raw_origins is not None
        else os.getenv("CORS_ALLOWED_ORIGINS", os.getenv("ALLOWED_ORIGINS", ""))
    )
    origins: List[str] = []
    if text and text.strip():
        for raw_entry in text.split(","):
            cleaned = raw_entry.strip()
            if not cleaned:
                continue
            if cleaned != "*":
                cleaned = cleaned.rstrip("/")
            if cleaned not in origins:
                origins.append(cleaned)
    else:
        origins.extend(_DEFAULT_LOCAL_ORIGINS)

    if "*" not in origins and PRODUCTION_VERCEL_ORIGIN not in origins:
        origins.append(PRODUCTION_VERCEL_ORIGIN)
    return origins


def _parse_trusted_proxy_cidrs(raw: str | None = None) -> List[str]:
    text = raw if raw is not None else os.getenv("TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128")
    return [c.strip() for c in text.split(",") if c.strip()]


def _resolve_allowed_hosts(
    env_name: str,
    allowed_origins: List[str],
    raw_hosts: str | None = None,
) -> List[str]:
    render_host = os.getenv("RENDER_EXTERNAL_HOSTNAME", "").strip().lower()
    text = raw_hosts if raw_hosts is not None else os.getenv("ALLOWED_HOSTS", "")
    if text and text.strip():
        hosts = []
        for raw_entry in text.split(","):
            item = raw_entry.strip().lower()
            if not item:
                continue
            if "://" in item:
                parsed = urlparse(item).hostname
                item = parsed.lower() if parsed else item
            if item not in hosts:
                hosts.append(item)
        if render_host and "*" not in hosts and render_host not in hosts:
            hosts.append(render_host)
        return hosts

    hosts: List[str] = ["localhost", "127.0.0.1", "::1", "backend"]
    if env_name != "production":
        hosts.append("testserver")
    if render_host and render_host not in hosts:
        hosts.append(render_host)
    for origin in allowed_origins:
        parsed_host = urlparse(origin).hostname
        if parsed_host and parsed_host.lower() not in hosts:
            hosts.append(parsed_host.lower())
    return hosts


def parse_trusted_proxy_networks(
    cidrs: List[str],
) -> List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]]:
    if not cidrs:
        return []
    networks: List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = []
    for entry in cidrs:
        cleaned = entry.strip()
        if cleaned == "*":
            raise ValueError("Wildcard '*' is forbidden in TRUSTED_PROXY_CIDRS.")
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR in TRUSTED_PROXY_CIDRS: '{entry}'") from exc
        if net.prefixlen == 0:
            raise ValueError(
                f"Refusing overly broad CIDR '{entry}' in TRUSTED_PROXY_CIDRS (never trust all IPs)."
            )
        networks.append(net)
    return networks


class Settings(BaseModel):
    PROJECT_NAME: str = "CYBERSEV-AI Cyber Threat Severity Prediction System"
    API_V1_STR: str = "/api/v1"
    VERSION: str = "2.0.0"
    MODEL_VERSION: str = "1.0.0-LR-Balanced"
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "development").strip().lower() or "development"
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO"

    RATE_LIMIT_REQUESTS: int = int(
        os.getenv(
            "RATE_LIMIT_REQUESTS",
            "120" if os.getenv("ENVIRONMENT", "development").strip().lower() == "production" else "240",
        )
    )
    READ_RATE_LIMIT_REQUESTS: int = int(os.getenv("READ_RATE_LIMIT_REQUESTS", "300"))
    READ_CATEGORY_RATE_LIMIT_REQUESTS: int = int(
        os.getenv("READ_CATEGORY_RATE_LIMIT_REQUESTS", "60")
    )
    AUTH_RATE_LIMIT_REQUESTS: int = int(os.getenv("AUTH_RATE_LIMIT_REQUESTS", "20"))
    RATE_LIMIT_WINDOW_SECONDS: int = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
    RATE_LIMIT_BACKEND: str = os.getenv("RATE_LIMIT_BACKEND", "memory")
    TRUST_PROXY_HEADERS: bool = _env_bool("TRUST_PROXY_HEADERS", False)
    TRUSTED_PROXY_CIDRS: List[str] = _parse_trusted_proxy_cidrs()

    MAX_JSON_BODY_BYTES: int = int(os.getenv("MAX_JSON_BODY_BYTES", str(2 * 1024 * 1024)))
    MAX_REQUEST_BODY_BYTES: int = int(os.getenv("MAX_REQUEST_BODY_BYTES", str(12 * 1024 * 1024)))

    ENABLE_HSTS: bool = _env_bool("ENABLE_HSTS", False)
    ENABLE_API_DOCS: bool = _env_bool(
        "ENABLE_API_DOCS",
        (os.getenv("ENVIRONMENT", "development").strip().lower() != "production"),
    )

    ALLOWED_ORIGINS: List[str] = _resolve_allowed_origins()
    ALLOWED_HOSTS: List[str] = _resolve_allowed_hosts(
        os.getenv("ENVIRONMENT", "development").strip().lower() or "development",
        _resolve_allowed_origins(),
    )

    JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "") or _EPHEMERAL_DEV_SECRET
    JWT_SECRET_PROVIDED: bool = bool(os.getenv("JWT_SECRET_KEY", "").strip())
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
    JWT_EXPIRE_MINUTES: int = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))

    AUDIT_HMAC_KEY_ID: str = os.getenv("AUDIT_HMAC_KEY_ID", "k1").strip() or "k1"
    AUDIT_HMAC_KEY: str = (
        os.getenv("AUDIT_HMAC_KEY", "").strip()
        or (
            _derive_domain_separated_audit_key(os.getenv("JWT_SECRET_KEY", "").strip())
            if os.getenv("JWT_SECRET_KEY", "").strip()
            else _EPHEMERAL_DEV_AUDIT_KEY
        )
    )
    AUDIT_HMAC_KEY_PROVIDED: bool = bool(os.getenv("AUDIT_HMAC_KEY", "").strip())
    AUDIT_HMAC_PREVIOUS_KEYS: Dict[str, str] = _parse_previous_audit_keys(
        os.getenv("AUDIT_HMAC_PREVIOUS_KEYS", "")
    )

    DB_POOL_SIZE: int = int(os.getenv("DB_POOL_SIZE", "10"))
    DB_MAX_OVERFLOW: int = int(os.getenv("DB_MAX_OVERFLOW", "20"))
    DB_POOL_RECYCLE_SECONDS: int = int(os.getenv("DB_POOL_RECYCLE_SECONDS", "1800"))
    DB_POOL_TIMEOUT_SECONDS: int = int(os.getenv("DB_POOL_TIMEOUT_SECONDS", "30"))

    STORAGE_BACKEND: str = os.getenv("STORAGE_BACKEND", "auto").strip().lower() or "auto"
    SUPABASE_URL: str = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
    SUPABASE_SERVICE_ROLE_KEY: str = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    SUPABASE_STORAGE_BUCKET: str = (
        os.getenv("SUPABASE_STORAGE_BUCKET", "cybersev-artifacts").strip() or "cybersev-artifacts"
    )
    SUPABASE_STORAGE_TIMEOUT_SECONDS: float = float(
        os.getenv("SUPABASE_STORAGE_TIMEOUT_SECONDS", "15.0")
    )

    NVD_API_URL: str = os.getenv("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
    NVD_API_KEY: str = os.getenv("NVD_API_KEY", "")
    EPSS_FEED_URL: str = os.getenv("EPSS_FEED_URL", "https://api.first.org/data/v1/epss")
    CISA_KEV_CATALOG_URL: str = os.getenv(
        "CISA_KEV_CATALOG_URL",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    )
    KEV_AUTO_SYNC_ENABLED: bool = _env_bool("KEV_AUTO_SYNC_ENABLED", False)
    KEV_SYNC_INTERVAL_HOURS: int = int(os.getenv("KEV_SYNC_INTERVAL_HOURS", "12"))
    KEV_SYNC_MAX_AGE_DAYS: int = int(os.getenv("KEV_SYNC_MAX_AGE_DAYS", "3"))

    MAX_DESCRIPTION_LENGTH: int = 5000
    MIN_DESCRIPTION_LENGTH: int = 5

    MODEL_PATH: str = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "..", "models", "exp3_lr_combined_balanced.joblib")
    )

    @classmethod
    def from_env(cls) -> "Settings":
        env_name = os.getenv("ENVIRONMENT", "development").strip().lower() or "development"
        raw_jwt = os.getenv("JWT_SECRET_KEY", "")
        raw_audit_key = os.getenv("AUDIT_HMAC_KEY", "").strip()
        resolved_audit_key = raw_audit_key or (
            _derive_domain_separated_audit_key(raw_jwt.strip())
            if raw_jwt.strip()
            else _EPHEMERAL_DEV_AUDIT_KEY
        )
        resolved_origins = _resolve_allowed_origins()
        return cls(
            ENVIRONMENT=env_name,
            LOG_LEVEL=os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO",
            RATE_LIMIT_REQUESTS=int(
                os.getenv(
                    "RATE_LIMIT_REQUESTS",
                    "120" if env_name == "production" else "240",
                )
            ),
            READ_RATE_LIMIT_REQUESTS=int(os.getenv("READ_RATE_LIMIT_REQUESTS", "300")),
            READ_CATEGORY_RATE_LIMIT_REQUESTS=int(
                os.getenv("READ_CATEGORY_RATE_LIMIT_REQUESTS", "60")
            ),
            AUTH_RATE_LIMIT_REQUESTS=int(os.getenv("AUTH_RATE_LIMIT_REQUESTS", "20")),
            RATE_LIMIT_WINDOW_SECONDS=int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")),
            RATE_LIMIT_BACKEND=os.getenv("RATE_LIMIT_BACKEND", "memory"),
            TRUST_PROXY_HEADERS=_env_bool("TRUST_PROXY_HEADERS", False),
            TRUSTED_PROXY_CIDRS=_parse_trusted_proxy_cidrs(),
            MAX_JSON_BODY_BYTES=int(os.getenv("MAX_JSON_BODY_BYTES", str(2 * 1024 * 1024))),
            MAX_REQUEST_BODY_BYTES=int(os.getenv("MAX_REQUEST_BODY_BYTES", str(12 * 1024 * 1024))),
            ENABLE_HSTS=_env_bool("ENABLE_HSTS", False),
            ENABLE_API_DOCS=_env_bool("ENABLE_API_DOCS", env_name != "production"),
            ALLOWED_ORIGINS=resolved_origins,
            ALLOWED_HOSTS=_resolve_allowed_hosts(env_name, resolved_origins),
            JWT_SECRET_KEY=raw_jwt or _EPHEMERAL_DEV_SECRET,
            JWT_SECRET_PROVIDED=bool(raw_jwt.strip()),
            JWT_ALGORITHM=os.getenv("JWT_ALGORITHM", "HS256"),
            JWT_EXPIRE_MINUTES=int(os.getenv("JWT_EXPIRE_MINUTES", "60")),
            AUDIT_HMAC_KEY_ID=os.getenv("AUDIT_HMAC_KEY_ID", "k1").strip() or "k1",
            AUDIT_HMAC_KEY=resolved_audit_key,
            AUDIT_HMAC_KEY_PROVIDED=bool(raw_audit_key),
            AUDIT_HMAC_PREVIOUS_KEYS=_parse_previous_audit_keys(
                os.getenv("AUDIT_HMAC_PREVIOUS_KEYS", "")
            ),
            STORAGE_BACKEND=os.getenv("STORAGE_BACKEND", "auto").strip().lower() or "auto",
            SUPABASE_URL=os.getenv("SUPABASE_URL", "").strip().rstrip("/"),
            SUPABASE_SERVICE_ROLE_KEY=os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip(),
            SUPABASE_STORAGE_BUCKET=(
                os.getenv("SUPABASE_STORAGE_BUCKET", "cybersev-artifacts").strip()
                or "cybersev-artifacts"
            ),
            SUPABASE_STORAGE_TIMEOUT_SECONDS=float(
                os.getenv("SUPABASE_STORAGE_TIMEOUT_SECONDS", "15.0")
            ),
            KEV_AUTO_SYNC_ENABLED=_env_bool("KEV_AUTO_SYNC_ENABLED", False),
            KEV_SYNC_INTERVAL_HOURS=max(1, int(os.getenv("KEV_SYNC_INTERVAL_HOURS", "12"))),
            KEV_SYNC_MAX_AGE_DAYS=max(1, int(os.getenv("KEV_SYNC_MAX_AGE_DAYS", "3"))),
        )

    def get_audit_keyring(self) -> Dict[str, str]:
        """Returns mapping of {key_id: secret} covering rotated previous keys plus active primary key."""
        keyring = dict(self.AUDIT_HMAC_PREVIOUS_KEYS)
        keyring[self.AUDIT_HMAC_KEY_ID] = self.AUDIT_HMAC_KEY
        return keyring

    def validate_configuration(self):
        """Validates critical runtime configuration settings and rejects unsafe production configs."""
        if self.RATE_LIMIT_REQUESTS <= 0:
            raise ValueError(f"Invalid RATE_LIMIT_REQUESTS: {self.RATE_LIMIT_REQUESTS}. Must be > 0.")
        if self.READ_RATE_LIMIT_REQUESTS <= 0:
            raise ValueError(
                f"Invalid READ_RATE_LIMIT_REQUESTS: {self.READ_RATE_LIMIT_REQUESTS}. Must be > 0."
            )
        if self.READ_CATEGORY_RATE_LIMIT_REQUESTS <= 0:
            raise ValueError(
                "Invalid READ_CATEGORY_RATE_LIMIT_REQUESTS: "
                f"{self.READ_CATEGORY_RATE_LIMIT_REQUESTS}. Must be > 0."
            )
        if self.AUTH_RATE_LIMIT_REQUESTS <= 0:
            raise ValueError(f"Invalid AUTH_RATE_LIMIT_REQUESTS: {self.AUTH_RATE_LIMIT_REQUESTS}. Must be > 0.")
        if self.RATE_LIMIT_WINDOW_SECONDS <= 0:
            raise ValueError(f"Invalid RATE_LIMIT_WINDOW_SECONDS: {self.RATE_LIMIT_WINDOW_SECONDS}. Must be > 0.")
        if self.JWT_EXPIRE_MINUTES <= 0:
            raise ValueError(f"Invalid JWT_EXPIRE_MINUTES: {self.JWT_EXPIRE_MINUTES}. Must be > 0.")
        if not self.ALLOWED_ORIGINS:
            raise ValueError("CORS ALLOWED_ORIGINS list cannot be empty.")
        if not self.ALLOWED_HOSTS:
            raise ValueError("ALLOWED_HOSTS list cannot be empty.")
        if self.STORAGE_BACKEND not in ("auto", "local", "supabase"):
            raise ValueError(
                f"Invalid STORAGE_BACKEND '{self.STORAGE_BACKEND}'. Expected auto, local, or supabase."
            )
        if self.SUPABASE_STORAGE_TIMEOUT_SECONDS <= 0:
            raise ValueError("SUPABASE_STORAGE_TIMEOUT_SECONDS must be > 0.")
        if self.SUPABASE_URL and not (
            self.SUPABASE_URL.startswith("https://") or self.SUPABASE_URL.startswith("http://")
        ):
            raise ValueError("Invalid SUPABASE_URL: expected https:// or http:// URL.")
        if self.STORAGE_BACKEND == "supabase":
            if not self.SUPABASE_URL or not self.SUPABASE_SERVICE_ROLE_KEY:
                raise ValueError(
                    "STORAGE_BACKEND=supabase requires both SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY."
                )
            if self.SUPABASE_SERVICE_ROLE_KEY.strip().lower() in _KNOWN_WEAK_SECRETS:
                raise ValueError("Refusing placeholder/weak SUPABASE_SERVICE_ROLE_KEY.")
        parse_trusted_proxy_networks(self.TRUSTED_PROXY_CIDRS)
        if not os.path.exists(self.MODEL_PATH):
            raise FileNotFoundError(f"Critical Model Artifact Missing at: {self.MODEL_PATH}")

        is_strict_prod = (
            self.ENVIRONMENT == "production"
            and os.getenv("ALLOW_INSECURE_DEV_DEFAULTS", "").strip().lower() not in ("1", "true", "yes")
        )
        if is_strict_prod:
            if not self.JWT_SECRET_PROVIDED:
                raise ValueError(
                    "Production startup refused: JWT_SECRET_KEY environment variable must be explicitly configured."
                )
            if self.JWT_SECRET_KEY.strip().lower() in _KNOWN_WEAK_SECRETS or len(self.JWT_SECRET_KEY.strip()) < 32:
                raise ValueError(
                    "Production startup refused: JWT_SECRET_KEY is weak or shorter than 32 characters."
                )
            if any(origin == "*" for origin in self.ALLOWED_ORIGINS):
                raise ValueError(
                    "Production startup refused: Wildcard '*' is forbidden in CORS_ALLOWED_ORIGINS with credentials."
                )
            if any(host == "*" for host in self.ALLOWED_HOSTS):
                raise ValueError(
                    "Production startup refused: Wildcard '*' is forbidden in ALLOWED_HOSTS."
                )
            if self.AUDIT_HMAC_KEY_PROVIDED and (
                self.AUDIT_HMAC_KEY.strip().lower() in _KNOWN_WEAK_SECRETS
                or len(self.AUDIT_HMAC_KEY.strip()) < 32
            ):
                raise ValueError(
                    "Production startup refused: AUDIT_HMAC_KEY is weak or shorter than 32 characters."
                )
            if not self.AUDIT_HMAC_KEY_PROVIDED:
                logger.warning(
                    "AUDIT_HMAC_KEY env var not set in production; using domain-separated key derived from JWT_SECRET_KEY. "
                    "Set a dedicated >=32-char AUDIT_HMAC_KEY for independent audit key lifecycle."
                )
            raw_db_url = os.getenv("DATABASE_URL", "").strip()
            if raw_db_url:
                from backend.app.db.session import normalize_database_url
                normalize_database_url(raw_db_url, environment=self.ENVIRONMENT, allow_sqlite=False)
        elif not self.JWT_SECRET_PROVIDED and not self.AUDIT_HMAC_KEY_PROVIDED:
            logger.warning(
                "JWT_SECRET_KEY / AUDIT_HMAC_KEY env vars not set; using ephemeral per-process secrets for %s mode.",
                self.ENVIRONMENT,
            )


settings = Settings()
settings.validate_configuration()


def is_trusted_proxy_ip(ip_str: str | None, cidrs: List[str] | None = None) -> bool:
    """Returns True only if `ip_str` parses cleanly and belongs to explicit trusted proxy CIDRs."""
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    try:
        nets = parse_trusted_proxy_networks(cidrs if cidrs is not None else settings.TRUSTED_PROXY_CIDRS)
    except ValueError:
        return False
    return any(ip_obj in net for net in nets)


def resolve_runtime_audit_keys(
    active_key: str | None = None,
    active_key_id: str | None = None,
    extra_keyring: Dict[str, str] | None = None,
) -> tuple[str, str, Dict[str, str]]:
    """
    Resolves active (key_id, secret) and full keyring covering rotated keys.
    Priority: explicit parameters > live environment overrides > Settings singleton.
    """
    env_kid = os.getenv("AUDIT_HMAC_KEY_ID", "").strip()
    env_key = os.getenv("AUDIT_HMAC_KEY", "").strip()
    env_jwt = os.getenv("JWT_SECRET_KEY", "").strip()
    env_prev = os.getenv("AUDIT_HMAC_PREVIOUS_KEYS", "")

    kid = active_key_id or env_kid or settings.AUDIT_HMAC_KEY_ID
    if active_key is not None:
        key = active_key
    elif env_key:
        key = env_key
    elif env_jwt and env_jwt != settings.JWT_SECRET_KEY:
        key = _derive_domain_separated_audit_key(env_jwt)
    else:
        key = settings.AUDIT_HMAC_KEY

    keyring = dict(settings.AUDIT_HMAC_PREVIOUS_KEYS)
    if env_prev.strip():
        keyring.update(_parse_previous_audit_keys(env_prev))
    if extra_keyring:
        keyring.update({k: v for k, v in extra_keyring.items() if k and v})
    keyring[kid] = key
    return kid, key, keyring
