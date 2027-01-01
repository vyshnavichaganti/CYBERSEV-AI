import logging
import os
import time
from typing import Optional
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.orm import Session
from backend.app.db.session import engine, SessionLocal, Base, redact_database_url
from backend.app.db.models import (
    OrganizationRecord,
    AssetRecord,
    VulnerabilityRecord,
    ThreatIntelRecord,
    VulnerabilityAssetMapping,
)
from src.asset_context.demo_catalog import get_demo_assets
from src.threat_intelligence.epss_client import get_epss_client
from src.threat_intelligence.kev_client import get_kev_client

logger = logging.getLogger("cybersev_init_db")
DEFAULT_ORG_ID = "org-default"
_ALEMBIC_INI_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "alembic.ini")
)
_PG_MIGRATION_LOCK_KEY = 84729103


def run_alembic_migrations(target_engine=None) -> None:
    """
    Applies pending Alembic migrations up to `head` idempotently.
    Uses a PostgreSQL advisory lock when targeting PostgreSQL so concurrent
    worker startups cannot race while applying DDL changes.
    """
    active_engine = target_engine or engine
    if not os.path.exists(_ALEMBIC_INI_PATH):
        raise FileNotFoundError(f"Alembic configuration not found at '{_ALEMBIC_INI_PATH}'.")

    resolved_url = active_engine.url.render_as_string(hide_password=False)
    cfg = Config(_ALEMBIC_INI_PATH)
    # Prevent ConfigParser '%' interpolation errors on percent-encoded DB passwords
    cfg.set_main_option("sqlalchemy.url", resolved_url.replace("%", "%%"))

    if active_engine.dialect.name == "postgresql":
        with active_engine.connect() as lock_conn:
            lock_conn.execute(text(f"SELECT pg_advisory_lock({_PG_MIGRATION_LOCK_KEY})"))
            lock_conn.commit()
            try:
                command.upgrade(cfg, "head")
            finally:
                try:
                    lock_conn.execute(text(f"SELECT pg_advisory_unlock({_PG_MIGRATION_LOCK_KEY})"))
                    lock_conn.commit()
                except Exception:
                    pass
    else:
        command.upgrade(cfg, "head")


def init_database(
    session_factory=None,
    target_engine=None,
    seed_demo_data: bool = True,
    run_migrations: Optional[bool] = None,
) -> None:
    """
    Initializes database schema (via Alembic migrations when targeting the runtime database)
    and ensures the default organization exists.
    Seeds demo enterprise assets and core reference CVEs only when tables are empty.
    Safe and idempotent across repeated invocations.
    """
    active_engine = target_engine or engine
    active_session_factory = session_factory or SessionLocal
    should_migrate = run_migrations if run_migrations is not None else (target_engine is None)

    if should_migrate:
        try:
            run_alembic_migrations(active_engine)
        except Exception as exc:
            logger.error(
                "Startup Alembic migration failed for %s: %s",
                redact_database_url(str(active_engine.url.render_as_string(hide_password=True))),
                type(exc).__name__,
            )
            raise

    Base.metadata.create_all(bind=active_engine)

    db: Session = active_session_factory()
    try:
        # 1. Ensure default organization exists
        default_org = db.query(OrganizationRecord).filter(OrganizationRecord.id == DEFAULT_ORG_ID).first()
        if not default_org:
            default_org = OrganizationRecord(
                id=DEFAULT_ORG_ID,
                name="CYBERSEV Default Organization",
                slug="default",
                is_active=True,
                created_at=time.time(),
            )
            db.add(default_org)
            db.commit()

        from backend.app.services.kev_sync_service import hydrate_kev_client_from_db
        from backend.app.services.ingestion_service import recover_interrupted_ingestion_jobs

        hydrate_kev_client_from_db(db, write_local_cache=True)
        recover_interrupted_ingestion_jobs(db)

        if not seed_demo_data:
            return

        # 2. Seed demo assets only if assets table is empty
        existing_assets = db.query(AssetRecord).count()
        if existing_assets == 0:
            demo_assets = get_demo_assets()
            for a in demo_assets:
                asset_rec = AssetRecord(
                    asset_id=a.asset_id,
                    org_id=DEFAULT_ORG_ID,
                    asset_name=a.asset_name,
                    asset_type=a.asset_type.value if hasattr(a.asset_type, "value") else str(a.asset_type),
                    environment=a.environment.value if hasattr(a.environment, "value") else str(a.environment),
                    criticality=a.criticality,
                    internet_facing=a.internet_facing,
                    contains_sensitive_data=a.contains_sensitive_data,
                    business_criticality=(
                        a.business_criticality.value
                        if hasattr(a.business_criticality, "value")
                        else str(a.business_criticality)
                    ),
                    affected_software=a.affected_software,
                    owner_team=a.owner_team,
                    patch_available=a.patch_available,
                    operating_environment=a.operating_environment,
                    is_demo=True,
                )
                db.add(asset_rec)
            db.commit()

        # 3. Seed initial reference CVEs only if vulnerabilities table is empty
        existing_vulns = db.query(VulnerabilityRecord).count()
        if existing_vulns == 0:
            epss_client = get_epss_client()
            kev_client = get_kev_client()

            seed_cves = [
                {
                    "cve_id": "CVE-2023-25690",
                    "description": "An HTTP request splitting vulnerability in Apache HTTP Server allows a remote attacker to execute arbitrary code via crafted HTTP/2 requests.",
                    "vendor": "apache",
                    "product": "http_server",
                    "cvss_score": 9.8,
                    "cvss_severity": "CRITICAL",
                    "cwe_id": "CWE-444",
                    "asset_id": "ASSET-PROD-DMZ-01",
                },
                {
                    "cve_id": "CVE-2024-3400",
                    "description": "A command injection vulnerability in the GlobalProtect feature of PAN-OS software allows an unauthenticated attacker to execute arbitrary OS commands.",
                    "vendor": "palo_alto",
                    "product": "pan_os",
                    "cvss_score": 10.0,
                    "cvss_severity": "CRITICAL",
                    "cwe_id": "CWE-78",
                    "asset_id": "ASSET-PROD-DMZ-01",
                },
                {
                    "cve_id": "CVE-2024-21626",
                    "description": "A process file descriptor leak in runc container runtime allows an attacker to escape container environments and access the host filesystem.",
                    "vendor": "opencontainers",
                    "product": "runc",
                    "cvss_score": 8.6,
                    "cvss_severity": "HIGH",
                    "cwe_id": "CWE-403",
                    "asset_id": "ASSET-PROD-APP-02",
                },
                {
                    "cve_id": "CVE-2024-1086",
                    "description": "A use-after-free vulnerability in the Linux kernel netfilter subsystem allows a local user to cause a denial of service or gain elevated root privileges.",
                    "vendor": "linux",
                    "product": "kernel",
                    "cvss_score": 7.8,
                    "cvss_severity": "HIGH",
                    "cwe_id": "CWE-416",
                    "asset_id": "ASSET-DEV-TEST-01",
                },
                {
                    "cve_id": "CVE-2021-44228",
                    "description": "Apache Log4j2 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints.",
                    "vendor": "apache",
                    "product": "log4j2",
                    "cvss_score": 10.0,
                    "cvss_severity": "CRITICAL",
                    "cwe_id": "CWE-502",
                    "asset_id": "ASSET-PROD-DB-01",
                },
            ]

            for s in seed_cves:
                vuln = VulnerabilityRecord(
                    cve_id=s["cve_id"],
                    description=s["description"],
                    vendor=s["vendor"],
                    product=s["product"],
                    cvss_score=s["cvss_score"],
                    cvss_severity=s["cvss_severity"],
                    cwe_id=s["cwe_id"],
                    source="SEED",
                    status="FETCHED",
                    last_updated_at=time.time(),
                )
                db.add(vuln)
                db.flush()

                epss = epss_client.get_epss(s["cve_id"])
                kev = kev_client.lookup(s["cve_id"])
                ti = ThreatIntelRecord(
                    cve_id=s["cve_id"],
                    epss_score=epss.get("epss_score"),
                    epss_percentile=epss.get("epss_percentile"),
                    is_kev=kev.get("is_kev", False),
                    kev_date_added=kev.get("date_added"),
                    kev_due_date=kev.get("due_date"),
                    ransomware_use=kev.get("known_ransomware_campaign_use", "Unknown"),
                    source=epss.get("source", "FIRST_EPSS_UNAVAILABLE"),
                    status=epss.get("status", "UNAVAILABLE"),
                    fetched_at=epss.get("fetched_at"),
                    last_checked_at=time.time(),
                )
                db.add(ti)

                mapping = VulnerabilityAssetMapping(
                    org_id=DEFAULT_ORG_ID,
                    cve_id=s["cve_id"],
                    asset_id=s["asset_id"],
                    status="OPEN",
                )
                db.add(mapping)

            db.commit()
    except Exception as e:
        db.rollback()
        print(f"[!] Database initialization error: {e}")
    finally:
        db.close()


if __name__ == "__main__":
    init_database()
