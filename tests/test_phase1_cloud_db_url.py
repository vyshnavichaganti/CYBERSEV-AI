import contextlib
import io
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from backend.app.core.config import Settings
from backend.app.db.session import (
    create_database_engine,
    normalize_database_url,
    redact_database_url,
)


class TestPhase1PostgreSQLURLNormalization(unittest.TestCase):
    def test_01_postgres_and_postgresql_schemes_normalized_preserving_all_components(self):
        """Render postgres:// and postgresql:// URLs normalize to postgresql+psycopg:// with credentials, query & SSL intact."""
        raw_pg = "postgres://cybersev:p%40ss%2Bword@dpg-abc123.oregon-postgres.render.com:5432/cybersev_prod?sslmode=require&connect_timeout=10"
        expected = "postgresql+psycopg://cybersev:p%40ss%2Bword@dpg-abc123.oregon-postgres.render.com:5432/cybersev_prod?sslmode=require&connect_timeout=10"
        self.assertEqual(normalize_database_url(raw_pg, environment="production"), expected)

        raw_postgresql = "postgresql://user1:secret@pg-host:5433/appdb?sslmode=verify-full"
        expected_2 = "postgresql+psycopg://user1:secret@pg-host:5433/appdb?sslmode=verify-full"
        self.assertEqual(normalize_database_url(raw_postgresql, environment="production"), expected_2)

        # Case-insensitive schemes
        self.assertEqual(
            normalize_database_url("POSTGRES://u:p@host:5432/db", environment="production"),
            "postgresql+psycopg://u:p@host:5432/db",
        )
        self.assertEqual(
            normalize_database_url("PostgreSQL://u:p@host:5432/db", environment="production"),
            "postgresql+psycopg://u:p@host:5432/db",
        )

        # Unix domain socket query parameter host
        sock_url = "postgresql://cybersev:secret@/cybersev_prod?host=/var/run/postgresql"
        self.assertEqual(
            normalize_database_url(sock_url, environment="production"),
            "postgresql+psycopg://cybersev:secret@/cybersev_prod?host=/var/run/postgresql",
        )

    def test_02_already_normalized_url_never_double_prefixed(self):
        """postgresql+psycopg:// URLs must stay idempotent without double prefixing."""
        already = "postgresql+psycopg://cybersev:pw@host:5432/cybersev_prod?sslmode=require"
        once = normalize_database_url(already, environment="production")
        twice = normalize_database_url(once, environment="production")
        self.assertEqual(once, already)
        self.assertEqual(twice, already)
        self.assertNotIn("+psycopg+psycopg", twice)

    def test_03_sqlite_works_in_development_and_blocked_in_production(self):
        """SQLite URLs work unchanged in development/test and are strictly rejected in production."""
        dev_sqlite = "sqlite:///./data/test_isolated.db?mode=ro"
        self.assertEqual(normalize_database_url(dev_sqlite, environment="development"), dev_sqlite)
        self.assertEqual(normalize_database_url("sqlite:///:memory:", environment="development"), "sqlite:///:memory:")

        # Empty/missing falls back to SQLite in development only
        default_dev = normalize_database_url(None, environment="development", default_sqlite_path="D:/tmp/dev.db")
        self.assertEqual(default_dev, "sqlite:///D:/tmp/dev.db")

        # Strict production refuses missing DATABASE_URL and SQLite DATABASE_URL
        with patch.dict(os.environ, {"ALLOW_INSECURE_DEV_DEFAULTS": "false"}, clear=False):
            with self.assertRaises(ValueError):
                normalize_database_url(None, environment="production")
            with self.assertRaises(ValueError):
                normalize_database_url("", environment="production")
            with self.assertRaises(ValueError):
                normalize_database_url("sqlite:///./data/cybersev.db", environment="production")

            # Settings.validate_configuration rejects explicit SQLite DATABASE_URL in production
            with patch.dict(
                os.environ,
                {
                    "ENVIRONMENT": "production",
                    "ALLOW_INSECURE_DEV_DEFAULTS": "false",
                    "JWT_SECRET_KEY": "a-very-strong-production-secret-key-with-more-than-32-chars",
                    "CORS_ALLOWED_ORIGINS": "https://frontend.example.com",
                    "DATABASE_URL": "sqlite:///./data/cybersev.db",
                },
                clear=False,
            ):
                with self.assertRaises(ValueError):
                    Settings.from_env().validate_configuration()

    def test_04_malformed_and_unsupported_urls_fail_safely_without_leaking_credentials(self):
        """Unsupported schemes and malformed URLs raise clear ValueError without exposing secrets."""
        secret_pw = "UltraSecretPassword98765!"
        bad_urls = [
            f"mysql://admin:{secret_pw}@db.example.com:3306/app",
            f"postgresql+psycopg2://admin:{secret_pw}@db.example.com:5432/app",
            "not-a-database-url",
            "sqlite://",
            "sqlite:///",
            f"postgres://admin:{secret_pw}@db.example.com:5432",
            f"postgres://admin:{secret_pw}@:5432/app",
            f"postgres://admin:{secret_pw}@db.example.com:notaport/app",
        ]
        for bad in bad_urls:
            with self.subTest(bad=redact_database_url(bad)):
                with self.assertRaises(ValueError) as ctx:
                    normalize_database_url(bad, environment="development")
                self.assertNotIn(secret_pw, str(ctx.exception))

        redacted = redact_database_url(f"postgres://cybersev:{secret_pw}@host:5432/db?sslmode=require")
        self.assertNotIn(secret_pw, redacted)
        self.assertIn("***@host:5432/db", redacted)

    def test_05_engine_and_alembic_offline_postgresql_compilation_through_0009(self):
        """Engine creation and Alembic offline Postgres DDL through 0009 work from postgres:// with %40 passwords."""
        pg_url = "postgres://cybersev:p%40ss%2B123@dpg-internal:5432/cybersev_prod?sslmode=require"
        eng = create_database_engine(pg_url)
        try:
            self.assertEqual(eng.dialect.name, "postgresql")
            self.assertEqual(eng.dialect.driver, "psycopg")
        finally:
            eng.dispose()

        # Verify Alembic offline PostgreSQL compilation for 0009 (via env.py ConfigParser '%' safety)
        # Note: historical 0001-0008 use sa.inspect(bind) which requires an online connection,
        # while Base.metadata + 0009 compile cleanly in offline PostgreSQL mode.
        from sqlalchemy.dialects import postgresql
        from backend.app.db.session import Base
        import backend.app.db.models  # noqa: F401

        table_ddls = "\n".join(
            str(sa.schema.CreateTable(tbl).compile(dialect=postgresql.dialect()))
            for tbl in Base.metadata.sorted_tables
        )
        self.assertIn("CREATE TABLE organizations", table_ddls)
        self.assertIn("CREATE TABLE threat_intel", table_ddls)
        self.assertNotIn("DEFAULT 0.01", table_ddls)

        sql_buf = io.StringIO()
        cfg = Config(os.path.abspath("alembic.ini"))
        cfg.set_main_option("sqlalchemy.url", pg_url.replace("%", "%%"))
        with patch.dict(os.environ, {"ENVIRONMENT": "production", "ALLOW_INSECURE_DEV_DEFAULTS": "false"}, clear=False):
            with contextlib.redirect_stdout(sql_buf):
                command.upgrade(cfg, "0008_fm08b_canonicalization_version:0009_fm14_remove_epss_server_default", sql=True)

        ddl = sql_buf.getvalue()
        self.assertIn("ALTER TABLE threat_intel ALTER COLUMN epss_score DROP DEFAULT", ddl)
        self.assertIn("0009_fm14_remove_epss_server_default", ddl)

    def test_06_isolated_sqlite_migration_through_0009(self):
        """Temp SQLite database migrates 0001 -> 0009, removes epss_score default, and keeps downgrade clean."""
        fd, db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            cfg = Config(os.path.abspath("alembic.ini"))
            cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path}")
            command.upgrade(cfg, "head")

            conn = sqlite3.connect(db_path)
            cols = conn.execute("PRAGMA table_info(threat_intel)").fetchall()
            ver = conn.execute("SELECT version_num FROM alembic_version").fetchone()[0]
            conn.execute("INSERT INTO vulnerabilities (cve_id, description) VALUES ('CVE-2026-88888', 'test')")
            conn.execute("INSERT INTO threat_intel (cve_id) VALUES ('CVE-2026-88888')")
            row = conn.execute("SELECT epss_score FROM threat_intel WHERE cve_id='CVE-2026-88888'").fetchone()
            conn.close()

            self.assertEqual(ver, "0009_fm14_remove_epss_server_default")
            epss_col = next(c for c in cols if c[1] == "epss_score")
            self.assertEqual(epss_col[3], 0)
            self.assertIsNone(epss_col[4])
            self.assertIsNone(row[0])

            command.downgrade(cfg, "0008_fm08b_canonicalization_version")
            command.upgrade(cfg, "head")
        finally:
            if os.path.exists(db_path):
                os.remove(db_path)


if __name__ == "__main__":
    unittest.main()
