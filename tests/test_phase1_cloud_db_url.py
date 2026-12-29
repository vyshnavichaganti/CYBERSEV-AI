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

from sqlalchemy.engine import make_url

from backend.app.core.config import Settings
from backend.app.db.init_db import init_database, run_alembic_migrations
from backend.app.db.session import (
    build_postgres_connect_args,
    create_database_engine,
    get_postgres_engine_kwargs,
    is_supabase_database_url,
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

    def test_07_supabase_session_pooler_and_transaction_pooler_defaults(self):
        """Supabase Session/Transaction Pooler URIs get safe Free-tier pool defaults, SSL require, and prepared-statement safety."""
        session_uri = "postgresql://postgres.projref123:p%40ss%2B99@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
        normalized = normalize_database_url(session_uri, environment="production")
        self.assertEqual(
            normalized,
            "postgresql+psycopg://postgres.projref123:p%40ss%2B99@aws-0-ap-south-1.pooler.supabase.com:5432/postgres",
        )
        self.assertTrue(is_supabase_database_url(normalized))

        with patch.dict(os.environ, {}, clear=False):
            for key in ("DB_POOL_SIZE", "DB_MAX_OVERFLOW", "DB_POOL_RECYCLE_SECONDS", "DB_DISABLE_PREPARED_STATEMENTS"):
                os.environ.pop(key, None)

            kw = get_postgres_engine_kwargs(normalized)
            self.assertEqual(kw["pool_size"], 5)
            self.assertEqual(kw["max_overflow"], 5)
            self.assertEqual(kw["pool_recycle"], 300)
            self.assertTrue(kw["pool_pre_ping"])
            self.assertEqual(kw["connect_args"], {"sslmode": "require"})

            # Transaction pooler port 6543 disables psycopg server-side prepared statements automatically
            tx_uri = normalize_database_url(
                "postgresql://postgres.projref123:pw@aws-0-ap-south-1.pooler.supabase.com:6543/postgres?sslmode=verify-full",
                environment="production",
            )
            tx_args = build_postgres_connect_args(tx_uri)
            self.assertEqual(tx_args, {"prepare_threshold": None})

            # Non-Supabase PostgreSQL retains (10, 20, 1800) defaults without injecting sslmode
            local_pg = normalize_database_url("postgresql://postgres:pw@127.0.0.1:5432/postgres", environment="production")
            self.assertFalse(is_supabase_database_url(local_pg))
            local_kw = get_postgres_engine_kwargs(local_pg)
            self.assertEqual(local_kw["pool_size"], 10)
            self.assertEqual(local_kw["max_overflow"], 20)
            self.assertEqual(local_kw["pool_recycle"], 1800)
            self.assertNotIn("connect_args", local_kw)

            # Engine initializes cleanly with psycopg driver
            eng = create_database_engine(session_uri)
            try:
                self.assertEqual(eng.dialect.name, "postgresql")
                self.assertEqual(eng.dialect.driver, "psycopg")
            finally:
                eng.dispose()

    def test_08_render_production_env_vars_match_backend_config(self):
        """Exact Render production variable names validate cleanly, consume independent JWT/HMAC keys, and default AUDIT_HMAC_KEY_ID='k1'."""
        dummy_jwt = "test-placeholder-jwt-secret-key-at-least-32-chars-001"
        dummy_hmac = "test-placeholder-audit-hmac-secret-at-least-32-chars-002"
        sb_uri = "postgresql://postgres.projref123:pw@aws-0-us-east-1.pooler.supabase.com:5432/postgres"
        env_patch = {
            "DATABASE_URL": sb_uri,
            "ENVIRONMENT": "production",
            "ENABLE_API_DOCS": "false",
            "ENABLE_HSTS": "true",
            "CORS_ALLOWED_ORIGINS": "https://cybersev-ai.vercel.app",
            "ALLOWED_HOSTS": "cybersev-ai-backend.onrender.com",
            "TRUST_PROXY_HEADERS": "false",
            "JWT_SECRET_KEY": dummy_jwt,
            "AUDIT_HMAC_KEY": dummy_hmac,
        }
        with patch.dict(os.environ, env_patch, clear=False):
            os.environ.pop("AUDIT_HMAC_KEY_ID", None)
            os.environ.pop("ALLOW_INSECURE_DEV_DEFAULTS", None)
            cfg = Settings.from_env()
            cfg.validate_configuration()
            self.assertEqual(cfg.ENVIRONMENT, "production")
            self.assertFalse(cfg.ENABLE_API_DOCS)
            self.assertTrue(cfg.ENABLE_HSTS)
            self.assertFalse(cfg.TRUST_PROXY_HEADERS)
            self.assertEqual(cfg.ALLOWED_ORIGINS, ["https://cybersev-ai.vercel.app"])
            self.assertIn("cybersev-ai-backend.onrender.com", cfg.ALLOWED_HOSTS)
            self.assertEqual(cfg.JWT_SECRET_KEY, dummy_jwt)
            self.assertEqual(cfg.AUDIT_HMAC_KEY, dummy_hmac)
            self.assertEqual(cfg.AUDIT_HMAC_KEY_ID, "k1")
            self.assertEqual(cfg.get_audit_keyring(), {"k1": dummy_hmac})

    def test_09_raw_and_encoded_passwords_with_special_characters_and_redaction(self):
        """
        Supabase Session Pooler URLs with unencoded or encoded @, :, /, #, %, ?, [ ]
        in passwords normalize cleanly, preserve exact password for SQLAlchemy/psycopg,
        and never leak password fragments in error messages or redaction output.
        """
        raw_passwords = [
            "p@ssword",
            "p:ssword",
            "p/ssword",
            "p#ssword",
            "p%ssword",
            "p?ssword",
            "p[ss]word",
            "mix@:/#%?![1]pw",
        ]
        for pw in raw_passwords:
            raw_uri = (
                f"postgresql://postgres.projref123:{pw}"
                "@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require"
            )
            with self.subTest(raw_pw=pw):
                normalized = normalize_database_url(raw_uri, environment="production")
                parsed_sa = make_url(normalized)
                self.assertEqual(parsed_sa.username, "postgres.projref123")
                self.assertEqual(parsed_sa.password, pw)
                self.assertEqual(parsed_sa.host, "aws-0-ap-south-1.pooler.supabase.com")
                self.assertEqual(parsed_sa.port, 5432)
                self.assertTrue(is_supabase_database_url(raw_uri))
                self.assertTrue(is_supabase_database_url(normalized))

                # Engine creation and psycopg conninfo parsing both succeed cleanly
                eng = create_database_engine(raw_uri)
                try:
                    self.assertEqual(eng.url.password, pw)
                finally:
                    eng.dispose()

                # Redaction must strip ALL password characters even when '@' appears inside password
                redacted = redact_database_url(raw_uri)
                self.assertEqual(
                    redacted,
                    "postgresql://***@aws-0-ap-south-1.pooler.supabase.com:5432/postgres",
                )
                for fragment in (pw, "ssword", "projref123"):
                    self.assertNotIn(fragment, redacted)

        # Already percent-encoded password with @, :, /, #, % must NOT be double-encoded
        encoded_uri = (
            "postgresql://postgres.projref123:a%40b%3Ac%2Fd%23e%25f"
            "@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
        )
        norm_enc = normalize_database_url(encoded_uri, environment="production")
        self.assertIn(":a%40b%3Ac%2Fd%23e%25f@", norm_enc)
        self.assertEqual(make_url(norm_enc).password, "a@b:c/d#e%f")

        # Malformed host with '@' inside password still rejects safely without leaking credentials
        secret_at_pw = "Top@Secret/With#Symbols"
        bad_with_at = f"postgresql://postgres.projref:{secret_at_pw}@bad-host:notaport/postgres"
        with self.assertRaises(ValueError) as ctx:
            normalize_database_url(bad_with_at, environment="production")
        self.assertNotIn(secret_at_pw, str(ctx.exception))
        self.assertNotIn("Top", str(ctx.exception))
        self.assertNotIn("With#Symbols", str(ctx.exception))

    def test_10_startup_init_database_runs_alembic_migrations_idempotently(self):
        """
        Startup init_database(run_migrations=True) executes Alembic upgrade through 0009
        before API startup even when invoked directly without Docker entrypoint CMD.
        """
        fd, db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        eng = None
        try:
            db_url = f"sqlite:///{db_path}"
            eng = create_database_engine(db_url)
            sf = sa.orm.sessionmaker(autocommit=False, autoflush=False, bind=eng)

            # Call init_database with explicit run_migrations=True and seed_demo_data=False
            init_database(session_factory=sf, target_engine=eng, seed_demo_data=False, run_migrations=True)
            # Re-running must remain cleanly idempotent
            run_alembic_migrations(eng)

            conn = sqlite3.connect(db_path)
            ver = conn.execute("SELECT version_num FROM alembic_version").fetchone()[0]
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            conn.close()

            self.assertEqual(ver, "0009_fm14_remove_epss_server_default")
            self.assertIn("organizations", tables)
            self.assertIn("findings", tables)
            self.assertIn("audit_certificates", tables)
        finally:
            if eng is not None:
                eng.dispose()
            if os.path.exists(db_path):
                os.remove(db_path)


if __name__ == "__main__":
    unittest.main()
