import os
import sys
from logging.config import fileConfig
from sqlalchemy import create_engine, inspect, pool, text
from alembic import context

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.app.db.session import (
    DATABASE_URL,
    Base,
    build_postgres_connect_args,
    normalize_database_url,
)
import backend.app.db.models  # noqa: F401 - register all ORM metadata

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

_raw_url = config.get_main_option("sqlalchemy.url") or os.getenv("DATABASE_URL") or DATABASE_URL
_resolved_url = normalize_database_url(_raw_url)
# Escape '%' for Python ConfigParser while passing unescaped URL directly to SQLAlchemy
config.set_main_option("sqlalchemy.url", _resolved_url.replace("%", "%%"))

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=_resolved_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def _ensure_postgres_alembic_version_width(connection) -> None:
    """Ensure PostgreSQL alembic_version.version_num accepts >32-char revision IDs (0007-0009)."""
    if connection.dialect.name != "postgresql":
        return
    insp = inspect(connection)
    if not insp.has_table("alembic_version"):
        connection.execute(
            text(
                "CREATE TABLE alembic_version ("
                "version_num VARCHAR(64) NOT NULL, "
                "CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num))"
            )
        )
    else:
        cols = {c["name"]: c for c in insp.get_columns("alembic_version")}
        vcol = cols.get("version_num")
        vtype = vcol.get("type") if isinstance(vcol, dict) else None
        vlen = getattr(vtype, "length", None)
        if vlen is not None and vlen < 64:
            connection.execute(
                text("ALTER TABLE alembic_version ALTER COLUMN version_num TYPE VARCHAR(64)")
            )
    connection.commit()


def run_migrations_online() -> None:
    engine_kwargs = {"poolclass": pool.NullPool}
    if not _resolved_url.startswith("sqlite"):
        connect_args = build_postgres_connect_args(_resolved_url)
        if connect_args:
            engine_kwargs["connect_args"] = connect_args
    connectable = create_engine(_resolved_url, **engine_kwargs)
    with connectable.connect() as connection:
        _ensure_postgres_alembic_version_width(connection)
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
