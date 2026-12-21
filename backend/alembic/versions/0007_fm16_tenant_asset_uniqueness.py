"""FM-16: Organization-scoped asset uniqueness (Composite PK org_id, asset_id) & active partial unique indexes.

Revision ID: 0007_fm16_tenant_asset_uniqueness
Revises: 0006_fm08_audit_certificates
Create Date: 2026-12-10
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = "0007_fm16_tenant_asset_uniqueness"
down_revision: Union[str, Sequence[str], None] = "0006_fm08_audit_certificates"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_index(inspector, table: str, idx: str) -> bool:
    return any(i["name"] == idx for i in inspector.get_indexes(table))


def _drop_asset_fks_postgres(bind, table: str) -> None:
    inspector = sa.inspect(bind)
    for fk in inspector.get_foreign_keys(table):
        if fk.get("referred_table") == "assets" and fk.get("name"):
            op.drop_constraint(fk["name"], table, type_="foreignkey")


def _clone_table_without_asset_constraints(
    bind,
    table_name: str,
    *,
    drop_pk: bool = False,
    drop_asset_fks: bool = False,
) -> sa.Table:
    """Builds a detached Table copy stripped of old SQLite unnamed PK / single-col asset FKs."""
    src_md = sa.MetaData()
    src_tbl = sa.Table(table_name, src_md, autoload_with=bind)
    dst_md = sa.MetaData()

    new_cols = []
    for col in src_tbl.columns:
        c = sa.Column(
            col.name,
            col.type,
            primary_key=(False if drop_pk else col.primary_key),
            nullable=col.nullable,
            autoincrement=col.autoincrement,
            server_default=col.server_default,
        )
        new_cols.append(c)

    new_constraints = []
    for con in src_tbl.constraints:
        if drop_pk and isinstance(con, sa.PrimaryKeyConstraint):
            continue
        if drop_asset_fks and isinstance(con, sa.ForeignKeyConstraint) and con.referred_table.name == "assets":
            continue
        if isinstance(con, sa.PrimaryKeyConstraint):
            new_constraints.append(sa.PrimaryKeyConstraint(*[c.name for c in con.columns], name=con.name))
        elif isinstance(con, sa.UniqueConstraint):
            new_constraints.append(sa.UniqueConstraint(*[c.name for c in con.columns], name=con.name))
        elif isinstance(con, sa.ForeignKeyConstraint):
            new_constraints.append(
                sa.ForeignKeyConstraint(
                    [c.name for c in con.columns],
                    [f"{con.referred_table.name}.{e.column.name}" for e in con.elements],
                    name=con.name,
                    ondelete=con.ondelete,
                    onupdate=con.onupdate,
                    deferrable=con.deferrable,
                    initially=con.initially,
                )
            )
        elif isinstance(con, sa.CheckConstraint):
            new_constraints.append(sa.CheckConstraint(con.sqltext, name=con.name))

    return sa.Table(table_name, dst_md, *(new_cols + new_constraints))


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    inspector = sa.inspect(bind)

    if dialect == "sqlite":
        bind.execute(sa.text("PRAGMA foreign_keys=OFF"))
        try:
            clean_assets = _clone_table_without_asset_constraints(bind, "assets", drop_pk=True)
            with op.batch_alter_table("assets", copy_from=clean_assets, recreate="always") as batch_op:
                batch_op.create_primary_key("pk_assets_org_asset", ["org_id", "asset_id"])

            inspector = sa.inspect(bind)
            if not _has_index(inspector, "assets", "uq_assets_org_active_name"):
                op.create_index(
                    "uq_assets_org_active_name",
                    "assets",
                    ["org_id", "asset_name"],
                    unique=True,
                    sqlite_where=sa.text("status != 'ARCHIVED'"),
                )
            if not _has_index(inspector, "assets", "uq_assets_org_active_hostname"):
                op.create_index(
                    "uq_assets_org_active_hostname",
                    "assets",
                    ["org_id", "hostname"],
                    unique=True,
                    sqlite_where=sa.text("status != 'ARCHIVED' AND hostname IS NOT NULL"),
                )

            clean_vam = _clone_table_without_asset_constraints(
                bind, "vulnerability_asset_mapping", drop_asset_fks=True
            )
            with op.batch_alter_table(
                "vulnerability_asset_mapping", copy_from=clean_vam, recreate="always"
            ) as batch_op:
                batch_op.create_foreign_key(
                    "fk_vam_org_asset",
                    "assets",
                    ["org_id", "asset_id"],
                    ["org_id", "asset_id"],
                    ondelete="CASCADE",
                )

            for tbl, fk_name in (
                ("ingestion_jobs", "fk_ing_jobs_org_asset"),
                ("sbom_documents", "fk_sbom_docs_org_asset"),
                ("sbom_components", "fk_sbom_comps_org_asset"),
                ("findings", "fk_findings_org_asset"),
            ):
                clean_child = _clone_table_without_asset_constraints(bind, tbl, drop_asset_fks=True)
                with op.batch_alter_table(tbl, copy_from=clean_child, recreate="always") as batch_op:
                    batch_op.create_foreign_key(
                        fk_name,
                        "assets",
                        ["org_id", "asset_id"],
                        ["org_id", "asset_id"],
                        ondelete="NO ACTION",
                        deferrable=True,
                        initially="DEFERRED",
                    )
        finally:
            bind.execute(sa.text("PRAGMA foreign_keys=ON"))
        fk_violations = bind.execute(sa.text("PRAGMA foreign_key_check")).fetchall()
        if fk_violations:
            raise RuntimeError(f"Foreign key check failed after FM-16 migration: {fk_violations}")
    else:
        for tbl in (
            "vulnerability_asset_mapping",
            "ingestion_jobs",
            "sbom_documents",
            "sbom_components",
            "findings",
        ):
            _drop_asset_fks_postgres(bind, tbl)

        pk_info = inspector.get_pk_constraint("assets")
        if pk_info and pk_info.get("name"):
            op.drop_constraint(pk_info["name"], "assets", type_="primary")
        op.create_primary_key("pk_assets_org_asset", "assets", ["org_id", "asset_id"])

        inspector = sa.inspect(bind)
        if not _has_index(inspector, "assets", "uq_assets_org_active_name"):
            op.create_index(
                "uq_assets_org_active_name",
                "assets",
                ["org_id", "asset_name"],
                unique=True,
                postgresql_where=sa.text("status != 'ARCHIVED'"),
            )
        if not _has_index(inspector, "assets", "uq_assets_org_active_hostname"):
            op.create_index(
                "uq_assets_org_active_hostname",
                "assets",
                ["org_id", "hostname"],
                unique=True,
                postgresql_where=sa.text("status != 'ARCHIVED' AND hostname IS NOT NULL"),
            )

        op.create_foreign_key(
            "fk_vam_org_asset",
            "vulnerability_asset_mapping",
            "assets",
            ["org_id", "asset_id"],
            ["org_id", "asset_id"],
            ondelete="CASCADE",
        )
        for tbl, fk_name in (
            ("ingestion_jobs", "fk_ing_jobs_org_asset"),
            ("sbom_documents", "fk_sbom_docs_org_asset"),
            ("sbom_components", "fk_sbom_comps_org_asset"),
            ("findings", "fk_findings_org_asset"),
        ):
            op.create_foreign_key(
                fk_name,
                tbl,
                "assets",
                ["org_id", "asset_id"],
                ["org_id", "asset_id"],
                ondelete="NO ACTION",
                deferrable=True,
                initially="DEFERRED",
            )


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    dup_count = bind.execute(
        sa.text("SELECT COUNT(*) FROM (SELECT asset_id FROM assets GROUP BY asset_id HAVING COUNT(*) > 1) AS d")
    ).scalar()
    if dup_count:
        raise RuntimeError(
            "Cannot downgrade FM-16 while multiple organizations share identical asset_id values."
        )

    if dialect == "sqlite":
        bind.execute(sa.text("PRAGMA foreign_keys=OFF"))
        try:
            for idx in ("uq_assets_org_active_hostname", "uq_assets_org_active_name"):
                if _has_index(sa.inspect(bind), "assets", idx):
                    op.drop_index(idx, table_name="assets")

            clean_assets = _clone_table_without_asset_constraints(bind, "assets", drop_pk=True)
            with op.batch_alter_table("assets", copy_from=clean_assets, recreate="always") as batch_op:
                batch_op.create_primary_key("pk_assets_asset_id", ["asset_id"])

            clean_vam = _clone_table_without_asset_constraints(
                bind, "vulnerability_asset_mapping", drop_asset_fks=True
            )
            with op.batch_alter_table(
                "vulnerability_asset_mapping", copy_from=clean_vam, recreate="always"
            ) as batch_op:
                batch_op.create_foreign_key(
                    "fk_vam_asset_id", "assets", ["asset_id"], ["asset_id"], ondelete="CASCADE"
                )

            for tbl, fk_name in (
                ("ingestion_jobs", "fk_ing_jobs_asset_id"),
                ("sbom_documents", "fk_sbom_docs_asset_id"),
                ("sbom_components", "fk_sbom_comps_asset_id"),
                ("findings", "fk_findings_asset_id"),
            ):
                clean_child = _clone_table_without_asset_constraints(bind, tbl, drop_asset_fks=True)
                with op.batch_alter_table(tbl, copy_from=clean_child, recreate="always") as batch_op:
                    batch_op.create_foreign_key(
                        fk_name, "assets", ["asset_id"], ["asset_id"], ondelete="SET NULL"
                    )
        finally:
            bind.execute(sa.text("PRAGMA foreign_keys=ON"))
        fk_violations = bind.execute(sa.text("PRAGMA foreign_key_check")).fetchall()
        if fk_violations:
            raise RuntimeError(f"Foreign key check failed after FM-16 downgrade: {fk_violations}")
    else:
        for tbl in (
            "vulnerability_asset_mapping",
            "ingestion_jobs",
            "sbom_documents",
            "sbom_components",
            "findings",
        ):
            _drop_asset_fks_postgres(bind, tbl)

        for idx in ("uq_assets_org_active_hostname", "uq_assets_org_active_name"):
            if _has_index(sa.inspect(bind), "assets", idx):
                op.drop_index(idx, table_name="assets")

        pk_info = sa.inspect(bind).get_pk_constraint("assets")
        if pk_info and pk_info.get("name"):
            op.drop_constraint(pk_info["name"], "assets", type_="primary")
        op.create_primary_key("pk_assets_asset_id", "assets", ["asset_id"])

        op.create_foreign_key(
            "fk_vam_asset_id",
            "vulnerability_asset_mapping",
            "assets",
            ["asset_id"],
            ["asset_id"],
            ondelete="CASCADE",
        )
        for tbl, fk_name in (
            ("ingestion_jobs", "fk_ing_jobs_asset_id"),
            ("sbom_documents", "fk_sbom_docs_asset_id"),
            ("sbom_components", "fk_sbom_comps_asset_id"),
            ("findings", "fk_findings_asset_id"),
        ):
            op.create_foreign_key(
                fk_name, tbl, "assets", ["asset_id"], ["asset_id"], ondelete="SET NULL"
            )
