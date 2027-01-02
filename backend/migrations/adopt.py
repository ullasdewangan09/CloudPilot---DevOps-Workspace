"""
Safe Database Inspection & Existing Schema Adoption for CloudPilot.

Handles:
1. Fresh empty databases -> `alembic upgrade head`
2. Already Alembic-managed databases -> `alembic upgrade head` + drift check
3. Complete untracked databases matching baseline -> verified `alembic stamp 0001_baseline`
4. Partially initialized databases (e.g., legacy Auth + cloud_accounts DBs with existing rows)
   -> verifies existing tables have zero structural divergence, creates ONLY missing tables
      in dependency order inside a transaction, re-verifies 100% schema parity against
      unified ORM metadata, and only then stamps `0001_baseline` (preserving all existing rows).
5. Divergent schemas -> refuses to stamp or overwrite and reports exact diffs.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Any, List, Optional, Sequence
from urllib.parse import urlparse

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import MetaData, create_engine, inspect, text
from sqlalchemy.engine import Engine

from backend.migrations.metadata import REPO_ROOT, get_unified_metadata

BASELINE_REVISION = "0001_baseline"


@dataclass
class DatabaseAdoptionReport:
    state: str
    database_name: str
    existing_tables: List[str]
    missing_tables: List[str]
    extra_tables: List[str]
    alembic_revisions: List[str]
    existing_table_diffs: List[str]
    action_taken: str


def _safe_db_name(engine: Engine) -> str:
    return engine.url.database or urlparse(str(engine.url)).path.lstrip("/") or "<unknown>"


def _extract_diff_table_name(diff_item: Any) -> Optional[str]:
    """Extract affected table name from an Alembic compare_metadata diff tuple/list."""
    if isinstance(diff_item, list) and diff_item:
        first = diff_item[0]
        if isinstance(first, tuple) and len(first) >= 3 and isinstance(first[2], str):
            return first[2]
    if isinstance(diff_item, tuple):
        op_name = diff_item[0] if diff_item else None
        if op_name in ("add_table", "remove_table") and len(diff_item) >= 2:
            tbl = diff_item[1]
            return getattr(tbl, "name", None)
        if op_name in ("add_index", "remove_index", "add_constraint", "remove_constraint", "add_fk", "remove_fk"):
            obj = diff_item[1]
            tbl = getattr(obj, "table", None)
            if tbl is not None:
                return getattr(tbl, "name", None)
        if op_name in ("add_column", "remove_column") and len(diff_item) >= 3:
            return diff_item[2]
    return None


def inspect_database_state(
    engine: Engine,
    target_metadata: Optional[MetaData] = None,
) -> DatabaseAdoptionReport:
    """Inspect live PostgreSQL schema and classify whether it is safe for migration/adoption."""
    metadata = target_metadata or get_unified_metadata()
    expected_tables = set(metadata.tables.keys())
    db_name = _safe_db_name(engine)

    with engine.connect() as conn:
        insp = inspect(conn)
        live_tables = set(insp.get_table_names())

        has_alembic = "alembic_version" in live_tables
        app_live_tables = live_tables - {"alembic_version"}

        revisions: List[str] = []
        if has_alembic:
            rows = conn.execute(text("SELECT version_num FROM alembic_version")).fetchall()
            revisions = [r[0] for r in rows if r and r[0]]

        missing_tables = sorted(expected_tables - app_live_tables)
        extra_tables = sorted(app_live_tables - expected_tables)
        existing_expected = sorted(expected_tables & app_live_tables)

        mc = MigrationContext.configure(
            conn,
            opts={"compare_type": True, "compare_server_default": True},
        )
        all_diffs = compare_metadata(mc, metadata)

    # Filter out expected additions on tables that don't exist yet when classifying existing tables
    missing_set = set(missing_tables)
    existing_table_diffs: List[str] = []
    for diff in all_diffs:
        tbl_name = _extract_diff_table_name(diff)
        if tbl_name and tbl_name in missing_set:
            continue
        # Report any diff affecting an existing expected table or extra table
        existing_table_diffs.append(repr(diff))

    if revisions:
        state = "already_managed" if not existing_table_diffs and not missing_tables else "already_managed_with_pending_changes"
    elif not app_live_tables:
        state = "empty"
    elif not missing_tables and not existing_table_diffs:
        state = "complete_untracked"
    elif missing_tables and existing_expected and not existing_table_diffs:
        state = "partial_untracked"
    else:
        state = "divergent_schema"

    return DatabaseAdoptionReport(
        state=state,
        database_name=db_name,
        existing_tables=existing_expected,
        missing_tables=missing_tables,
        extra_tables=extra_tables,
        alembic_revisions=revisions,
        existing_table_diffs=existing_table_diffs,
        action_taken="none",
    )


def build_alembic_config(database_url: Optional[str] = None) -> Config:
    """Create an Alembic Config bound to repo root `alembic.ini`."""
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "backend" / "migrations"))
    if database_url:
        cfg.attributes["database_url"] = database_url
        cfg.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return cfg


def adopt_or_migrate_database(
    database_url: str,
    *,
    reconcile_partial: bool = False,
    dry_run: bool = False,
    target_metadata: Optional[MetaData] = None,
) -> DatabaseAdoptionReport:
    """
    Safely migrate a fresh database or adopt an existing verified database into Alembic
    without dropping or modifying existing table rows.
    """
    metadata = target_metadata or get_unified_metadata()
    engine = create_engine(database_url, pool_pre_ping=True)
    cfg = build_alembic_config(database_url)

    try:
        report = inspect_database_state(engine, metadata)

        if report.state == "divergent_schema":
            raise RuntimeError(
                f"Refusing Alembic adoption on database '{report.database_name}': "
                f"detected structural differences on existing tables: {report.existing_table_diffs}"
            )

        if report.state == "already_managed":
            if dry_run:
                report.action_taken = "dry_run:already_up_to_date"
                return report
            command.upgrade(cfg, "head")
            report.action_taken = "verified_and_upgraded"
            return report

        if report.state == "already_managed_with_pending_changes":
            if dry_run:
                report.action_taken = "dry_run:would_upgrade_head"
                return report
            command.upgrade(cfg, "head")
            report.action_taken = "upgraded_to_head"
            return report

        if report.state == "empty":
            if dry_run:
                report.action_taken = "dry_run:would_upgrade_head_on_empty_db"
                return report
            command.upgrade(cfg, "head")
            report.action_taken = f"migrated_empty_to_{BASELINE_REVISION}"
            return report

        if report.state == "complete_untracked":
            # Only stamp after compare_metadata confirmed 0 diffs above
            if dry_run:
                report.action_taken = f"dry_run:would_stamp_{BASELINE_REVISION}"
                return report
            command.stamp(cfg, BASELINE_REVISION)
            report.action_taken = f"verified_and_stamped_{BASELINE_REVISION}"
            return report

        if report.state == "partial_untracked":
            if not reconcile_partial:
                raise RuntimeError(
                    f"Database '{report.database_name}' is partially initialized "
                    f"(existing={report.existing_tables}, missing={report.missing_tables}). "
                    "Pass --reconcile-partial (or reconcile_partial=True) to create only missing "
                    "baseline tables safely while preserving existing rows, then verify & stamp."
                )

            if dry_run:
                report.action_taken = (
                    f"dry_run:would_create_{len(report.missing_tables)}_missing_tables_and_stamp_{BASELINE_REVISION}"
                )
                return report

            # Create ONLY missing tables inside an explicit transaction without dropping/altering existing ones
            missing_table_objs = [
                tbl for tbl in metadata.sorted_tables if tbl.name in set(report.missing_tables)
            ]
            with engine.begin() as conn:
                metadata.create_all(bind=conn, tables=missing_table_objs, checkfirst=True)

            # Re-verify complete parity before stamping
            post_report = inspect_database_state(engine, metadata)
            if post_report.missing_tables or post_report.existing_table_diffs:
                raise RuntimeError(
                    f"Post-reconciliation verification failed on '{report.database_name}': "
                    f"missing={post_report.missing_tables}, diffs={post_report.existing_table_diffs}. "
                    "Refusing to stamp Alembic revision."
                )

            command.stamp(cfg, BASELINE_REVISION)
            report.action_taken = (
                f"created_{len(report.missing_tables)}_missing_tables_verified_and_stamped_{BASELINE_REVISION}"
            )
            return report

        raise RuntimeError(f"Unhandled database adoption state: {report.state}")
    finally:
        engine.dispose()
