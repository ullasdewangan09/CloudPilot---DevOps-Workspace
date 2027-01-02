"""
Unified Alembic Migration, Schema Parity & Database Adoption Tests — Phase 3D.2C.

All database tests execute strictly inside isolated ephemeral PostgreSQL schemas
within `cloudpilot_test` (using `?options=-csearch_path=<sandbox>`) so `public`
suite tables and `CloudPilot` dev database are never impacted.
"""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect, text

from backend.migrations.adopt import (
    BASELINE_REVISION,
    adopt_or_migrate_database,
    build_alembic_config,
    inspect_database_state,
)
from backend.migrations.metadata import REPO_ROOT, get_unified_metadata, resolve_database_url
from tests.conftest import TEST_DB_URL, test_engine


def _schema_url(base_url: str, schema_name: str) -> str:
    parsed = urlparse(base_url)
    query_items = [(k, v) for k, v in parse_qsl(parsed.query) if k != "options"]
    query_items.append(("options", f"-csearch_path={schema_name}"))
    return urlunparse(parsed._replace(query=urlencode(query_items)))


@contextmanager
def isolated_postgres_schema():
    """Create a disposable PostgreSQL schema inside cloudpilot_test and drop on exit."""
    with test_engine.connect() as conn:
        assert conn.execute(text("SELECT current_database();")).scalar() == "cloudpilot_test"

    schema_name = f"mig_sandbox_{uuid.uuid4().hex[:12]}"
    with test_engine.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema_name}"'))

    url = _schema_url(TEST_DB_URL, schema_name)
    eng = create_engine(url, pool_pre_ping=True)
    try:
        yield schema_name, url, eng
    finally:
        eng.dispose()
        with test_engine.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))


def test_unified_metadata_includes_all_20_tables_without_duplicates():
    metadata = get_unified_metadata()
    expected = {
        "users",
        "user_social_links",
        "oauth_flow_states",
        "oauth_exchange_codes",
        "workspaces",
        "workspace_members",
        "workspace_audit_logs",
        "cloud_accounts",
        "cloud_resources",
        "cloud_sync_jobs",
        "cloud_worker_heartbeats",
        "cloud_resource_relationships",
        "cloud_infrastructure_insights",
        "cloud_security_findings",
        "cloud_cost_records",
        "cost_sync_jobs",
        "budgets",
        "infrastructure_audit_runs",
        "infrastructure_resource_snapshots",
        "infrastructure_drift_events",
    }
    assert set(metadata.tables.keys()) == expected
    assert "workspace_id" in {c.name for c in metadata.tables["cloud_accounts"].columns}
    assert "email" in {c.name for c in metadata.tables["users"].columns}


def test_fresh_migration_check_idempotency_and_downgrade():
    metadata = get_unified_metadata()
    with isolated_postgres_schema() as (schema_name, sandbox_url, sandbox_engine):
        pre_report = inspect_database_state(sandbox_engine, metadata)
        assert pre_report.state == "empty"

        cfg = build_alembic_config(sandbox_url)
        command.upgrade(cfg, "head")

        # Repeated invocation must succeed idempotently
        command.upgrade(cfg, "head")

        # Alembic autogenerate drift check and current revision inspection must pass
        command.check(cfg)
        command.current(cfg)

        post_report = inspect_database_state(sandbox_engine, metadata)
        assert post_report.state == "already_managed"
        assert post_report.alembic_revisions == [BASELINE_REVISION]
        assert post_report.missing_tables == []
        assert post_report.existing_table_diffs == []

        # Verify GIN, partial, FK, unique, and check constraints were created
        with sandbox_engine.connect() as conn:
            insp = inspect(conn)
            cr_indexes = {idx["name"] for idx in insp.get_indexes("cloud_resources")}
            assert "ix_cloud_resources_tags" in cr_indexes

            sync_indexes = {idx["name"] for idx in insp.get_indexes("cloud_sync_jobs")}
            assert "ix_cloud_sync_jobs_pending_claim" in sync_indexes
            assert "ix_cloud_sync_jobs_running_heartbeat" in sync_indexes
            assert "ix_cloud_sync_jobs_account_started" in sync_indexes

            budget_checks = {ck["name"] for ck in insp.get_check_constraints("budgets")}
            assert {
                "ck_budgets_amount_positive",
                "ck_budgets_threshold_range",
                "ck_budgets_critical_threshold_range",
            }.issubset(budget_checks)

        # Verify downgrade cleanly tears down and re-upgrade restores parity
        command.downgrade(cfg, "base")
        down_report = inspect_database_state(sandbox_engine, metadata)
        assert down_report.state == "empty"

        command.upgrade(cfg, "head")
        command.check(cfg)


def test_adopt_complete_untracked_schema_preserves_data_and_stamps():
    metadata = get_unified_metadata()
    with isolated_postgres_schema() as (_schema, sandbox_url, sandbox_engine):
        # Simulate pre-Alembic database created via legacy schema DDL (no alembic_version table)
        with sandbox_engine.begin() as conn:
            metadata.create_all(bind=conn)
            conn.execute(
                text(
                    "INSERT INTO users (username, email, password_hash, role, provider) "
                    "VALUES ('legacy_admin', 'legacy_admin@example.com', 'hash', 'owner', 'local')"
                )
            )

        pre_report = inspect_database_state(sandbox_engine, metadata)
        assert pre_report.state == "complete_untracked"
        assert pre_report.alembic_revisions == []

        result = adopt_or_migrate_database(sandbox_url)
        assert result.state == "complete_untracked"
        assert result.action_taken == f"verified_and_stamped_{BASELINE_REVISION}"

        command.check(build_alembic_config(sandbox_url))
        with sandbox_engine.connect() as conn:
            email = conn.execute(text("SELECT email FROM users WHERE username = 'legacy_admin'")).scalar()
            rev = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
            assert email == "legacy_admin@example.com"
            assert rev == BASELINE_REVISION


def test_adopt_partial_schema_preserves_existing_rows_and_verifies_before_stamping():
    metadata = get_unified_metadata()
    legacy_names = [
        "users",
        "workspaces",
        "workspace_members",
        "workspace_audit_logs",
        "cloud_accounts",
    ]
    with isolated_postgres_schema() as (_schema, sandbox_url, sandbox_engine):
        legacy_tables = [tbl for tbl in metadata.sorted_tables if tbl.name in legacy_names]
        with sandbox_engine.begin() as conn:
            metadata.create_all(bind=conn, tables=legacy_tables)
            uid = conn.execute(
                text(
                    "INSERT INTO users (username, email, password_hash, role, provider) "
                    "VALUES ('partial_user', 'partial@example.com', 'hash', 'developer', 'local') RETURNING id"
                )
            ).scalar()
            ws_id = uuid.uuid4()
            conn.execute(
                text(
                    "INSERT INTO workspaces (id, owner_id, name, environment, is_active) "
                    "VALUES (:id, :owner_id, 'Legacy Workspace', 'development', TRUE)"
                ),
                {"id": ws_id, "owner_id": uid},
            )

        # Must refuse partial mutation unless --reconcile-partial / reconcile_partial=True
        with pytest.raises(RuntimeError, match="partially initialized"):
            adopt_or_migrate_database(sandbox_url, reconcile_partial=False)

        result = adopt_or_migrate_database(sandbox_url, reconcile_partial=True)
        assert result.state == "partial_untracked"
        assert result.action_taken == f"created_15_missing_tables_verified_and_stamped_{BASELINE_REVISION}"

        command.check(build_alembic_config(sandbox_url))
        with sandbox_engine.connect() as conn:
            ws_name = conn.execute(text("SELECT name FROM workspaces")).scalar()
            rev = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
            assert ws_name == "Legacy Workspace"
            assert rev == BASELINE_REVISION


def test_refuses_to_stamp_divergent_schema():
    metadata = get_unified_metadata()
    with isolated_postgres_schema() as (_schema, sandbox_url, sandbox_engine):
        # Create an incompatible legacy users table missing expected columns
        with sandbox_engine.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE users (id SERIAL PRIMARY KEY, username VARCHAR(50) NOT NULL)"
                )
            )
            conn.execute(text("INSERT INTO users (username) VALUES ('keep_me')"))

        report = inspect_database_state(sandbox_engine, metadata)
        assert report.state == "divergent_schema"
        assert len(report.existing_table_diffs) > 0

        with pytest.raises(RuntimeError, match="Refusing Alembic adoption"):
            adopt_or_migrate_database(sandbox_url, reconcile_partial=True)

        # Verify table and data untouched and alembic_version never stamped
        with sandbox_engine.connect() as conn:
            tables = set(inspect(conn).get_table_names())
            assert "alembic_version" not in tables
            assert conn.execute(text("SELECT username FROM users")).scalar() == "keep_me"


def test_failed_migration_rolls_back_cleanly():
    with isolated_postgres_schema() as (_schema, sandbox_url, sandbox_engine):
        cfg = build_alembic_config(sandbox_url)
        command.upgrade(cfg, "head")

        script_dir = ScriptDirectory.from_config(cfg)
        rev_path = REPO_ROOT / "backend" / "migrations" / "versions" / "9999_tmp_fail_test.py"
        rev_path.write_text(
            '''"""intentional failure test"""
from alembic import op
import sqlalchemy as sa

revision = "9999_tmp_fail"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.create_table("tmp_should_rollback", sa.Column("id", sa.Integer(), primary_key=True))
    op.execute("INVALID SQL TO TRIGGER POSTGRES TRANSACTIONAL ROLLBACK")

def downgrade() -> None:
    pass
''',
            encoding="utf-8",
        )
        try:
            with pytest.raises(Exception):
                command.upgrade(cfg, "head")
        finally:
            if rev_path.exists():
                rev_path.unlink()

        with sandbox_engine.connect() as conn:
            tables = set(inspect(conn).get_table_names())
            assert "tmp_should_rollback" not in tables
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == BASELINE_REVISION


def test_upgrade_from_baseline_and_downgrade():
    with isolated_postgres_schema() as (_schema, sandbox_url, sandbox_engine):
        cfg = build_alembic_config(sandbox_url)
        command.upgrade(cfg, "0001_baseline")

        rev_path = REPO_ROOT / "backend" / "migrations" / "versions" / "0002_tmp_upgrade_test.py"
        rev_path.write_text(
            '''"""temporary forward upgrade verification"""
from alembic import op
import sqlalchemy as sa

revision = "0002_tmp_upgrade"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.create_table(
        "tmp_migration_probe",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("note", sa.String(length=100), nullable=False),
    )

def downgrade() -> None:
    op.drop_table("tmp_migration_probe")
''',
            encoding="utf-8",
        )
        try:
            command.upgrade(cfg, "head")
            with sandbox_engine.begin() as conn:
                assert "tmp_migration_probe" in set(inspect(conn).get_table_names())
                assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0002_tmp_upgrade"
                conn.execute(text("INSERT INTO users (username, email, password_hash, role, provider) VALUES ('upg_user', 'upg@example.com', 'h', 'developer', 'local')"))

            command.downgrade(cfg, "0001_baseline")
            with sandbox_engine.connect() as conn:
                assert "tmp_migration_probe" not in set(inspect(conn).get_table_names())
                assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == BASELINE_REVISION
                assert conn.execute(text("SELECT email FROM users WHERE username = 'upg_user'")).scalar() == "upg@example.com"
        finally:
            if rev_path.exists():
                rev_path.unlink()

        command.check(cfg)


def test_testing_safety_guard_rejects_dev_database(monkeypatch):
    monkeypatch.setenv("TESTING", "true")
    monkeypatch.setenv("ALEMBIC_DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/CloudPilot")
    with pytest.raises(RuntimeError, match="SAFETY VIOLATION"):
        resolve_database_url()


def test_no_runtime_schema_mutation_on_app_or_worker_startup():
    from app.core import database as cloud_database
    from app.workers.sync_worker import CloudSyncWorker

    assert not hasattr(cloud_database, "init_db")
    auth_db_src = (REPO_ROOT / "backend" / "auth-service" / "app" / "core" / "database.py").read_text(encoding="utf-8")
    auth_main_src = (REPO_ROOT / "backend" / "auth-service" / "app" / "main.py").read_text(encoding="utf-8")
    assert "init_db" not in auth_db_src
    assert "create_all" not in auth_db_src
    assert "init_db" not in auth_main_src

    worker = CloudSyncWorker(worker_id="no-ddl-check-worker")
    assert worker.worker_id == "no-ddl-check-worker"
