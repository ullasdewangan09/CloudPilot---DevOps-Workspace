from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker, declarative_base

from app.core.config import DATABASE_URL

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db(target_engine=None):
    """
    Create the cloud service tables and indexes using raw SQL DDL.
    Creates:
    1. cloud_accounts
    2. cloud_resources
    3. cloud_sync_jobs
    along with compound unique constraints, foreign keys, and performance indexes.
    This avoids cross-service SQLAlchemy metadata FK resolution issues
    while strictly enforcing database-level integrity.
    """
    db_engine = target_engine or engine
    with db_engine.begin() as conn:
        # 1. cloud_accounts table
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS cloud_accounts (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                provider VARCHAR(30) NOT NULL,
                name VARCHAR(100) NOT NULL,
                account_id VARCHAR(255),
                default_region VARCHAR(100),
                role_arn TEXT,
                external_id TEXT,
                status VARCHAR(30) NOT NULL DEFAULT 'pending',
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                description TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_accounts_workspace_id
            ON cloud_accounts (workspace_id);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_accounts_is_active
            ON cloud_accounts (is_active);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_accounts_provider
            ON cloud_accounts (provider);
        """))

        # 2. cloud_resources table
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS cloud_resources (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                cloud_account_id UUID NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                provider VARCHAR(30) NOT NULL DEFAULT 'aws',
                resource_type VARCHAR(50) NOT NULL,
                provider_resource_id VARCHAR(255) NOT NULL,
                name VARCHAR(255),
                region VARCHAR(100) NOT NULL,
                status VARCHAR(50) NOT NULL DEFAULT 'unknown',
                tags JSONB NOT NULL DEFAULT '{}'::jsonb,
                metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
                is_deleted BOOLEAN NOT NULL DEFAULT FALSE,
                first_discovered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                last_discovered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_account_resource_type_provider_id
                    UNIQUE (cloud_account_id, resource_type, provider_resource_id)
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_resources_workspace_id
            ON cloud_resources (workspace_id);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_resources_account_type
            ON cloud_resources (cloud_account_id, resource_type);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_resources_region
            ON cloud_resources (region);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_resources_status
            ON cloud_resources (status);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_resources_is_deleted
            ON cloud_resources (is_deleted);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_resources_last_discovered
            ON cloud_resources (cloud_account_id, resource_type, last_discovered_at);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_resources_tags
            ON cloud_resources USING GIN (tags);
        """))
        # Phase 3C.1 Idempotent Composite Unique Constraint enabling cross-account/tenant FK integrity
        conn.execute(text("""
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_constraint WHERE conname = 'uq_cloud_resources_id_account_workspace'
                ) THEN
                    ALTER TABLE cloud_resources
                    ADD CONSTRAINT uq_cloud_resources_id_account_workspace
                    UNIQUE (id, cloud_account_id, workspace_id);
                END IF;
            END
            $$;
        """))

        # 3. cloud_sync_jobs table
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS cloud_sync_jobs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                cloud_account_id UUID NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                triggered_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                status VARCHAR(30) NOT NULL DEFAULT 'pending',
                sync_type VARCHAR(30) NOT NULL DEFAULT 'full',
                total_resources INTEGER NOT NULL DEFAULT 0,
                discovered_resources INTEGER NOT NULL DEFAULT 0,
                updated_resources INTEGER NOT NULL DEFAULT 0,
                deleted_resources INTEGER NOT NULL DEFAULT 0,
                summary JSONB NOT NULL DEFAULT '{}'::jsonb,
                errors JSONB NOT NULL DEFAULT '[]'::jsonb,
                worker_id VARCHAR(100),
                lease_token VARCHAR(100),
                correlation_id VARCHAR(100),
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                heartbeat_at TIMESTAMPTZ,
                next_retry_at TIMESTAMPTZ,
                started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                completed_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """))
        # Phase 3B.7 Idempotent Migration: Add worker and retry columns if table already existed
        conn.execute(text("ALTER TABLE cloud_sync_jobs ADD COLUMN IF NOT EXISTS worker_id VARCHAR(100);"))
        conn.execute(text("ALTER TABLE cloud_sync_jobs ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;"))
        conn.execute(text("ALTER TABLE cloud_sync_jobs ADD COLUMN IF NOT EXISTS max_attempts INTEGER NOT NULL DEFAULT 3;"))
        conn.execute(text("ALTER TABLE cloud_sync_jobs ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMPTZ;"))
        conn.execute(text("ALTER TABLE cloud_sync_jobs ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMPTZ;"))
        # Phase 3B.8 Idempotent Migration: Add fencing lease_token and correlation_id columns
        conn.execute(text("ALTER TABLE cloud_sync_jobs ADD COLUMN IF NOT EXISTS lease_token VARCHAR(100);"))
        conn.execute(text("ALTER TABLE cloud_sync_jobs ADD COLUMN IF NOT EXISTS correlation_id VARCHAR(100);"))

        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sync_jobs_workspace_id
            ON cloud_sync_jobs (workspace_id);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sync_jobs_account_started
            ON cloud_sync_jobs (cloud_account_id, started_at DESC);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sync_jobs_status
            ON cloud_sync_jobs (status);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sync_jobs_pending_claim
            ON cloud_sync_jobs (status, next_retry_at)
            WHERE status = 'pending';
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sync_jobs_running_heartbeat
            ON cloud_sync_jobs (status, heartbeat_at)
            WHERE status = 'running';
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sync_jobs_correlation_id
            ON cloud_sync_jobs (correlation_id);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sync_jobs_lease_token
            ON cloud_sync_jobs (lease_token);
        """))

        # 4. cloud_worker_heartbeats table (Phase 3B.8.1)
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS cloud_worker_heartbeats (
                worker_id VARCHAR(100) PRIMARY KEY,
                status VARCHAR(50) NOT NULL DEFAULT 'active',
                hostname VARCHAR(255),
                pid INTEGER,
                current_job_id UUID,
                last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_worker_heartbeats_status
            ON cloud_worker_heartbeats (status);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_worker_heartbeats_last_heartbeat
            ON cloud_worker_heartbeats (last_heartbeat_at);
        """))

        # 5. cloud_resource_relationships table (Phase 3C.1)
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS cloud_resource_relationships (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                cloud_account_id UUID NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                source_resource_id UUID NOT NULL REFERENCES cloud_resources(id) ON DELETE CASCADE,
                target_resource_id UUID NOT NULL REFERENCES cloud_resources(id) ON DELETE CASCADE,
                relationship_type VARCHAR(64) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_resource_relationship
                    UNIQUE (cloud_account_id, source_resource_id, target_resource_id, relationship_type),
                CONSTRAINT ck_relationship_no_self_loop
                    CHECK (source_resource_id <> target_resource_id),
                CONSTRAINT fk_rel_source_account_workspace
                    FOREIGN KEY (source_resource_id, cloud_account_id, workspace_id)
                    REFERENCES cloud_resources(id, cloud_account_id, workspace_id) ON DELETE CASCADE,
                CONSTRAINT fk_rel_target_account_workspace
                    FOREIGN KEY (target_resource_id, cloud_account_id, workspace_id)
                    REFERENCES cloud_resources(id, cloud_account_id, workspace_id) ON DELETE CASCADE
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_rel_workspace_id
            ON cloud_resource_relationships (workspace_id);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_rel_account_type
            ON cloud_resource_relationships (cloud_account_id, relationship_type);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_rel_source
            ON cloud_resource_relationships (source_resource_id, relationship_type);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_rel_target
            ON cloud_resource_relationships (target_resource_id, relationship_type);
        """))

        # 6. cloud_infrastructure_insights table (Phase 3C.2)
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS cloud_infrastructure_insights (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                cloud_account_id UUID NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                resource_id UUID REFERENCES cloud_resources(id) ON DELETE CASCADE,
                insight_key VARCHAR(255) NOT NULL,
                category VARCHAR(50) NOT NULL,
                severity VARCHAR(20) NOT NULL,
                status VARCHAR(20) NOT NULL DEFAULT 'active',
                title VARCHAR(255) NOT NULL,
                description TEXT NOT NULL,
                evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
                recommendation TEXT NOT NULL,
                first_detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                last_detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                resolved_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_account_insight_key
                    UNIQUE (cloud_account_id, insight_key),
                CONSTRAINT fk_insight_resource_account_workspace
                    FOREIGN KEY (resource_id, cloud_account_id, workspace_id)
                    REFERENCES cloud_resources(id, cloud_account_id, workspace_id) ON DELETE CASCADE
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_insights_workspace_status
            ON cloud_infrastructure_insights (workspace_id, status);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_insights_account_sev_status
            ON cloud_infrastructure_insights (cloud_account_id, severity, status);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_insights_resource
            ON cloud_infrastructure_insights (resource_id, status);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_insights_category
            ON cloud_infrastructure_insights (cloud_account_id, category);
        """))

        # 7. cloud_security_findings table (Phase 3C.3)
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS cloud_security_findings (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                cloud_account_id UUID NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                resource_id UUID REFERENCES cloud_resources(id) ON DELETE CASCADE,
                finding_key VARCHAR(255) NOT NULL,
                rule_id VARCHAR(32) NOT NULL,
                rule_version VARCHAR(20) NOT NULL DEFAULT '1.0.0',
                category VARCHAR(50) NOT NULL,
                classification VARCHAR(40) NOT NULL DEFAULT 'confirmed_misconfiguration',
                severity VARCHAR(20) NOT NULL,
                status VARCHAR(20) NOT NULL DEFAULT 'active',
                title VARCHAR(255) NOT NULL,
                description TEXT NOT NULL,
                evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
                remediation TEXT NOT NULL,
                first_detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                last_detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                resolved_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_account_security_finding_key
                    UNIQUE (cloud_account_id, finding_key),
                CONSTRAINT fk_sec_finding_resource_account_workspace
                    FOREIGN KEY (resource_id, cloud_account_id, workspace_id)
                    REFERENCES cloud_resources(id, cloud_account_id, workspace_id) ON DELETE CASCADE
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sec_findings_workspace_status
            ON cloud_security_findings (workspace_id, status);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sec_findings_account_sev_status
            ON cloud_security_findings (cloud_account_id, severity, status);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sec_findings_rule
            ON cloud_security_findings (cloud_account_id, rule_id);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sec_findings_category
            ON cloud_security_findings (cloud_account_id, category);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cloud_sec_findings_resource
            ON cloud_security_findings (resource_id, status);
        """))

        # 8. cloud_cost_records table (Phase 3C.4)
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS cloud_cost_records (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                cloud_account_id UUID NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                billing_period_start DATE NOT NULL,
                billing_period_end DATE NOT NULL,
                usage_date DATE NOT NULL,
                granularity VARCHAR(20) NOT NULL DEFAULT 'DAILY',
                service VARCHAR(255) NOT NULL,
                region VARCHAR(64) NOT NULL DEFAULT 'unattributed',
                usage_type VARCHAR(255) NOT NULL DEFAULT 'ALL',
                currency VARCHAR(10) NOT NULL DEFAULT 'USD',
                unblended_cost NUMERIC(18, 6) NOT NULL,
                amortized_cost NUMERIC(18, 6),
                estimated BOOLEAN NOT NULL DEFAULT FALSE,
                source VARCHAR(50) NOT NULL DEFAULT 'aws_cost_explorer',
                ingestion_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_cost_record_identity
                    UNIQUE (cloud_account_id, usage_date, granularity, service, region, usage_type, currency)
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cost_records_ws_date
            ON cloud_cost_records (workspace_id, usage_date);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cost_records_acct_date
            ON cloud_cost_records (cloud_account_id, usage_date);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cost_records_acct_service_date
            ON cloud_cost_records (cloud_account_id, service, usage_date);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cost_records_acct_currency
            ON cloud_cost_records (cloud_account_id, currency);
        """))

        # 9. cost_sync_jobs table (Phase 3C.4)
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS cost_sync_jobs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                cloud_account_id UUID NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                triggered_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                status VARCHAR(30) NOT NULL DEFAULT 'pending',
                start_date DATE NOT NULL,
                end_date DATE NOT NULL,
                granularity VARCHAR(20) NOT NULL DEFAULT 'DAILY',
                records_ingested INTEGER NOT NULL DEFAULT 0,
                missing_dates JSONB NOT NULL DEFAULT '[]'::jsonb,
                summary JSONB NOT NULL DEFAULT '{}'::jsonb,
                error_details JSONB NOT NULL DEFAULT '[]'::jsonb,
                worker_id VARCHAR(100),
                lease_token VARCHAR(100),
                correlation_id VARCHAR(100),
                retry_count INTEGER NOT NULL DEFAULT 0,
                max_retries INTEGER NOT NULL DEFAULT 3,
                heartbeat_at TIMESTAMPTZ,
                next_retry_at TIMESTAMPTZ,
                started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                completed_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cost_sync_jobs_acct_started
            ON cost_sync_jobs (cloud_account_id, started_at DESC);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_cost_sync_jobs_pending
            ON cost_sync_jobs (status, next_retry_at);
        """))

        # 10. budgets table (Phase 3C.4)
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS budgets (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                cloud_account_id UUID REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                budget_name VARCHAR(150) NOT NULL,
                amount NUMERIC(18, 6) NOT NULL,
                currency VARCHAR(10) NOT NULL DEFAULT 'USD',
                period VARCHAR(20) NOT NULL DEFAULT 'monthly',
                threshold_percent NUMERIC(5, 2) NOT NULL DEFAULT 80.00,
                critical_threshold_percent NUMERIC(5, 2) NOT NULL DEFAULT 95.00,
                enabled BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT ck_budgets_amount_positive CHECK (amount > 0),
                CONSTRAINT ck_budgets_threshold_range CHECK (threshold_percent > 0 AND threshold_percent <= 100),
                CONSTRAINT ck_budgets_critical_threshold_range CHECK (
                    critical_threshold_percent >= threshold_percent AND critical_threshold_percent <= 100
                )
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_budgets_workspace_enabled
            ON budgets (workspace_id, enabled);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_budgets_account_enabled
            ON budgets (cloud_account_id, enabled);
        """))

        # 11. infrastructure_audit_runs table (Phase 3C.5)
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS infrastructure_audit_runs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                cloud_account_id UUID NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                sync_job_id UUID REFERENCES cloud_sync_jobs(id) ON DELETE SET NULL,
                triggered_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                trigger_source VARCHAR(32) NOT NULL DEFAULT 'sync_pipeline',
                status VARCHAR(30) NOT NULL DEFAULT 'pending',
                scopes_evaluated JSONB NOT NULL DEFAULT '[]'::jsonb,
                scopes_failed JSONB NOT NULL DEFAULT '[]'::jsonb,
                resources_evaluated INTEGER NOT NULL DEFAULT 0,
                added_count INTEGER NOT NULL DEFAULT 0,
                removed_count INTEGER NOT NULL DEFAULT 0,
                modified_count INTEGER NOT NULL DEFAULT 0,
                unchanged_count INTEGER NOT NULL DEFAULT 0,
                error_details JSONB NOT NULL DEFAULT '[]'::jsonb,
                summary JSONB NOT NULL DEFAULT '{}'::jsonb,
                worker_id VARCHAR(128),
                lease_token VARCHAR(64),
                correlation_id VARCHAR(64),
                retry_count INTEGER NOT NULL DEFAULT 0,
                max_retries INTEGER NOT NULL DEFAULT 3,
                heartbeat_at TIMESTAMPTZ,
                next_retry_at TIMESTAMPTZ,
                started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                completed_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_audit_runs_workspace_created
            ON infrastructure_audit_runs (workspace_id, created_at);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_audit_runs_account_status
            ON infrastructure_audit_runs (cloud_account_id, status);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_audit_runs_status_retry
            ON infrastructure_audit_runs (status, next_retry_at);
        """))

        # 12. infrastructure_resource_snapshots table (Phase 3C.5)
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS infrastructure_resource_snapshots (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                cloud_account_id UUID NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                resource_id UUID REFERENCES cloud_resources(id) ON DELETE SET NULL,
                provider VARCHAR(30) NOT NULL DEFAULT 'aws',
                resource_type VARCHAR(64) NOT NULL,
                region VARCHAR(100) NOT NULL,
                provider_resource_id VARCHAR(255) NOT NULL,
                name VARCHAR(255),
                snapshot_state VARCHAR(20) NOT NULL DEFAULT 'present',
                resource_status VARCHAR(64) NOT NULL DEFAULT 'unknown',
                tags JSONB NOT NULL DEFAULT '{}'::jsonb,
                normalized_config JSONB NOT NULL DEFAULT '{}'::jsonb,
                config_fingerprint VARCHAR(64) NOT NULL,
                last_audit_run_id UUID REFERENCES infrastructure_audit_runs(id) ON DELETE SET NULL,
                last_sync_job_id UUID REFERENCES cloud_sync_jobs(id) ON DELETE SET NULL,
                snapshot_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_infra_snapshot_scope_resource UNIQUE (
                    cloud_account_id, resource_type, region, provider_resource_id
                )
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_infra_snap_scope_state
            ON infrastructure_resource_snapshots (cloud_account_id, resource_type, region, snapshot_state);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_infra_snap_workspace
            ON infrastructure_resource_snapshots (workspace_id, snapshot_state);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_infra_snap_timestamp
            ON infrastructure_resource_snapshots (cloud_account_id, resource_type, region, snapshot_timestamp);
        """))

        # 13. infrastructure_drift_events table (Phase 3C.5)
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS infrastructure_drift_events (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                audit_run_id UUID NOT NULL REFERENCES infrastructure_audit_runs(id) ON DELETE CASCADE,
                cloud_account_id UUID NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
                workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                resource_id UUID REFERENCES cloud_resources(id) ON DELETE SET NULL,
                sync_job_id UUID REFERENCES cloud_sync_jobs(id) ON DELETE SET NULL,
                resource_type VARCHAR(64) NOT NULL,
                region VARCHAR(100) NOT NULL,
                provider_resource_id VARCHAR(255) NOT NULL,
                resource_name VARCHAR(255),
                change_type VARCHAR(32) NOT NULL,
                severity VARCHAR(30) NOT NULL DEFAULT 'medium',
                previous_fingerprint VARCHAR(64),
                current_fingerprint VARCHAR(64),
                changed_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
                before_state JSONB,
                after_state JSONB,
                summary TEXT NOT NULL,
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_drift_event_audit_resource_change UNIQUE (
                    audit_run_id, resource_type, region, provider_resource_id, change_type
                )
            );
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_drift_events_workspace_detected
            ON infrastructure_drift_events (workspace_id, detected_at);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_drift_events_account_change
            ON infrastructure_drift_events (cloud_account_id, change_type, detected_at);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_drift_events_resource_detected
            ON infrastructure_drift_events (resource_id, detected_at);
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS ix_drift_events_provider_resource
            ON infrastructure_drift_events (cloud_account_id, provider_resource_id, detected_at);
        """))
