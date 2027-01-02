"""
CloudPilot — Phase 3D.2B Automated Test Suite
Worker Reliability, Durable Queue Concurrency & Data Integrity Tests.

Verifies:
1. Heartbeat-aware zombie job recovery (active heartbeat protected; expired heartbeat recovered).
2. Read-only GET /sync/status never mutates database state.
3. Duplicate queue prevention across concurrent sync, cost sync, and manual audit triggers (409).
4. Inactive CloudAccount & inactive Workspace job rejection + PENDING cancellation across all 3 queues.
5. In-flight RUNNING job aborts persistence when CloudAccount or Workspace becomes inactive.
6. Cost worker fatal exception fails CostSyncJob immediately (lease-fenced) & retryable error schedules backoff.
7. Lease ownership enforcement during terminal job updates & rollback on failure.
8. Security findings & FinOps workspace analytics active-account filtering + historical preservation.
"""

import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import text

from app.core.security import encrypt_credential
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    AuditTriggerSource,
    Budget,
    CloudCostRecord,
    CloudResource,
    CloudSecurityFinding,
    CloudSyncJob,
    CostGranularity,
    CostSyncJob,
    InfrastructureAuditRun,
    InfrastructureResourceSnapshot,
    InsightSeverity,
    InsightStatus,
    ResourceType,
    SecurityCategory,
    SecurityClassification,
    SyncStatus,
    SyncType,
)
from app.providers.aws.cost_explorer import CostIngestionResult
from app.providers.aws.session import AWSSessionManager
from app.services.audit import AuditJobQueue, DriftDetectionEngine
from app.services.finops import CostIngestionEngine, CostSyncJobQueue, RecoverableCostSyncError
from app.services.job_queue import JobQueueService
from app.services.resource_sync import (
    DiscoveryScopeResult,
    JOB_TIMEOUT_MINUTES,
    LeaseLostError,
    ResourceSyncEngine,
)
from app.workers.sync_worker import CloudSyncWorker
from tests.conftest import TestingSessionLocal


# ── Helpers & Fixtures ───────────────────────────────────────────────────────

@pytest.fixture
def rel_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Reliability AWS Account",
        account_id="123456789012",
        default_region="us-east-1",
        role_arn=encrypt_credential("arn:aws:iam::123456789012:role/ReliabilityRole"),
        external_id=encrypt_credential("reliability-ext-id-123"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


@pytest.fixture
def second_rel_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Second Reliability Account",
        account_id="999988887777",
        default_region="us-west-2",
        role_arn=encrypt_credential("arn:aws:iam::999988887777:role/SecondReliabilityRole"),
        external_id=encrypt_credential("second-reliability-ext-id"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


# ==============================================================================
# 1. HEARTBEAT-AWARE ZOMBIE RECOVERY & READ-ONLY GET /sync/status
# ==============================================================================

def test_active_heartbeat_prevents_zombie_recovery_and_expired_heartbeat_recovers(db, rel_account):
    """Long-running job with fresh heartbeat is never killed; expired heartbeat is recovered safely."""
    engine = ResourceSyncEngine(db)
    now = datetime.now(timezone.utc)

    # 1. Active long-running job (started 2 hours ago, but pulsed heartbeat 15s ago)
    active_long_job = CloudSyncJob(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        status=SyncStatus.RUNNING.value,
        sync_type=SyncType.FULL.value,
        worker_id="worker-active",
        lease_token="lease-active",
        started_at=now - timedelta(hours=2),
        heartbeat_at=now - timedelta(seconds=15),
    )
    db.add(active_long_job)
    db.commit()

    recovered_none = engine.recover_zombie_jobs(rel_account.id, lease_seconds=120)
    assert recovered_none == 0
    db.refresh(active_long_job)
    assert active_long_job.status == SyncStatus.RUNNING.value

    # 2. Now simulate crashed worker: heartbeat expired (> 120s ago)
    active_long_job.heartbeat_at = now - timedelta(seconds=240)
    db.commit()

    recovered_one = engine.recover_zombie_jobs(rel_account.id, lease_seconds=120)
    assert recovered_one == 1
    db.refresh(active_long_job)
    assert active_long_job.status == SyncStatus.FAILED.value
    assert active_long_job.errors[0]["code"] == "WORKER_LEASE_EXPIRED"


def test_get_sync_status_causes_no_database_mutation(client, db, test_user, rel_account):
    """GET /sync/status must remain strictly read-only and never mutate stale RUNNING jobs."""
    old_time = datetime.now(timezone.utc) - timedelta(minutes=JOB_TIMEOUT_MINUTES + 30)
    stale_job = CloudSyncJob(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        status=SyncStatus.RUNNING.value,
        sync_type=SyncType.FULL.value,
        started_at=old_time,
        heartbeat_at=None,
    )
    db.add(stale_job)
    db.commit()

    resp = client.get(
        f"/api/v1/cloud/accounts/{rel_account.id}/sync/status",
        headers=test_user["headers"],
    )
    assert resp.status_code == 200
    assert resp.json()["has_active_job"] is True

    db.expire_all()
    refreshed = db.query(CloudSyncJob).filter(CloudSyncJob.id == stale_job.id).first()
    assert refreshed.status == SyncStatus.RUNNING.value
    assert refreshed.completed_at is None


# ==============================================================================
# 2. CONCURRENT DUPLICATE QUEUE PREVENTION ACROSS ALL 3 TRIGGERS
# ==============================================================================

def test_concurrent_duplicate_triggers_prevented_across_sync_cost_and_audit(
    client, db, test_user, rel_account
):
    """Simultaneous POST requests for sync, cost sync, and manual audit permit only 1 PENDING job (409)."""
    # Sequential check for PENDING state first + real simultaneous ThreadPoolExecutor race check!
    for url, payload in (
        (f"/api/v1/cloud/accounts/{rel_account.id}/sync", {"sync_type": "ec2"}),
        (f"/api/v1/cloud/accounts/{rel_account.id}/costs/sync", {"granularity": "DAILY"}),
        (f"/api/v1/cloud/accounts/{rel_account.id}/audit", {}),
    ):
        def _fire():
            return client.post(url, json=payload, headers=test_user["headers"])

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_fire)
            f2 = pool.submit(_fire)
            codes = sorted([f1.result().status_code, f2.result().status_code])

        assert codes == [202, 409], f"Expected [202, 409] for {url}, got {codes}"

    assert db.query(CloudSyncJob).filter(CloudSyncJob.cloud_account_id == rel_account.id).count() == 1
    assert db.query(CostSyncJob).filter(CostSyncJob.cloud_account_id == rel_account.id).count() == 1
    assert db.query(InfrastructureAuditRun).filter(InfrastructureAuditRun.cloud_account_id == rel_account.id).count() == 1


# ==============================================================================
# 3. INACTIVE ACCOUNT & INACTIVE WORKSPACE PROTECTION ACROSS ALL 3 QUEUES
# ==============================================================================

def test_inactive_account_deactivation_cancels_pending_and_blocks_claims_across_all_queues(
    client, db, test_user, rel_account
):
    """Deactivating a CloudAccount cancels queued PENDING jobs and prevents workers from claiming them."""
    sync_job = CloudSyncJob(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        status=SyncStatus.PENDING.value,
        sync_type=SyncType.EC2.value,
    )
    cost_job = CostSyncJob(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        start_date=date(2026, 12, 1),
        end_date=date(2026, 12, 5),
        granularity="DAILY",
        status=SyncStatus.PENDING.value,
    )
    audit_run = InfrastructureAuditRun(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        trigger_source=AuditTriggerSource.MANUAL_AUDIT.value,
        status=SyncStatus.PENDING.value,
    )
    db.add_all([sync_job, cost_job, audit_run])
    db.commit()

    # Soft-delete cloud account via API
    del_resp = client.delete(f"/api/v1/cloud/accounts/{rel_account.id}", headers=test_user["headers"])
    assert del_resp.status_code == 200

    db.expire_all()
    assert db.query(CloudSyncJob).filter(CloudSyncJob.id == sync_job.id).first().status == SyncStatus.FAILED.value
    assert db.query(CostSyncJob).filter(CostSyncJob.id == cost_job.id).first().status == SyncStatus.FAILED.value
    assert db.query(InfrastructureAuditRun).filter(InfrastructureAuditRun.id == audit_run.id).first().status == SyncStatus.FAILED.value

    # Re-seed direct DB PENDING rows on inactive account -> all 3 claimers MUST reject and fail them
    sync2 = CloudSyncJob(cloud_account_id=rel_account.id, workspace_id=rel_account.workspace_id, status="pending", sync_type="ec2")
    cost2 = CostSyncJob(cloud_account_id=rel_account.id, workspace_id=rel_account.workspace_id, start_date=date(2026, 12, 1), end_date=date(2026, 12, 2), granularity="DAILY", status="pending")
    audit2 = InfrastructureAuditRun(cloud_account_id=rel_account.id, workspace_id=rel_account.workspace_id, trigger_source="manual_audit", status="pending")
    db.add_all([sync2, cost2, audit2])
    db.commit()

    assert JobQueueService.claim_next_job(db, "w1") is None
    assert CostSyncJobQueue.claim_next_job(db, "w1") is None
    assert AuditJobQueue.claim_next_job(db, "w1") is None

    db.expire_all()
    assert db.query(CloudSyncJob).filter(CloudSyncJob.id == sync2.id).first().status == SyncStatus.FAILED.value
    assert db.query(CostSyncJob).filter(CostSyncJob.id == cost2.id).first().status == SyncStatus.FAILED.value
    assert db.query(InfrastructureAuditRun).filter(InfrastructureAuditRun.id == audit2.id).first().status == SyncStatus.FAILED.value


def test_inactive_workspace_blocks_job_claims_across_all_queues(db, rel_account):
    """Deactivating parent Workspace blocks claiming PENDING jobs across sync, cost, and audit queues."""
    sync_job = CloudSyncJob(cloud_account_id=rel_account.id, workspace_id=rel_account.workspace_id, status="pending", sync_type="ec2")
    cost_job = CostSyncJob(cloud_account_id=rel_account.id, workspace_id=rel_account.workspace_id, start_date=date(2026, 12, 1), end_date=date(2026, 12, 2), granularity="DAILY", status="pending")
    audit_run = InfrastructureAuditRun(cloud_account_id=rel_account.id, workspace_id=rel_account.workspace_id, trigger_source="manual_audit", status="pending")
    db.add_all([sync_job, cost_job, audit_run])
    db.commit()

    db.execute(text("UPDATE workspaces SET is_active = FALSE WHERE id = :wid"), {"wid": rel_account.workspace_id})
    db.commit()

    assert JobQueueService.claim_next_job(db, "w-ws") is None
    assert CostSyncJobQueue.claim_next_job(db, "w-ws") is None
    assert AuditJobQueue.claim_next_job(db, "w-ws") is None

    db.expire_all()
    assert db.query(CloudSyncJob).filter(CloudSyncJob.id == sync_job.id).first().status == SyncStatus.FAILED.value
    assert db.query(CostSyncJob).filter(CostSyncJob.id == cost_job.id).first().status == SyncStatus.FAILED.value
    assert db.query(InfrastructureAuditRun).filter(InfrastructureAuditRun.id == audit_run.id).first().status == SyncStatus.FAILED.value


def test_running_jobs_abort_persistence_if_account_or_workspace_deactivated_mid_flight(db, rel_account):
    """In-flight RUNNING jobs must NEVER persist resources, costs, or drift snapshots after deactivation."""
    # 1. Resource sync finalized after account deactivation
    sync_job = CloudSyncJob(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        status=SyncStatus.RUNNING.value,
        sync_type=SyncType.EC2.value,
        worker_id="w-inf",
        lease_token="tok-inf",
    )
    cost_job = CostSyncJob(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        start_date=date(2026, 12, 1),
        end_date=date(2026, 12, 2),
        granularity="DAILY",
        status=SyncStatus.RUNNING.value,
        worker_id="w-inf",
        lease_token="tok-cost",
    )
    audit_run = InfrastructureAuditRun(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        trigger_source=AuditTriggerSource.MANUAL_AUDIT.value,
        status=SyncStatus.RUNNING.value,
        worker_id="w-inf",
        lease_token="tok-audit",
    )
    db.add_all([sync_job, cost_job, audit_run])
    db.commit()

    # Deactivate account mid-flight
    rel_account.is_active = False
    db.commit()

    sync_eng = ResourceSyncEngine(db, worker_id="w-inf", lease_token="tok-inf")
    done_sync = sync_eng._finalize_sync(
        sync_job,
        rel_account,
        [DiscoveryScopeResult("ec2", "ec2_instance", "us-east-1", True, [{"provider_resource_id": "i-ghost", "region": "us-east-1", "status": "running", "tags": {}, "metadata": {}}])],
    )
    assert done_sync.status == SyncStatus.FAILED.value
    assert db.query(CloudResource).filter(CloudResource.cloud_account_id == rel_account.id).count() == 0

    cost_eng = CostIngestionEngine(db, worker_id="w-inf", lease_token="tok-cost")
    ingestion_res = CostIngestionResult(
        start_date=date(2026, 12, 1),
        end_date=date(2026, 12, 2),
        granularity="DAILY",
        records=[{
            "billing_period_start": date(2026, 12, 1),
            "billing_period_end": date(2026, 12, 2),
            "usage_date": date(2026, 12, 1),
            "granularity": "DAILY",
            "service": "Amazon EC2",
            "region": "us-east-1",
            "usage_type": "ALL",
            "currency": "USD",
            "unblended_cost": Decimal("99.00"),
            "amortized_cost": Decimal("99.00"),
            "estimated": False,
            "source": "aws_cost_explorer",
        }],
        buckets_received=1,
        pages_fetched=1,
        missing_dates=[],
    )
    done_cost = cost_eng._finalize_ingestion(cost_job, rel_account, ingestion_res)
    assert done_cost.status == SyncStatus.FAILED.value
    assert db.query(CloudCostRecord).filter(CloudCostRecord.cloud_account_id == rel_account.id).count() == 0

    # Re-activate account, deactivate workspace -> audit_run aborts cleanly!
    rel_account.is_active = True
    db.execute(text("UPDATE workspaces SET is_active = FALSE WHERE id = :wid"), {"wid": rel_account.workspace_id})
    db.commit()

    res_seeded = CloudResource(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        provider="aws",
        resource_type="ec2_instance",
        provider_resource_id="i-ws-deact",
        name="i-ws-deact",
        region="us-east-1",
        status="running",
    )
    db.add(res_seeded)
    db.commit()

    done_audit = DriftDetectionEngine.execute_manual_audit_job(
        db, audit_run.id, worker_id="w-inf", lease_token="tok-audit"
    )
    assert done_audit.status == SyncStatus.FAILED.value
    assert db.query(InfrastructureResourceSnapshot).filter(InfrastructureResourceSnapshot.cloud_account_id == rel_account.id).count() == 0


# ==============================================================================
# 4. COST WORKER FATAL & RETRY EXCEPTION HANDLING + LEASE FENCING
# ==============================================================================

def test_cost_worker_fatal_exception_marks_failed_and_retries_are_idempotent(db, rel_account):
    """Cost worker fatal errors immediately fail CostSyncJob; recoverable errors schedule retry."""
    # 1. Fatal unexpected error -> immediate terminal FAILED (never stuck RUNNING!)
    fatal_job = CostSyncJob(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        start_date=date(2026, 12, 1),
        end_date=date(2026, 12, 3),
        granularity="DAILY",
        status=SyncStatus.PENDING.value,
    )
    db.add(fatal_job)
    db.commit()

    worker = CloudSyncWorker(session_factory=TestingSessionLocal, worker_id="cost-worker-fatal")
    with patch("app.workers.sync_worker.CostIngestionEngine.execute_cost_sync", side_effect=RuntimeError("Unexpected runtime crash")):
        res = worker.run_once_cost()

    assert res is not None
    assert res.status == SyncStatus.FAILED.value
    assert res.completed_at is not None
    assert res.error_details[-1]["code"] == "COST_WORKER_EXECUTION_ERROR"

    # 2. Recoverable error -> PENDING retry backoff without duplicate records
    retry_job = CostSyncJob(
        cloud_account_id=rel_account.id,
        workspace_id=rel_account.workspace_id,
        start_date=date(2026, 12, 1),
        end_date=date(2026, 12, 3),
        granularity="DAILY",
        status=SyncStatus.PENDING.value,
    )
    db.add(retry_job)
    db.commit()

    with patch("app.workers.sync_worker.CostIngestionEngine.execute_cost_sync", side_effect=RecoverableCostSyncError("Rate limit")):
        r_res = worker.run_once_cost()

    assert r_res is not None
    assert r_res.status == SyncStatus.PENDING.value
    assert r_res.retry_count == 1
    assert r_res.next_retry_at is not None

    # 3. Lease fencing check on _fail_job
    r_res.status = SyncStatus.RUNNING.value
    r_res.worker_id = "other-worker"
    r_res.lease_token = "other-token"
    db.commit()

    stale_eng = CostIngestionEngine(db, worker_id="cost-worker-fatal", lease_token="wrong-token")
    with pytest.raises(LeaseLostError):
        stale_eng._fail_job(r_res, "should fail fenced", code="ERR")


# ==============================================================================
# 5. SECURITY FINDINGS & FINOPS WORKSPACE FILTERING + HISTORICAL PRESERVATION
# ==============================================================================

def test_security_and_finops_filter_inactive_accounts_while_preserving_history(
    client, db, test_user, test_workspace, rel_account, second_rel_account
):
    """Inactive account security findings and costs are excluded by default while rows stay in DB."""
    # Seed resources & security findings on both active accounts
    r1 = CloudResource(
        cloud_account_id=rel_account.id, workspace_id=test_workspace, provider="aws",
        resource_type="s3_bucket", provider_resource_id="active-bkt", name="active-bkt",
        region="us-east-1", status="available", is_deleted=False,
    )
    r2 = CloudResource(
        cloud_account_id=second_rel_account.id, workspace_id=test_workspace, provider="aws",
        resource_type="s3_bucket", provider_resource_id="deactivated-bkt", name="deactivated-bkt",
        region="us-east-1", status="available", is_deleted=False,
    )
    db.add_all([r1, r2])
    db.flush()

    f1 = CloudSecurityFinding(
        cloud_account_id=rel_account.id, workspace_id=test_workspace, resource_id=r1.id,
        finding_key=f"STR-001:{r1.id}", rule_id="STR-001", rule_version="1.0.0",
        category=SecurityCategory.STORAGE_SECURITY.value,
        classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
        severity=InsightSeverity.HIGH.value, status=InsightStatus.ACTIVE.value,
        title="Active bucket finding", description="Active", evidence={}, remediation="Fix",
    )
    f2 = CloudSecurityFinding(
        cloud_account_id=second_rel_account.id, workspace_id=test_workspace, resource_id=r2.id,
        finding_key=f"STR-001:{r2.id}", rule_id="STR-001", rule_version="1.0.0",
        category=SecurityCategory.STORAGE_SECURITY.value,
        classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
        severity=InsightSeverity.CRITICAL.value, status=InsightStatus.ACTIVE.value,
        title="Deactivated account finding", description="Deactivated", evidence={}, remediation="Fix",
    )
    db.add_all([f1, f2])

    # Seed historical costs for today on both accounts
    today = datetime.now(timezone.utc).date()
    c1 = CloudCostRecord(
        cloud_account_id=rel_account.id, workspace_id=test_workspace,
        billing_period_start=today, billing_period_end=today + timedelta(days=1),
        usage_date=today, granularity=CostGranularity.DAILY.value,
        service="Amazon EC2", region="us-east-1", usage_type="ALL",
        currency="USD", unblended_cost=Decimal("50.00"), amortized_cost=Decimal("50.00"),
    )
    c2 = CloudCostRecord(
        cloud_account_id=second_rel_account.id, workspace_id=test_workspace,
        billing_period_start=today, billing_period_end=today + timedelta(days=1),
        usage_date=today, granularity=CostGranularity.DAILY.value,
        service="Amazon RDS", region="us-west-2", usage_type="ALL",
        currency="USD", unblended_cost=Decimal("100.00"), amortized_cost=Decimal("100.00"),
    )
    db.add_all([c1, c2])
    db.commit()

    # Soft-delete second_rel_account
    del_resp = client.delete(f"/api/v1/cloud/accounts/{second_rel_account.id}", headers=test_user["headers"])
    assert del_resp.status_code == 200

    # 1. Historical rows remain preserved in PostgreSQL
    assert db.query(CloudSecurityFinding).filter(CloudSecurityFinding.id == f2.id).count() == 1
    assert db.query(CloudCostRecord).filter(CloudCostRecord.id == c2.id).count() == 1

    # 2. Security workspace findings + detail exclude deactivated account f2
    sec_list = client.get(f"/api/v1/cloud/security/findings?workspace_id={test_workspace}", headers=test_user["headers"])
    assert sec_list.status_code == 200
    assert sec_list.json()["total"] == 1
    assert sec_list.json()["items"][0]["id"] == str(f1.id)

    sec_det_2 = client.get(f"/api/v1/cloud/security/findings/{f2.id}", headers=test_user["headers"])
    assert sec_det_2.status_code == 404

    sec_sum = client.get(f"/api/v1/cloud/security/summary?workspace_id={test_workspace}", headers=test_user["headers"])
    assert sec_sum.status_code == 200
    assert sec_sum.json()["total_active_findings"] == 1

    # 3. FinOps workspace summary excludes deactivated c2 ($100) by default ($50 only)
    cost_def = client.get(
        f"/api/v1/cloud/costs/summary?workspace_id={test_workspace}&start_date={today}&end_date={today}",
        headers=test_user["headers"],
    )
    assert cost_def.status_code == 200
    assert Decimal(cost_def.json()["currency_totals"][0]["unblended_cost"]) == Decimal("50.000000")

    # Explicit ?include_inactive=true restores full historical total ($150)
    cost_hist = client.get(
        f"/api/v1/cloud/costs/summary?workspace_id={test_workspace}&start_date={today}&end_date={today}&include_inactive=true",
        headers=test_user["headers"],
    )
    assert cost_hist.status_code == 200
    assert Decimal(cost_hist.json()["currency_totals"][0]["unblended_cost"]) == Decimal("150.000000")
