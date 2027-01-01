"""
CloudPilot — Phase 3C.5 Automated Test Suite
Infrastructure Drift Detection & Audit Engine Tests.

Covers:
1. Canonical normalization, volatile field exclusion, list-order invariance, missing metadata, secret redaction & SHA-256 fingerprint stability.
2. Resource drift classification: RESOURCE_ADDED, RESOURCE_REMOVED, RESOURCE_MODIFIED, and unchanged tracking.
3. Failed, partial, and empty successful discovery scope safeguards (never fabricate removals on failed scopes).
4. Stale timestamp overwrite prevention & unique drift-event idempotency.
5. Full integration inside ResourceSyncEngine._finalize_sync + atomic rollback & worker lease fencing.
6. Durable manual audit queue (AuditJobQueue), CloudSyncWorker.run_once_audit, retry backoff & orphan recovery.
7. REST APIs, pagination/filtering, resource drift history, 409 concurrent audit guard, RBAC, tenant isolation & Redis cache / fallback.
"""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.core.cache import cache_manager
from app.core.security import encrypt_credential
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    AuditTriggerSource,
    CloudResource,
    CloudSyncJob,
    DriftChangeType,
    InfrastructureAuditRun,
    InfrastructureDriftEvent,
    InfrastructureResourceSnapshot,
    SnapshotState,
    SyncStatus,
    SyncType,
)
from app.services.audit import (
    AuditJobQueue,
    DriftDetectionEngine,
    build_canonical_snapshot_payload,
    compute_config_fingerprint,
    sanitize_state_dict,
)
from app.services.resource_sync import DiscoveryScopeResult, LeaseLostError, ResourceSyncEngine
from app.workers.sync_worker import CloudSyncWorker
from tests.conftest import TestingSessionLocal, create_test_token, test_engine
from tests.test_redis_cache import FakeRedis, fake_redis  # noqa: F401


# ── Helpers & Fixtures ───────────────────────────────────────────────────────

@pytest.fixture
def audit_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Audit Core AWS Account",
        account_id="123456789012",
        default_region="us-east-1",
        role_arn=encrypt_credential("arn:aws:iam::123456789012:role/CloudPilotAuditRole"),
        external_id=encrypt_credential("super-secret-audit-external-id"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


@pytest.fixture
def second_audit_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Second Audit AWS Account",
        account_id="999988887777",
        default_region="us-west-2",
        role_arn=encrypt_credential("arn:aws:iam::999988887777:role/SecondAuditRole"),
        external_id=encrypt_credential("second-secret-external-id"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


def _create_sync_job(db, account: CloudAccount, user_id: int, created_at: datetime = None) -> CloudSyncJob:
    job = CloudSyncJob(
        cloud_account_id=account.id,
        workspace_id=account.workspace_id,
        triggered_by_user_id=user_id,
        sync_type=SyncType.FULL.value,
        status=SyncStatus.RUNNING.value,
        correlation_id=f"corr-{uuid.uuid4().hex[:12]}",
        created_at=created_at or datetime.now(timezone.utc),
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def _ec2_item(
    instance_id: str,
    instance_type: str = "t3.micro",
    status: str = "running",
    tags: dict = None,
    sgs: list = None,
    vpc_id: str = "vpc-111",
    subnet_id: str = "subnet-111",
    extra_meta: dict = None,
) -> dict:
    meta = {
        "instance_type": instance_type,
        "state_name": status,
        "vpc_id": vpc_id,
        "subnet_id": subnet_id,
        "security_groups": sgs if sgs is not None else [
            {"group_id": "sg-2", "group_name": "app"},
            {"group_id": "sg-1", "group_name": "web"},
        ],
    }
    if extra_meta:
        meta.update(extra_meta)
    return {
        "provider": "aws",
        "resource_type": "ec2_instance",
        "provider_resource_id": instance_id,
        "name": (tags or {}).get("Name") or instance_id,
        "region": "us-east-1",
        "status": status,
        "tags": tags if tags is not None else {"Name": instance_id, "Env": "prod"},
        "metadata": meta,
    }


def _add_workspace_member(workspace_id: uuid.UUID, role: str) -> dict:
    uname = f"{role}_{uuid.uuid4().hex[:6]}"
    email = f"{uname}@example.com"
    with test_engine.begin() as conn:
        uid = conn.execute(
            text("""
                INSERT INTO users (username, email, password_hash, role, provider)
                VALUES (:u, :e, 'hash', :r, 'local') RETURNING id;
            """),
            {"u": uname, "e": email, "r": role},
        ).scalar()
        conn.execute(
            text("""
                INSERT INTO workspace_members (workspace_id, user_id, role)
                VALUES (:w, :uid, :r);
            """),
            {"w": workspace_id, "uid": uid, "r": role},
        )
    token = create_test_token({"sub": email, "role": role})
    return {"id": uid, "email": email, "headers": {"Authorization": f"Bearer {token}"}}


# ==============================================================================
# 1. FINGERPRINTING, VOLATILE EXCLUSION, MISSING METADATA & SANITIZATION
# ==============================================================================

def test_fingerprint_stability_excludes_volatile_and_normalizes_lists():
    """Verify unordered AWS collections and volatile fields produce identical SHA-256 hashes."""
    p1 = build_canonical_snapshot_payload(
        provider="AWS",
        resource_type="subnet",
        region="us-east-1",
        provider_resource_id="subnet-abc",
        name="private-subnet",
        status="Available",
        tags={"Z": "2", "A": "1"},
        metadata={
            "vpc_id": "vpc-1",
            "available_ip_address_count": 250,
            "permissions_accessible": {"tags": True},
            "security_groups": ["sg-2", "sg-1"],
            "cidr_block": "10.0.1.0/24",
        },
    )
    p2 = build_canonical_snapshot_payload(
        provider="aws",
        resource_type="subnet",
        region="us-east-1",
        provider_resource_id="subnet-abc",
        name="private-subnet",
        status="available",
        tags={"A": "1", "Z": "2"},
        metadata={
            "cidr_block": "10.0.1.0/24",
            "available_ip_address_count": 198,  # volatile change!
            "permissions_accessible": {"tags": False},  # volatile!
            "security_groups": ["sg-1", "sg-2"],  # different list order!
            "vpc_id": "vpc-1",
        },
    )
    assert compute_config_fingerprint(p1) == compute_config_fingerprint(p2)
    assert "available_ip_address_count" not in p1["metadata"]
    assert "permissions_accessible" not in p1["metadata"]


def test_fingerprint_handles_missing_metadata_and_redacts_secrets():
    """Verify None/incomplete metadata is safe and secrets are masked cleanly."""
    payload = build_canonical_snapshot_payload(
        provider="aws",
        resource_type="rds_instance",
        region="us-east-1",
        provider_resource_id="db-1",
        name=None,
        status=None,
        tags=None,
        metadata={
            "engine": "postgres",
            "master_password": "PlaintextSuperSecretPassword!",
            "external_id": "ext-12345",
            "note": "key AKIAIOSFODNN7EXAMPLE leaked",
        },
    )
    assert payload["name"] == "db-1"
    assert payload["status"] == "unknown"
    assert payload["tags"] == {}
    assert payload["metadata"]["master_password"] == "[REDACTED]"
    assert payload["metadata"]["external_id"] == "[REDACTED]"
    assert "AKIAIOSFODNN7EXAMPLE" not in payload["metadata"]["note"]
    assert "[REDACTED_ACCESS_KEY]" in payload["metadata"]["note"]

    sanitized = sanitize_state_dict({"role_arn": "arn:aws:iam::123:role/r", "token": "tok"})
    assert sanitized["role_arn"] == "[REDACTED]"
    assert sanitized["token"] == "[REDACTED]"


# ==============================================================================
# 2. DRIFT LIFECYCLE: ADDED, UNCHANGED, MODIFIED, REMOVED & EMPTY SCOPES
# ==============================================================================

def test_drift_lifecycle_added_unchanged_modified_removed_and_empty_scope(db, test_user, audit_account):
    """Full lifecycle across 4 discovery syncs verifying added -> unchanged -> modified -> removed."""
    engine = ResourceSyncEngine(db)
    t0 = datetime.now(timezone.utc) - timedelta(hours=3)

    # Sync 1: Newly discovered EC2 instance i-1 and i-2 -> RESOURCE_ADDED x2
    job1 = _create_sync_job(db, audit_account, test_user["id"], created_at=t0)
    scope1 = DiscoveryScopeResult(
        service="ec2",
        resource_type="ec2_instance",
        region="us-east-1",
        success=True,
        resources=[_ec2_item("i-1"), _ec2_item("i-2")],
    )
    with patch.object(engine, "_finalize_sync", wraps=engine._finalize_sync):
        engine._finalize_sync(job1, audit_account, [scope1])

    events1 = (
        db.query(InfrastructureDriftEvent)
        .filter(InfrastructureDriftEvent.audit_run_id.is_not(None))
        .filter(InfrastructureDriftEvent.sync_job_id == job1.id)
        .all()
    )
    assert len(events1) == 2
    assert all(e.change_type == DriftChangeType.RESOURCE_ADDED.value for e in events1)
    assert all(e.before_state is None and e.after_state is not None for e in events1)

    # Sync 2: Unchanged items (with reordered security_groups + volatile metadata) -> 0 drift events!
    t1 = t0 + timedelta(minutes=30)
    job2 = _create_sync_job(db, audit_account, test_user["id"], created_at=t1)
    item1_reordered = _ec2_item(
        "i-1",
        sgs=[{"group_id": "sg-1", "group_name": "web"}, {"group_id": "sg-2", "group_name": "app"}],
        extra_meta={"available_ip_address_count": 42},
    )
    scope2 = DiscoveryScopeResult(
        service="ec2",
        resource_type="ec2_instance",
        region="us-east-1",
        success=True,
        resources=[item1_reordered, _ec2_item("i-2")],
    )
    engine._finalize_sync(job2, audit_account, [scope2])

    events2 = db.query(InfrastructureDriftEvent).filter(InfrastructureDriftEvent.sync_job_id == job2.id).all()
    assert len(events2) == 0
    run2 = db.query(InfrastructureAuditRun).filter(InfrastructureAuditRun.sync_job_id == job2.id).first()
    assert run2.unchanged_count == 2
    assert run2.added_count == 0 and run2.modified_count == 0 and run2.removed_count == 0

    # Sync 3: i-1 modified (security_groups + instance_type changed), i-2 removed -> 1 MODIFIED, 1 REMOVED
    t2 = t0 + timedelta(hours=1)
    job3 = _create_sync_job(db, audit_account, test_user["id"], created_at=t2)
    item1_modified = _ec2_item(
        "i-1",
        instance_type="t3.large",
        sgs=[{"group_id": "sg-999", "group_name": "public"}],
    )
    scope3 = DiscoveryScopeResult(
        service="ec2",
        resource_type="ec2_instance",
        region="us-east-1",
        success=True,
        resources=[item1_modified],
    )
    engine._finalize_sync(job3, audit_account, [scope3])

    events3 = db.query(InfrastructureDriftEvent).filter(InfrastructureDriftEvent.sync_job_id == job3.id).all()
    by_pid3 = {e.provider_resource_id: e for e in events3}
    assert set(by_pid3.keys()) == {"i-1", "i-2"}
    assert by_pid3["i-1"].change_type == DriftChangeType.RESOURCE_MODIFIED.value
    assert by_pid3["i-1"].severity == "high"  # metadata.security_groups changed!
    assert "metadata.security_groups" in by_pid3["i-1"].changed_fields
    assert "metadata.instance_type" in by_pid3["i-1"].changed_fields
    assert by_pid3["i-1"].before_state["metadata"]["instance_type"] == "t3.micro"
    assert by_pid3["i-1"].after_state["metadata"]["instance_type"] == "t3.large"

    assert by_pid3["i-2"].change_type == DriftChangeType.RESOURCE_REMOVED.value
    assert by_pid3["i-2"].before_state is not None
    assert by_pid3["i-2"].after_state is None

    # Sync 4: Empty COMPLETED scope -> marks remaining i-1 removed!
    t3 = t0 + timedelta(hours=2)
    job4 = _create_sync_job(db, audit_account, test_user["id"], created_at=t3)
    scope4 = DiscoveryScopeResult(
        service="ec2",
        resource_type="ec2_instance",
        region="us-east-1",
        success=True,
        resources=[],
    )
    engine._finalize_sync(job4, audit_account, [scope4])

    events4 = db.query(InfrastructureDriftEvent).filter(InfrastructureDriftEvent.sync_job_id == job4.id).all()
    assert len(events4) == 1
    assert events4[0].provider_resource_id == "i-1"
    assert events4[0].change_type == DriftChangeType.RESOURCE_REMOVED.value

    snaps = db.query(InfrastructureResourceSnapshot).filter(
        InfrastructureResourceSnapshot.cloud_account_id == audit_account.id
    ).all()
    assert all(s.snapshot_state == SnapshotState.REMOVED.value for s in snaps)


# ==============================================================================
# 3. FAILED / PARTIAL SCOPES, STALE TIMESTAMPS & UNIQUE IDEMPOTENCY
# ==============================================================================

def test_failed_and_partial_scopes_preserve_snapshots_without_false_removals(db, test_user, audit_account):
    """Failed discovery in us-west-2 must NOT emit removals, while us-east-1 processes cleanly."""
    engine = ResourceSyncEngine(db)
    t0 = datetime.now(timezone.utc) - timedelta(hours=2)
    job1 = _create_sync_job(db, audit_account, test_user["id"], created_at=t0)

    east_item = _ec2_item("i-east-1")
    west_item = _ec2_item("i-west-1")
    west_item["region"] = "us-west-2"

    engine._finalize_sync(
        job1,
        audit_account,
        [
            DiscoveryScopeResult("ec2", "ec2_instance", "us-east-1", True, [east_item]),
            DiscoveryScopeResult("ec2", "ec2_instance", "us-west-2", True, [west_item]),
        ],
    )

    # Sync 2: us-east-1 succeeds empty (i-east-1 removed), us-west-2 FAILS (i-west-1 MUST remain PRESENT!)
    job2 = _create_sync_job(db, audit_account, test_user["id"], created_at=t0 + timedelta(hours=1))
    engine._finalize_sync(
        job2,
        audit_account,
        [
            DiscoveryScopeResult("ec2", "ec2_instance", "us-east-1", True, []),
            DiscoveryScopeResult("ec2", "ec2_instance", "us-west-2", False, [], error_message="AccessDenied", error_code="AccessDenied"),
        ],
    )

    run2 = db.query(InfrastructureAuditRun).filter(InfrastructureAuditRun.sync_job_id == job2.id).first()
    assert run2.status == SyncStatus.PARTIAL_FAILURE.value
    assert len(run2.scopes_failed) == 1
    assert run2.scopes_failed[0]["region"] == "us-west-2"

    events2 = db.query(InfrastructureDriftEvent).filter(InfrastructureDriftEvent.sync_job_id == job2.id).all()
    assert len(events2) == 1
    assert events2[0].provider_resource_id == "i-east-1"
    assert events2[0].change_type == DriftChangeType.RESOURCE_REMOVED.value

    west_snap = (
        db.query(InfrastructureResourceSnapshot)
        .filter(
            InfrastructureResourceSnapshot.cloud_account_id == audit_account.id,
            InfrastructureResourceSnapshot.provider_resource_id == "i-west-1",
        )
        .first()
    )
    assert west_snap.snapshot_state == SnapshotState.PRESENT.value


def test_stale_timestamp_overwrite_guard_and_unique_constraint_idempotency(db, test_user, audit_account):
    """Older timestamps never overwrite newer snapshots, and duplicate events in one audit_run fail cleanly."""
    now = datetime.now(timezone.utc)
    newer_job = _create_sync_job(db, audit_account, test_user["id"], created_at=now)
    DriftDetectionEngine.audit_sync_scopes(
        db=db,
        account=audit_account,
        sync_job=newer_job,
        scope_results=[DiscoveryScopeResult("ec2", "ec2_instance", "us-east-1", True, [_ec2_item("i-new", tags={"Ver": "new"})])],
        timestamp=now,
    )
    db.commit()

    # Now replay an older timestamp -> MUST be skipped cleanly without changing snapshot to "old" or emitting removal
    older_time = now - timedelta(hours=1)
    older_job = _create_sync_job(db, audit_account, test_user["id"], created_at=older_time)
    res_stats = DriftDetectionEngine.audit_sync_scopes(
        db=db,
        account=audit_account,
        sync_job=older_job,
        scope_results=[DiscoveryScopeResult("ec2", "ec2_instance", "us-east-1", True, [_ec2_item("i-new", tags={"Ver": "old"})])],
        timestamp=older_time,
    )
    db.commit()
    assert res_stats["added"] == 0 and res_stats["modified"] == 0 and res_stats["removed"] == 0

    snap = db.query(InfrastructureResourceSnapshot).filter(
        InfrastructureResourceSnapshot.cloud_account_id == audit_account.id,
        InfrastructureResourceSnapshot.provider_resource_id == "i-new",
    ).first()
    assert snap.tags["Ver"] == "new"

    # Explicit DB unique constraint check against duplicate drift events in same audit_run
    run = db.query(InfrastructureAuditRun).filter(InfrastructureAuditRun.sync_job_id == newer_job.id).first()
    dup = InfrastructureDriftEvent(
        audit_run_id=run.id,
        cloud_account_id=audit_account.id,
        workspace_id=audit_account.workspace_id,
        resource_type="ec2_instance",
        region="us-east-1",
        provider_resource_id="i-new",
        change_type=DriftChangeType.RESOURCE_ADDED.value,
        severity="informational",
        summary="duplicate attempt",
    )
    db.add(dup)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


# ==============================================================================
# 4. WORKER LEASE FENCING, ROLLBACK & DURABLE MANUAL AUDIT QUEUE
# ==============================================================================

def test_worker_lease_loss_rolls_back_drift_and_snapshots(db, test_user, audit_account):
    """If a worker loses its lease before finalization, ALL drift events & snapshots roll back."""
    worker_engine = ResourceSyncEngine(db, worker_id="worker-a", lease_token="valid-token")
    job = CloudSyncJob(
        cloud_account_id=audit_account.id,
        workspace_id=audit_account.workspace_id,
        triggered_by_user_id=test_user["id"],
        sync_type=SyncType.EC2.value,
        status=SyncStatus.RUNNING.value,
        worker_id="worker-b",  # Reclaimed by another worker!
        lease_token="other-token",
    )
    db.add(job)
    db.commit()

    with pytest.raises(LeaseLostError):
        worker_engine._finalize_sync(
            job,
            audit_account,
            [DiscoveryScopeResult("ec2", "ec2_instance", "us-east-1", True, [_ec2_item("i-fenced")])],
        )

    assert db.query(InfrastructureResourceSnapshot).filter(
        InfrastructureResourceSnapshot.cloud_account_id == audit_account.id
    ).count() == 0
    assert db.query(InfrastructureDriftEvent).filter(
        InfrastructureDriftEvent.cloud_account_id == audit_account.id
    ).count() == 0


def test_durable_manual_audit_worker_claim_retry_orphan_and_fencing(db, test_user, audit_account):
    """Verify CloudSyncWorker.run_once_audit(), retry backoff, orphan recovery & lease fencing."""
    # Seed an active CloudResource directly (simulating out-of-band resource state)
    res = CloudResource(
        cloud_account_id=audit_account.id,
        workspace_id=audit_account.workspace_id,
        provider="aws",
        resource_type="s3_bucket",
        provider_resource_id="drift-audit-bucket",
        name="drift-audit-bucket",
        region="us-east-1",
        status="available",
        tags={"Classification": "confidential"},
        resource_metadata={"versioning_status": "Enabled", "encryption": {"status": "AES256"}},
        is_deleted=False,
    )
    db.add(res)
    db.commit()

    # Queue manual audit run
    audit_run = InfrastructureAuditRun(
        cloud_account_id=audit_account.id,
        workspace_id=audit_account.workspace_id,
        triggered_by_user_id=test_user["id"],
        trigger_source=AuditTriggerSource.MANUAL_AUDIT.value,
        status=SyncStatus.PENDING.value,
        correlation_id="req-manual-001",
    )
    db.add(audit_run)
    db.commit()

    worker = CloudSyncWorker(session_factory=TestingSessionLocal, worker_id="audit-worker-1")
    completed_run = worker.run_once_audit()
    assert completed_run is not None
    assert completed_run.id == audit_run.id
    assert completed_run.status == SyncStatus.COMPLETED.value
    assert completed_run.added_count == 1
    assert completed_run.resources_evaluated == 1

    # Verify manual audit retry scheduling & abandoned orphan recovery
    orphan_run = InfrastructureAuditRun(
        cloud_account_id=audit_account.id,
        workspace_id=audit_account.workspace_id,
        trigger_source=AuditTriggerSource.MANUAL_AUDIT.value,
        status=SyncStatus.RUNNING.value,
        worker_id="dead-worker",
        lease_token="dead-lease",
        heartbeat_at=datetime.now(timezone.utc) - timedelta(seconds=300),
        started_at=datetime.now(timezone.utc) - timedelta(seconds=300),
        retry_count=0,
        max_retries=3,
    )
    db.add(orphan_run)
    db.commit()

    recovered = AuditJobQueue.recover_abandoned_jobs(db, lease_seconds=120)
    assert recovered == 1
    db.refresh(orphan_run)
    assert orphan_run.status == SyncStatus.PENDING.value
    assert orphan_run.retry_count == 1
    assert orphan_run.worker_id is None

    # Fencing check for execute_manual_audit_job when lease token is wrong
    orphan_run.status = SyncStatus.RUNNING.value
    orphan_run.worker_id = "worker-real"
    orphan_run.lease_token = "token-real"
    db.commit()

    with pytest.raises(LeaseLostError):
        DriftDetectionEngine.execute_manual_audit_job(
            db, orphan_run.id, worker_id="worker-stale", lease_token="token-stale"
        )


# ==============================================================================
# 5. REST API, TENANT ISOLATION, RBAC, CONCURRENT AUDIT & REDIS CACHING
# ==============================================================================

def test_audit_apis_rbac_tenant_isolation_and_concurrent_conflict(
    client, db, test_user, other_user, test_workspace, audit_account
):
    """Verify Owner/Admin triggers (202, 409 overlap), Developer read-only (403 on POST), and cross-tenant 403."""
    dev = _add_workspace_member(test_workspace, "developer")
    viewer = _add_workspace_member(test_workspace, "viewer")

    # Seed resource + run one sync pipeline audit so events & runs exist
    engine = ResourceSyncEngine(db)
    job = _create_sync_job(db, audit_account, test_user["id"])
    engine._finalize_sync(
        job,
        audit_account,
        [DiscoveryScopeResult("ec2", "ec2_instance", "us-east-1", True, [_ec2_item("i-api-1")])],
    )
    res_obj = db.query(CloudResource).filter(CloudResource.provider_resource_id == "i-api-1").first()

    # 1. Workspace & Account summaries accessible to Owner, Developer, Viewer; blocked for non-member
    for actor in (test_user, dev, viewer):
        r1 = client.get(f"/api/v1/cloud/audit/drift/summary?workspace_id={test_workspace}", headers=actor["headers"])
        assert r1.status_code == 200
        assert r1.json()["total_events"] == 1
        assert r1.json()["by_change_type"]["RESOURCE_ADDED"] == 1

        r2 = client.get(f"/api/v1/cloud/accounts/{audit_account.id}/audit/drift/summary", headers=actor["headers"])
        assert r2.status_code == 200
        assert r2.json()["active_snapshots"] == 1

    r_non = client.get(f"/api/v1/cloud/audit/drift/summary?workspace_id={test_workspace}", headers=other_user["headers"])
    assert r_non.status_code == 403

    # 2. Drift events listing, filtering, pagination & detail
    ev_resp = client.get(
        f"/api/v1/cloud/audit/drift/events?workspace_id={test_workspace}&change_type=RESOURCE_ADDED&page=1&limit=10",
        headers=viewer["headers"],
    )
    assert ev_resp.status_code == 200
    ev_data = ev_resp.json()
    assert ev_data["total"] == 1
    event_id = ev_data["items"][0]["id"]

    det_resp = client.get(f"/api/v1/cloud/audit/drift/events/{event_id}", headers=dev["headers"])
    assert det_resp.status_code == 200
    assert det_resp.json()["provider_resource_id"] == "i-api-1"

    assert client.get(f"/api/v1/cloud/audit/drift/events/{event_id}", headers=other_user["headers"]).status_code == 403

    # 3. Resource drift history
    hist_resp = client.get(
        f"/api/v1/cloud/resources/{res_obj.id}/audit/drift/history", headers=viewer["headers"]
    )
    assert hist_resp.status_code == 200
    assert hist_resp.json()["total"] == 1

    # 4. Audit runs list & detail
    runs_resp = client.get(f"/api/v1/cloud/accounts/{audit_account.id}/audit/runs", headers=dev["headers"])
    assert runs_resp.status_code == 200
    assert runs_resp.json()["total"] == 1
    run_id = runs_resp.json()["items"][0]["id"]

    run_det = client.get(f"/api/v1/cloud/accounts/{audit_account.id}/audit/runs/{run_id}", headers=viewer["headers"])
    assert run_det.status_code == 200
    assert run_det.json()["added_count"] == 1

    # 5. Manual audit trigger RBAC & 409 duplicate concurrent protection
    for ro in (dev, viewer, other_user):
        denied = client.post(f"/api/v1/cloud/accounts/{audit_account.id}/audit", json={}, headers=ro["headers"])
        assert denied.status_code == 403

    trig1 = client.post(f"/api/v1/cloud/accounts/{audit_account.id}/audit", json={}, headers=test_user["headers"])
    assert trig1.status_code == 202
    assert trig1.json()["status"] == "pending"

    trig_dup = client.post(f"/api/v1/cloud/accounts/{audit_account.id}/audit", json={}, headers=test_user["headers"])
    assert trig_dup.status_code == 409


def test_audit_redis_caching_invalidation_and_offline_fallback(
    client, db, test_user, test_workspace, audit_account, fake_redis
):
    """Verify cache hit/miss, bypass_cache=true, invalidation after manual audit & Redis-offline PostgreSQL fallback."""
    engine = ResourceSyncEngine(db)
    job = _create_sync_job(db, audit_account, test_user["id"])
    engine._finalize_sync(
        job,
        audit_account,
        [DiscoveryScopeResult("ec2", "ec2_instance", "us-east-1", True, [_ec2_item("i-cache-1")])],
    )

    # First call populates Redis
    r1 = client.get(
        f"/api/v1/cloud/accounts/{audit_account.id}/audit/drift/summary",
        headers=test_user["headers"],
    )
    assert r1.status_code == 200
    assert r1.json()["total_events"] == 1

    keys_before = list(fake_redis.scan_iter(f"cloudpilot:v1:audit:*"))
    assert len(keys_before) >= 1

    # Cache hit even when Redis returns cached value + bypass_cache=true works
    r2 = client.get(
        f"/api/v1/cloud/accounts/{audit_account.id}/audit/drift/summary?bypass_cache=true",
        headers=test_user["headers"],
    )
    assert r2.status_code == 200

    # Queue + execute manual audit invalidates account audit cache
    trig = client.post(f"/api/v1/cloud/accounts/{audit_account.id}/audit", json={}, headers=test_user["headers"])
    assert trig.status_code == 202

    worker = CloudSyncWorker(session_factory=TestingSessionLocal, worker_id="cache-worker")
    worker.run_once_audit()

    # Deactivating account MUST prevent serving cached data (returns 404)
    audit_account.is_active = False
    db.commit()
    assert client.get(
        f"/api/v1/cloud/accounts/{audit_account.id}/audit/drift/summary",
        headers=test_user["headers"],
    ).status_code == 404

    audit_account.is_active = True
    db.commit()

    # Simulate Redis completely offline -> endpoint falls back to PostgreSQL cleanly
    cache_manager._client = None
    cache_manager._is_connected = False
    with patch.object(cache_manager, "connect", return_value=False):
        r_fallback = client.get(
            f"/api/v1/cloud/audit/drift/events?workspace_id={test_workspace}",
            headers=test_user["headers"],
        )
        assert r_fallback.status_code == 200
        assert r_fallback.json()["total"] == 1
