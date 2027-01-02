"""
CloudPilot — Resource Synchronization Engine & Database Reconciliation (Phase 3B.4).

Responsibilities:
1. Orchestrates AWS resource discovery for EC2, S3, VPC, and RDS using existing discovery modules.
2. Manages CloudSyncJob lifecycle (PENDING -> RUNNING -> COMPLETED / PARTIAL_FAILURE / FAILED).
3. Performs high-performance PostgreSQL bulk upserts on (cloud_account_id, resource_type, provider_resource_id).
4. Safely reconciles stale resources strictly within verified, successful discovery scopes.
5. Preserves existing resources whenever a discovery scope fails or partially degrades.
6. Enforces tenant and cloud account isolation.
7. Prevents concurrent overlapping synchronizations for the same cloud account using PostgreSQL advisory locking.
8. Recovers zombie/stale jobs that exceed execution timeout limits.
9. Strictly excludes temporary credentials, session tokens, or sensitive secrets from logs, DB, and errors.
"""

import json
import logging
import uuid
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from sqlalchemy import select, update, func, text, or_, and_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import WORKER_MAX_ATTEMPTS, WORKER_JOB_LEASE_SECONDS
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    CloudResource,
    CloudSyncJob,
    SyncStatus,
    SyncType,
    ResourceType,
)
from app.providers.aws.session import (
    AWSSessionManager,
    AWSSessionError,
    AWSAuthError,
    AWSValidationError,
    AWSConnectionError,
    AWSThrottlingError,
    AWSDiscoveryError,
)
from app.providers.aws.ec2 import EC2Discovery
from app.providers.aws.s3 import S3Discovery
from app.providers.aws.vpc import VPCDiscovery
from app.providers.aws.rds import RDSDiscovery
from app.services.relationship_engine import RelationshipEngine
from app.services.intelligence import InfrastructureAnalyzer
from app.services.security import SecurityAnalyzer
from app.services.audit import DriftDetectionEngine
from app.core.logging import get_logger, correlation_id_ctx, request_id_ctx
from app.core.metrics import metrics_registry

logger = get_logger("cloudpilot.discovery_engine")

# Timeout threshold after which a RUNNING job is considered a zombie / dead worker (30 minutes)
JOB_TIMEOUT_MINUTES = 30


# ── Domain Exceptions ────────────────────────────────────────────────────────

class SyncEngineError(Exception):
    """Base exception for sync engine failures."""
    pass


class LeaseLostError(SyncEngineError):
    """Raised when a worker attempts to mutate or finalize a job after its lease has been lost or reclaimed."""
    pass


class ConcurrentSyncError(SyncEngineError):
    """Raised when another sync operation is actively running for the cloud account."""
    pass


class CloudAccountNotFoundError(SyncEngineError):
    """Raised when the specified cloud account does not exist."""
    pass


class SyncJobNotFoundError(SyncEngineError):
    """Raised when the specified sync job does not exist."""
    pass


class RecoverableSyncError(SyncEngineError):
    """Raised when sync fails due to transient network, throttling, or connection errors."""
    pass


def is_recoverable_error(exc: Exception) -> bool:
    """
    Classifies whether an exception is transient/recoverable
    (network glitches, timeouts, throttling, rate limits, transient DB errors)
    vs permanent configuration errors (invalid role ARN, AccessDenied, auth errors).
    """
    if isinstance(exc, (AWSConnectionError, AWSThrottlingError)):
        return True
    msg = str(exc).lower()
    transient_patterns = [
        "throttling", "requestlimitexceeded", "rate exceeded",
        "timeout", "timed out", "connection reset", "connection refused",
        "endpointconnectionerror", "connecttimeouterror", "readtimeouterror",
        "serviceunavailable", "internalservererror", "503", "504", "500",
        "deadlock detected", "could not serialize access", "operationalerror"
    ]
    return any(p in msg for p in transient_patterns)


# ── Discovery Scope Data Structure ──────────────────────────────────────────

@dataclass
class DiscoveryScopeResult:
    """
    Encapsulates the discovery result for a specific resource type and regional scope.
    Reconciliation is strictly gated on success == True.
    """
    service: str              # "ec2", "s3", "vpc", "rds"
    resource_type: str        # ResourceType.value (e.g. "ec2_instance", "s3_bucket")
    region: str               # AWS region or "global" for S3
    success: bool             # Gating flag for reconciliation
    resources: List[Dict[str, Any]] = field(default_factory=list)
    error_message: Optional[str] = None
    error_code: Optional[str] = None


# ── ResourceSyncEngine ──────────────────────────────────────────────────────

class ResourceSyncEngine:
    """
    Core synchronization and database reconciliation engine for CloudPilot.
    """

    def __init__(
        self,
        db: Session,
        worker_id: Optional[str] = None,
        lease_token: Optional[str] = None
    ):
        self.db = db
        self.worker_id = worker_id
        self.lease_token = lease_token

    # ── Job Management ──────────────────────────────────────────────────────

    def create_sync_job(
        self,
        cloud_account_id: uuid.UUID,
        workspace_id: uuid.UUID,
        sync_type: Union[SyncType, str] = SyncType.FULL,
        triggered_by_user_id: Optional[int] = None,
        correlation_id: Optional[str] = None,
    ) -> CloudSyncJob:
        """
        Creates a new CloudSyncJob in PENDING state.
        Validates the existence of the cloud account and workspace.
        """
        st_val = sync_type.value if isinstance(sync_type, SyncType) else str(sync_type).lower()
        if st_val not in [e.value for e in SyncType]:
            raise ValueError(f"Invalid sync_type '{sync_type}'. Must be one of {[e.value for e in SyncType]}")

        # Verify cloud account exists
        account = self.db.query(CloudAccount).filter(
            CloudAccount.id == cloud_account_id,
            CloudAccount.workspace_id == workspace_id,
            CloudAccount.is_active == True
        ).first()

        if not account:
            raise CloudAccountNotFoundError(
                f"Cloud account {cloud_account_id} not found or inactive in workspace {workspace_id}."
            )

        resolved_corr_id = correlation_id or correlation_id_ctx.get() or request_id_ctx.get() or str(uuid.uuid4())

        job = CloudSyncJob(
            cloud_account_id=cloud_account_id,
            workspace_id=workspace_id,
            triggered_by_user_id=triggered_by_user_id,
            correlation_id=resolved_corr_id,
            status=SyncStatus.PENDING.value,
            sync_type=st_val,
            total_resources=0,
            discovered_resources=0,
            updated_resources=0,
            deleted_resources=0,
            summary={},
            errors=[],
            attempts=0,
            max_attempts=WORKER_MAX_ATTEMPTS,
            worker_id=None,
            lease_token=None,
            heartbeat_at=None,
            next_retry_at=None,
        )
        self.db.add(job)
        self.db.commit()
        self.db.refresh(job)

        # Invalidate sync status cache so clients immediately see the new PENDING job
        try:
            from app.core.cache import cache_manager
            cache_manager.invalidate_sync_status(workspace_id, cloud_account_id)
        except Exception as exc:
            logger.warning(f"Failed to invalidate sync status on job create: {exc}")

        return job

    def sync_account(
        self,
        cloud_account_id: uuid.UUID,
        workspace_id: uuid.UUID,
        sync_type: Union[SyncType, str] = SyncType.FULL,
        triggered_by_user_id: Optional[int] = None,
        regions: Optional[List[str]] = None,
    ) -> CloudSyncJob:
        """
        Convenience method to create and synchronously execute a sync job.
        """
        job = self.create_sync_job(
            cloud_account_id=cloud_account_id,
            workspace_id=workspace_id,
            sync_type=sync_type,
            triggered_by_user_id=triggered_by_user_id,
        )
        return self.execute_sync(job.id, regions=regions)

    def _is_account_and_workspace_active(self, account_id: uuid.UUID, workspace_id: uuid.UUID) -> bool:
        """Checks in PostgreSQL that both the CloudAccount and its parent Workspace remain active."""
        row = self.db.execute(
            text("""
                SELECT 1
                FROM cloud_accounts ca
                JOIN workspaces w ON w.id = ca.workspace_id
                WHERE ca.id = :account_id
                  AND w.id = :workspace_id
                  AND ca.is_active = TRUE
                  AND w.is_active = TRUE
            """),
            {"account_id": account_id, "workspace_id": workspace_id},
        ).scalar()
        return bool(row)

    def recover_zombie_jobs(
        self,
        cloud_account_id: uuid.UUID,
        lease_seconds: Optional[int] = None,
    ) -> int:
        """
        Detects and fails genuinely abandoned RUNNING jobs using worker heartbeat age and lease ownership.
        Never terminates active long-running jobs that have refreshed heartbeat_at within lease_seconds.
        Legacy in-process jobs without heartbeats fall back to JOB_TIMEOUT_MINUTES.
        """
        now_utc = datetime.now(timezone.utc)
        effective_lease = lease_seconds if lease_seconds is not None else WORKER_JOB_LEASE_SECONDS
        lease_cutoff = now_utc - timedelta(seconds=effective_lease)
        legacy_cutoff = now_utc - timedelta(minutes=JOB_TIMEOUT_MINUTES)

        stale_ids = (
            self.db.execute(
                select(CloudSyncJob.id)
                .where(
                    CloudSyncJob.cloud_account_id == cloud_account_id,
                    CloudSyncJob.status == SyncStatus.RUNNING.value,
                    or_(
                        and_(
                            CloudSyncJob.heartbeat_at.is_not(None),
                            CloudSyncJob.heartbeat_at < lease_cutoff,
                        ),
                        and_(
                            CloudSyncJob.heartbeat_at.is_(None),
                            CloudSyncJob.started_at < legacy_cutoff,
                        ),
                    ),
                )
                .with_for_update(skip_locked=True)
            )
            .scalars()
            .all()
        )

        if not stale_ids:
            return 0

        stale_jobs = (
            self.db.query(CloudSyncJob)
            .filter(CloudSyncJob.id.in_(stale_ids))
            .all()
        )

        recovered_count = 0
        for job in stale_jobs:
            err_code = "WORKER_LEASE_EXPIRED" if job.heartbeat_at is not None else "ZOMBIE_JOB_TIMEOUT"
            job.status = SyncStatus.FAILED.value
            job.completed_at = now_utc
            job.heartbeat_at = None
            job.lease_token = None
            job.errors = list(job.errors or []) + [{
                "service": "orchestrator",
                "error": (
                    f"Job lease expired (no heartbeat within {effective_lease}s)."
                    if job.heartbeat_at is not None
                    else "Job timed out or worker process terminated unexpectedly."
                ),
                "code": err_code,
                "recovered_at": now_utc.isoformat()
            }]
            job.updated_at = now_utc
            recovered_count += 1

        if recovered_count > 0:
            self.db.commit()
            logger.warning(
                f"Recovered {recovered_count} abandoned sync jobs for cloud account {cloud_account_id}."
            )
            # Invalidate sync status cache for recovered accounts
            try:
                from app.core.cache import cache_manager
                for j in stale_jobs:
                    cache_manager.invalidate_sync_status(j.workspace_id, j.cloud_account_id)
            except Exception as exc:
                logger.warning(f"Failed to invalidate sync status after zombie recovery: {exc}")

        return recovered_count

    def _verify_lease_ownership(self, job_id: uuid.UUID, lock_row: bool = False) -> None:
        """
        Verifies that this worker holds the active lease token and the job is running.
        When lock_row=True, acquires a PostgreSQL FOR UPDATE row lock inside the current
        transaction so another worker cannot reclaim or modify the job row before commit.
        Raises LeaseLostError if the lease token was modified, expired, or reclaimed.
        """
        if not (self.worker_id and self.lease_token):
            return

        query = self.db.query(CloudSyncJob.lease_token).filter(
            CloudSyncJob.id == job_id,
            CloudSyncJob.worker_id == self.worker_id,
            CloudSyncJob.status == SyncStatus.RUNNING.value
        )
        if lock_row:
            query = query.with_for_update()

        current_lease = query.scalar()

        if current_lease != self.lease_token:
            self.db.rollback()
            logger.warning(
                f"Fencing violation: worker '{self.worker_id}' lost lease token for job {job_id}",
                extra={"operation": "lease_lost", "job_id": str(job_id), "worker_id": self.worker_id}
            )
            raise LeaseLostError(f"Worker '{self.worker_id}' lost lease token {self.lease_token} for job {job_id}")

    def _heartbeat(self, job: CloudSyncJob) -> None:
        """
        Atomically pushes a heartbeat timestamp update to PostgreSQL for the active running job.
        Uses a conditional UPDATE fenced by (worker_id, lease_token, status='running').
        """
        now_utc = datetime.now(timezone.utc)
        if self.worker_id and self.lease_token:
            stmt = text("""
                UPDATE cloud_sync_jobs
                SET heartbeat_at = :now,
                    updated_at = :now
                WHERE id = :job_id
                  AND worker_id = :worker_id
                  AND lease_token = :lease_token
                  AND status = 'running'
            """)
            res = self.db.execute(stmt, {
                "now": now_utc,
                "job_id": job.id,
                "worker_id": self.worker_id,
                "lease_token": self.lease_token,
            })
            if res.rowcount == 0:
                self.db.rollback()
                logger.warning(
                    f"Fencing violation during heartbeat: worker '{self.worker_id}' lost lease for job {job.id}",
                    extra={"operation": "lease_lost", "job_id": str(job.id), "worker_id": self.worker_id}
                )
                raise LeaseLostError(f"Worker '{self.worker_id}' lost lease token {self.lease_token} for job {job.id}")
            self.db.commit()
            return

        try:
            job.heartbeat_at = now_utc
            self.db.commit()
        except Exception as exc:
            logger.warning(f"Heartbeat pulse failed for job {job.id}: {exc}")

    # ── Concurrency & Locking ───────────────────────────────────────────────

    def _acquire_account_lock(self, cloud_account_id: uuid.UUID) -> bool:
        """
        Attempt to acquire a PostgreSQL advisory transaction lock for the cloud account.
        Derives a stable 64-bit integer from the cloud account UUID.
        """
        lock_id = uuid.UUID(str(cloud_account_id)).int & 0x7FFFFFFFFFFFFFFF
        result = self.db.execute(
            text("SELECT pg_try_advisory_xact_lock(:lock_id)"),
            {"lock_id": lock_id}
        ).scalar()
        return bool(result)

    def _check_active_running_job(self, cloud_account_id: uuid.UUID, current_job_id: uuid.UUID) -> None:
        """
        Checks if another sync job is currently RUNNING for this cloud account.
        First attempts to recover any dead zombie jobs.
        """
        self.recover_zombie_jobs(cloud_account_id)

        active_job = self.db.query(CloudSyncJob).filter(
            CloudSyncJob.cloud_account_id == cloud_account_id,
            CloudSyncJob.id != current_job_id,
            CloudSyncJob.status == SyncStatus.RUNNING.value
        ).first()

        if active_job:
            raise ConcurrentSyncError(
                f"Sync job {active_job.id} is currently running for cloud account {cloud_account_id}. "
                "Overlapping syncs are prevented to protect resource consistency."
            )

    # ── Core Synchronization Workflow ────────────────────────────────────────

    def execute_sync(
        self,
        job_id: uuid.UUID,
        regions: Optional[List[str]] = None,
        raise_on_recoverable: bool = False,
    ) -> CloudSyncJob:
        """
        Executes synchronization for the given CloudSyncJob.
        Transitions state: PENDING -> RUNNING -> COMPLETED / PARTIAL_FAILURE / FAILED.
        """
        job = self.db.query(CloudSyncJob).filter(CloudSyncJob.id == job_id).first()
        if not job:
            raise SyncJobNotFoundError(f"Sync job {job_id} not found.")

        # Check for active running jobs and recover zombies
        self._check_active_running_job(job.cloud_account_id, job.id)

        # Fencing validation: verify this worker still holds the lease
        if self.worker_id and self.lease_token:
            self._verify_lease_ownership(job.id)

        # Transition job to RUNNING if not already transitioned (e.g. by worker atomic claim)
        now_utc = datetime.now(timezone.utc)
        if job.status != SyncStatus.RUNNING.value:
            job.status = SyncStatus.RUNNING.value
            job.started_at = now_utc
        job.heartbeat_at = now_utc
        self.db.commit()
        self.db.refresh(job)

        # Invalidate sync status cache so clients immediately see the RUNNING job
        try:
            from app.core.cache import cache_manager
            cache_manager.invalidate_sync_status(job.workspace_id, job.cloud_account_id)
        except Exception as exc:
            logger.warning(f"Failed to invalidate sync status on job start: {exc}")

        account = self.db.query(CloudAccount).filter(CloudAccount.id == job.cloud_account_id).first()
        if not account or not self._is_account_and_workspace_active(job.cloud_account_id, job.workspace_id):
            return self._fail_job(
                job,
                "Cloud account or workspace is inactive or deleted.",
                code="ACCOUNT_OR_WORKSPACE_INACTIVE",
            )

        if account.provider != "aws":
            return self._fail_job(
                job,
                f"Provider '{account.provider}' is not supported for synchronization. Only 'aws' is supported.",
                code="UNSUPPORTED_PROVIDER"
            )

        # Target regions: use explicit regions, or default to account's default_region, or us-east-1
        target_regions = regions or ([account.default_region] if account.default_region else ["us-east-1"])
        target_regions = [r.strip() for r in target_regions if r and r.strip()]
        if not target_regions:
            target_regions = ["us-east-1"]

        # 1. Establish AWS STS Session
        try:
            session_manager = AWSSessionManager.from_cloud_account(account)
            session_manager.assume_role()
            self._heartbeat(job)
        except LeaseLostError:
            raise
        except (AWSSessionError, Exception) as exc:
            sanitized_err = self._sanitize_error(exc)
            logger.error(f"Failed to establish AWS STS session for account {account.id}: {sanitized_err}")
            if raise_on_recoverable and is_recoverable_error(exc):
                raise RecoverableSyncError(sanitized_err) from exc
            return self._fail_job(job, sanitized_err, code=getattr(exc, "code", "STS_ASSUME_ROLE_FAILED"))

        # 2. Run discovery modules based on sync_type
        scope_results: List[DiscoveryScopeResult] = []
        sync_type = job.sync_type

        try:
            if sync_type in (SyncType.FULL.value, SyncType.EC2.value):
                scope_results.extend(self._discover_ec2(session_manager, target_regions))
                self._heartbeat(job)

            if sync_type in (SyncType.FULL.value, SyncType.S3.value):
                scope_results.extend(self._discover_s3(session_manager))
                self._heartbeat(job)

            if sync_type in (SyncType.FULL.value, SyncType.VPC.value):
                scope_results.extend(self._discover_vpc(session_manager, target_regions))
                self._heartbeat(job)

            if sync_type in (SyncType.FULL.value, SyncType.RDS.value):
                scope_results.extend(self._discover_rds(session_manager, target_regions))
                self._heartbeat(job)

            # 3. Process persistence & safe reconciliation for each scope
            return self._finalize_sync(job, account, scope_results, raise_on_recoverable=raise_on_recoverable)

        except LeaseLostError:
            self.db.rollback()
            raise
        except Exception as exc:
            self.db.rollback()
            sanitized_err = self._sanitize_error(exc)
            logger.exception(f"Unexpected error during sync execution for job {job.id}: {sanitized_err}")
            if raise_on_recoverable and is_recoverable_error(exc):
                raise RecoverableSyncError(sanitized_err) from exc
            return self._fail_job(job, sanitized_err, code="INTERNAL_SYNC_ERROR")

    # ── Modular Discovery Runners ────────────────────────────────────────────

    def _discover_ec2(
        self, session_manager: AWSSessionManager, regions: List[str]
    ) -> List[DiscoveryScopeResult]:
        """Execute EC2 discovery across target regions."""
        results = []
        for region in regions:
            try:
                ec2_disco = EC2Discovery(session_manager, region=region)
                resources = ec2_disco.discover()
                results.append(DiscoveryScopeResult(
                    service="ec2",
                    resource_type=ResourceType.EC2_INSTANCE.value,
                    region=region,
                    success=True,
                    resources=resources
                ))
            except Exception as exc:
                err_msg = self._sanitize_error(exc)
                logger.warning(f"EC2 discovery failed in region {region}: {err_msg}")
                results.append(DiscoveryScopeResult(
                    service="ec2",
                    resource_type=ResourceType.EC2_INSTANCE.value,
                    region=region,
                    success=False,
                    error_message=err_msg,
                    error_code=getattr(exc, "code", "EC2_DISCOVERY_ERROR")
                ))
        return results

    def _discover_s3(
        self, session_manager: AWSSessionManager
    ) -> List[DiscoveryScopeResult]:
        """Execute S3 discovery across the global account namespace."""
        try:
            s3_disco = S3Discovery(session_manager)
            resources = s3_disco.discover()
            return [DiscoveryScopeResult(
                service="s3",
                resource_type=ResourceType.S3_BUCKET.value,
                region="global",
                success=True,
                resources=resources
            )]
        except Exception as exc:
            err_msg = self._sanitize_error(exc)
            logger.warning(f"S3 discovery failed: {err_msg}")
            return [DiscoveryScopeResult(
                service="s3",
                resource_type=ResourceType.S3_BUCKET.value,
                region="global",
                success=False,
                error_message=err_msg,
                error_code=getattr(exc, "code", "S3_DISCOVERY_ERROR")
            )]

    def _discover_vpc(
        self, session_manager: AWSSessionManager, regions: List[str]
    ) -> List[DiscoveryScopeResult]:
        """Execute VPC and network discovery across target regions."""
        results = []
        for region in regions:
            try:
                vpc_disco = VPCDiscovery(session_manager, region=region)
                all_resources = vpc_disco.discover(include_sub_resources=True)

                # Partition into distinct resource type scopes for granular reconciliation
                vpcs = [r for r in all_resources if r["resource_type"] == ResourceType.VPC.value]
                subnets = [r for r in all_resources if r["resource_type"] == ResourceType.SUBNET.value]
                sgs = [r for r in all_resources if r["resource_type"] == ResourceType.SECURITY_GROUP.value]

                results.append(DiscoveryScopeResult(
                    service="vpc",
                    resource_type=ResourceType.VPC.value,
                    region=region,
                    success=True,
                    resources=vpcs
                ))
                results.append(DiscoveryScopeResult(
                    service="vpc",
                    resource_type=ResourceType.SUBNET.value,
                    region=region,
                    success=True,
                    resources=subnets
                ))
                results.append(DiscoveryScopeResult(
                    service="vpc",
                    resource_type=ResourceType.SECURITY_GROUP.value,
                    region=region,
                    success=True,
                    resources=sgs
                ))
            except Exception as exc:
                err_msg = self._sanitize_error(exc)
                logger.warning(f"VPC discovery failed in region {region}: {err_msg}")
                # Emit failed scopes for all 3 resource types so none are reconciled
                for rt in (ResourceType.VPC.value, ResourceType.SUBNET.value, ResourceType.SECURITY_GROUP.value):
                    results.append(DiscoveryScopeResult(
                        service="vpc",
                        resource_type=rt,
                        region=region,
                        success=False,
                        error_message=err_msg,
                        error_code=getattr(exc, "code", "VPC_DISCOVERY_ERROR")
                    ))
        return results

    def _discover_rds(
        self, session_manager: AWSSessionManager, regions: List[str]
    ) -> List[DiscoveryScopeResult]:
        """Execute RDS database discovery across target regions."""
        results = []
        for region in regions:
            try:
                rds_disco = RDSDiscovery(session_manager, region=region)
                resources = rds_disco.discover()
                results.append(DiscoveryScopeResult(
                    service="rds",
                    resource_type=ResourceType.RDS_INSTANCE.value,
                    region=region,
                    success=True,
                    resources=resources
                ))
            except Exception as exc:
                err_msg = self._sanitize_error(exc)
                logger.warning(f"RDS discovery failed in region {region}: {err_msg}")
                results.append(DiscoveryScopeResult(
                    service="rds",
                    resource_type=ResourceType.RDS_INSTANCE.value,
                    region=region,
                    success=False,
                    error_message=err_msg,
                    error_code=getattr(exc, "code", "RDS_DISCOVERY_ERROR")
                ))
        return results

    # ── Persistence & Safe Reconciliation ────────────────────────────────────

    def _finalize_sync(
        self,
        job: CloudSyncJob,
        account: CloudAccount,
        scope_results: List[DiscoveryScopeResult],
        raise_on_recoverable: bool = False,
    ) -> CloudSyncJob:
        """
        Executes atomic bulk upserts and safe scoped reconciliation.
        Calculates aggregate statistics and determines final job state.
        """
        # Acquire transaction-scoped PostgreSQL advisory lock for this cloud account
        # and row-level FOR UPDATE lock on the job row inside the single persistence transaction
        if not self._acquire_account_lock(account.id):
            self.db.rollback()
            raise ConcurrentSyncError(
                f"Could not acquire database persistence lock for cloud account {account.id}; "
                "another synchronization transaction is committing."
            )

        # Fencing validation with FOR UPDATE inside the persistence transaction
        if self.worker_id and self.lease_token:
            try:
                self._verify_lease_ownership(job.id, lock_row=True)
            except LeaseLostError:
                self.db.rollback()
                raise

        # Post-claim lifecycle safety: never persist or publish results after account/workspace deactivation
        if not self._is_account_and_workspace_active(account.id, account.workspace_id):
            return self._fail_job(
                job,
                "Aborted synchronization persistence because cloud account or workspace was deactivated.",
                code="ACCOUNT_OR_WORKSPACE_INACTIVE",
            )

        total_discovered = 0
        total_inserted = 0
        total_updated = 0
        total_deleted = 0

        job_errors: List[Dict[str, Any]] = []
        summary_by_service: Dict[str, Dict[str, int]] = {}

        successful_scopes = 0
        failed_scopes = 0
        completed_scope_keys: Set[Tuple[str, str]] = set()
        failed_scope_keys: Set[Tuple[str, str]] = set()

        now_utc = datetime.now(timezone.utc)

        for scope in scope_results:
            svc = scope.service
            if svc not in summary_by_service:
                summary_by_service[svc] = {"discovered": 0, "inserted": 0, "updated": 0, "deleted": 0}

            if not scope.success:
                failed_scopes += 1
                failed_scope_keys.add((scope.resource_type, scope.region))
                job_errors.append({
                    "service": scope.service,
                    "resource_type": scope.resource_type,
                    "region": scope.region,
                    "error": scope.error_message,
                    "code": scope.error_code,
                    "timestamp": now_utc.isoformat()
                })
                # SAFETY GUARANTEE: Never reconcile a failed discovery scope.
                continue

            successful_scopes += 1
            resources = scope.resources
            scope_discovered = len(resources)
            total_discovered += scope_discovered
            summary_by_service[svc]["discovered"] += scope_discovered

            # Fencing check before persisting discovered resources
            if self.worker_id and self.lease_token:
                self._verify_lease_ownership(job.id)

            # 1. Bulk Upsert discovered resources
            inserted_count, updated_count = self._bulk_upsert_resources(
                account=account,
                resource_type=scope.resource_type,
                resources=resources,
                timestamp=now_utc
            )
            total_inserted += inserted_count
            total_updated += updated_count
            summary_by_service[svc]["inserted"] += inserted_count
            summary_by_service[svc]["updated"] += updated_count

            # Fencing check before reconciling stale resources
            if self.worker_id and self.lease_token:
                self._verify_lease_ownership(job.id)

            # 2. Safe Stale-Resource Reconciliation within this completed scope
            deleted_count = self._reconcile_stale_resources(
                account=account,
                resource_type=scope.resource_type,
                region=scope.region,
                discovered_ids={r["provider_resource_id"] for r in resources},
                timestamp=now_utc
            )
            total_deleted += deleted_count
            summary_by_service[svc]["deleted"] += deleted_count
            completed_scope_keys.add((scope.resource_type, scope.region))

        # 3. Synchronize Resource Relationships, Intelligence, Security Posture & Infrastructure Drift within the same fenced transaction
        relationship_stats = {"created": 0, "deleted": 0, "total_active": 0}
        intelligence_stats = {"created": 0, "updated": 0, "resolved": 0, "total_active": 0}
        security_stats = {"created": 0, "updated": 0, "resolved": 0, "total_active": 0}
        audit_stats = {"audit_run_id": None, "status": None, "added": 0, "removed": 0, "modified": 0, "unchanged": 0}
        lease_check_cb = (
            (lambda: self._verify_lease_ownership(job.id))
            if (self.worker_id and self.lease_token)
            else None
        )
        if completed_scope_keys:
            relationship_stats = RelationshipEngine.sync_relationships_for_scopes(
                db=self.db,
                account=account,
                successful_scopes=completed_scope_keys,
                timestamp=now_utc,
                verify_lease_fn=lease_check_cb,
            )
            intelligence_stats = InfrastructureAnalyzer.analyze_account(
                db=self.db,
                account=account,
                timestamp=now_utc,
                failed_scopes=failed_scope_keys,
                extra_completed_sync_types={job.sync_type} if failed_scopes == 0 else None,
                verify_lease_fn=lease_check_cb,
            )
            security_stats = SecurityAnalyzer.analyze_account(
                db=self.db,
                account=account,
                timestamp=now_utc,
                failed_scopes=failed_scope_keys,
                extra_completed_sync_types={job.sync_type} if failed_scopes == 0 else None,
                verify_lease_fn=lease_check_cb,
            )

        if scope_results:
            audit_stats = DriftDetectionEngine.audit_sync_scopes(
                db=self.db,
                account=account,
                sync_job=job,
                scope_results=scope_results,
                timestamp=now_utc,
                verify_lease_fn=lease_check_cb,
                triggered_by_user_id=job.triggered_by_user_id,
            )

        # Compute total active resources currently in DB for this cloud account
        active_resource_count = self.db.query(func.count(CloudResource.id)).filter(
            CloudResource.cloud_account_id == account.id,
            CloudResource.is_deleted == False
        ).scalar() or 0

        # Determine final status
        if failed_scopes == 0:
            final_status = SyncStatus.COMPLETED.value
        elif successful_scopes > 0:
            final_status = SyncStatus.PARTIAL_FAILURE.value
        else:
            # If all scopes failed and the errors are transient/recoverable, raise for worker retry
            if raise_on_recoverable and any(is_recoverable_error(Exception(e.get("error", ""))) for e in job_errors):
                err_text = "; ".join(e.get("error", "") for e in job_errors)
                raise RecoverableSyncError(err_text)
            final_status = SyncStatus.FAILED.value

        summary_data = {
            "inserted": total_inserted,
            "updated": total_updated,
            "deleted": total_deleted,
            "discovered": total_discovered,
            "successful_scopes": successful_scopes,
            "failed_scopes": failed_scopes,
            "by_service": summary_by_service,
            "relationships": relationship_stats,
            "intelligence": intelligence_stats,
            "security": {
                "created": security_stats.get("created", 0),
                "updated": security_stats.get("updated", 0),
                "resolved": security_stats.get("resolved", 0),
                "total_active": security_stats.get("total_active", 0),
            },
            "drift_audit": audit_stats,
        }

        # Update Job Record with atomic fencing verification
        if self.worker_id and self.lease_token:
            stmt = text("""
                UPDATE cloud_sync_jobs
                SET status = :status,
                    total_resources = :total_resources,
                    discovered_resources = :discovered_resources,
                    updated_resources = :updated_resources,
                    deleted_resources = :deleted_resources,
                    completed_at = :completed_at,
                    heartbeat_at = NULL,
                    errors = :errors,
                    summary = :summary,
                    updated_at = :updated_at
                WHERE id = :job_id
                  AND worker_id = :worker_id
                  AND lease_token = :lease_token
                  AND status = 'running'
            """)
            res = self.db.execute(stmt, {
                "status": final_status,
                "total_resources": active_resource_count,
                "discovered_resources": total_discovered,
                "updated_resources": total_updated,
                "deleted_resources": total_deleted,
                "completed_at": datetime.now(timezone.utc),
                "errors": json.dumps(job_errors),
                "summary": json.dumps(summary_data),
                "updated_at": datetime.now(timezone.utc),
                "job_id": job.id,
                "worker_id": self.worker_id,
                "lease_token": self.lease_token,
            })
            if res.rowcount == 0:
                self.db.rollback()
                logger.warning(
                    f"Fencing violation during finalization update: worker '{self.worker_id}' lease expired for job {job.id}.",
                    extra={"operation": "lease_lost_update", "job_id": str(job.id), "worker_id": self.worker_id}
                )
                raise LeaseLostError(f"Worker '{self.worker_id}' lost lease token {self.lease_token} for job {job.id}")
            self.db.commit()
            self.db.refresh(job)
        else:
            job.status = final_status
            job.total_resources = active_resource_count
            job.discovered_resources = total_discovered
            job.updated_resources = total_updated
            job.deleted_resources = total_deleted
            job.completed_at = datetime.now(timezone.utc)
            job.heartbeat_at = None
            job.errors = job_errors
            job.summary = summary_data
            self.db.commit()
            self.db.refresh(job)

        # Record operational metrics
        try:
            for scope in scope_results:
                metrics_registry.record_discovery_run(
                    resource_type=scope.resource_type,
                    success=scope.success,
                    duration_seconds=0.0
                )
            for svc_name, stats in summary_by_service.items():
                metrics_registry.record_resource_stats(
                    resource_type=svc_name,
                    discovered=stats.get("discovered", 0),
                    inserted=stats.get("inserted", 0),
                    updated=stats.get("updated", 0),
                    deleted=stats.get("deleted", 0),
                )
            job_duration = (job.completed_at - job.started_at).total_seconds() if job.started_at and job.completed_at else 0.0
            queue_wait = (job.started_at - job.created_at).total_seconds() if job.started_at and job.created_at else 0.0
            metrics_registry.record_job_completion(
                sync_type=job.sync_type,
                status=job.status,
                duration_seconds=job_duration,
                queue_wait_seconds=queue_wait
            )
        except Exception:
            pass

        logger.info(
            f"Sync job {job.id} finalized with status '{final_status}': "
            f"{total_discovered} discovered, {total_inserted} inserted, {total_updated} updated, {total_deleted} deleted.",
            extra={
                "operation": "job_finalize",
                "job_id": str(job.id),
                "cloud_account_id": str(account.id),
                "workspace_id": str(account.workspace_id),
                "status": final_status,
                "discovered": total_discovered,
                "inserted": total_inserted,
                "updated": total_updated,
                "deleted": total_deleted,
                "successful_scopes": successful_scopes,
                "failed_scopes": failed_scopes,
                "component": "discovery_engine",
            }
        )

        # Invalidate sync status always, and invalidate resource cache if scopes were updated
        try:
            from app.core.cache import cache_manager
            cache_manager.invalidate_sync_status(account.workspace_id, account.id)
            if successful_scopes > 0:
                cache_manager.invalidate_account_cache(account.workspace_id, account.id)
        except Exception as cache_exc:
            logger.warning(
                f"Cache invalidation failed for account {account.id} after sync: {cache_exc}. "
                "Database synchronization remains safely committed."
            )

        return job

    def _bulk_upsert_resources(
        self,
        account: CloudAccount,
        resource_type: str,
        resources: List[Dict[str, Any]],
        timestamp: datetime
    ) -> Tuple[int, int]:
        """
        Executes high-performance PostgreSQL bulk upsert for resources of a given type.
        Preserves first_discovered_at on existing rows, updates last_discovered_at.
        Returns (inserted_count, updated_count).
        """
        if not resources:
            return 0, 0

        incoming_ids = [r["provider_resource_id"] for r in resources]

        # 1. Determine existing resources to accurately calculate inserted vs updated counters
        existing_rows = self.db.query(CloudResource.provider_resource_id).filter(
            CloudResource.cloud_account_id == account.id,
            CloudResource.resource_type == resource_type,
            CloudResource.provider_resource_id.in_(incoming_ids)
        ).all()
        existing_id_set = {row[0] for row in existing_rows}

        inserted_count = len([rid for rid in incoming_ids if rid not in existing_id_set])
        updated_count = len([rid for rid in incoming_ids if rid in existing_id_set])

        # 2. Build values list for PostgreSQL insert statement
        records = []
        for r in resources:
            records.append({
                "id": uuid.uuid4(),
                "cloud_account_id": account.id,
                "workspace_id": account.workspace_id,
                "provider": r.get("provider", "aws"),
                "resource_type": resource_type,
                "provider_resource_id": r["provider_resource_id"],
                "name": r.get("name"),
                "region": r["region"],
                "status": r.get("status", "unknown"),
                "tags": r.get("tags", {}),
                "metadata": r.get("metadata", {}),
                "is_deleted": False,
                "first_discovered_at": timestamp,
                "last_discovered_at": timestamp,
                "created_at": timestamp,
                "updated_at": timestamp,
            })

        # 3. Perform PostgreSQL native ON CONFLICT DO UPDATE
        stmt = pg_insert(CloudResource.__table__).values(records)
        stmt = stmt.on_conflict_do_update(
            constraint="uq_account_resource_type_provider_id",
            set_={
                "name": stmt.excluded.name,
                "region": stmt.excluded.region,
                "status": stmt.excluded.status,
                "tags": stmt.excluded.tags,
                "metadata": stmt.excluded.metadata,
                "is_deleted": False,  # Automatically un-delete if re-discovered
                "last_discovered_at": stmt.excluded.last_discovered_at,
                "updated_at": timestamp,
            }
        )

        self.db.execute(stmt)
        return inserted_count, updated_count

    def _reconcile_stale_resources(
        self,
        account: CloudAccount,
        resource_type: str,
        region: Optional[str],
        discovered_ids: Set[str],
        timestamp: datetime
    ) -> int:
        """
        Safely reconciles stale resources by marking active resources not present
        in discovered_ids as deleted (is_deleted = True, status = 'deleted').
        Strictly scoped to:
        - cloud_account_id
        - resource_type
        - region (if not global/None)
        """
        query = self.db.query(CloudResource).filter(
            CloudResource.cloud_account_id == account.id,
            CloudResource.resource_type == resource_type,
            CloudResource.is_deleted == False
        )

        # Apply regional filter if applicable (S3 uses region='global' or None, so we don't filter region for S3)
        if region and region != "global" and resource_type != ResourceType.S3_BUCKET.value:
            query = query.filter(CloudResource.region == region)

        if discovered_ids:
            query = query.filter(CloudResource.provider_resource_id.notin_(list(discovered_ids)))

        stale_resources = query.all()
        deleted_count = len(stale_resources)

        for resource in stale_resources:
            resource.is_deleted = True
            resource.status = "deleted"
            resource.updated_at = timestamp

        self.db.flush()
        return deleted_count

    # ── Helper & Error Utilities ─────────────────────────────────────────────

    def _fail_job(
        self,
        job: CloudSyncJob,
        error_message: str,
        code: str = "SYNC_FAILED"
    ) -> CloudSyncJob:
        """Marks a job as FAILED and records sanitized error details with lease fencing."""
        now_utc = datetime.now(timezone.utc)
        new_error = {
            "service": "orchestrator",
            "error": error_message,
            "code": code,
            "timestamp": now_utc.isoformat()
        }
        existing_errors = list(job.errors or [])
        existing_errors.append(new_error)

        if self.worker_id and self.lease_token:
            stmt = text("""
                UPDATE cloud_sync_jobs
                SET status = :status,
                    completed_at = :completed_at,
                    heartbeat_at = NULL,
                    errors = :errors,
                    updated_at = :updated_at
                WHERE id = :job_id
                  AND worker_id = :worker_id
                  AND lease_token = :lease_token
                  AND status = 'running'
            """)
            res = self.db.execute(stmt, {
                "status": SyncStatus.FAILED.value,
                "completed_at": now_utc,
                "errors": json.dumps(existing_errors),
                "updated_at": now_utc,
                "job_id": job.id,
                "worker_id": self.worker_id,
                "lease_token": self.lease_token,
            })
            if res.rowcount == 0:
                self.db.rollback()
                raise LeaseLostError(f"Worker '{self.worker_id}' lost lease token for job {job.id} during failure transition")
            self.db.commit()
            self.db.refresh(job)
        else:
            job.status = SyncStatus.FAILED.value
            job.completed_at = now_utc
            job.heartbeat_at = None
            job.errors = existing_errors
            self.db.commit()
            self.db.refresh(job)

        # Invalidate sync status cache so clients immediately see the FAILED job
        try:
            from app.core.cache import cache_manager
            cache_manager.invalidate_sync_status(job.workspace_id, job.cloud_account_id)
        except Exception as exc:
            logger.warning(f"Failed to invalidate sync status on job failure: {exc}")

        return job

    @staticmethod
    def _sanitize_error(exc: Exception) -> str:
        """
        Extract clean error message while strictly preventing secret leakage
        (strips access keys, session tokens, passwords).
        """
        msg = str(exc)
        # Redact common AWS secret patterns if present in string
        for pattern in ("aws_access_key_id", "aws_secret_access_key", "aws_session_token", "SessionToken"):
            if pattern in msg:
                msg = "[Sensitive credential details redacted]"
                break
        return msg


# ── Execution Abstraction (Part 7) ──────────────────────────────────────────

class AsyncSyncRunner:
    """
    Independent execution abstraction for invoking synchronization outside REST requests.
    Supports in-process concurrent execution via ThreadPoolExecutor or background workers.

    Durability & Restart Limitations:
    - In-process execution threads live within the application runtime.
    - If the server process terminates abruptly (SIGKILL, container restart, deployment),
      in-flight jobs will remain in RUNNING state.
    - ResourceSyncEngine includes automated Zombie Job Recovery (`recover_zombie_jobs`)
      to detect and recover any orphaned jobs beyond JOB_TIMEOUT_MINUTES.
    - For multi-instance, production-grade zero-downtime durability across server restarts,
      an external durable queue (such as Redis + Celery or SQS) is recommended.
    """

    @staticmethod
    def run_sync_job(
        db_session_factory,
        job_id: uuid.UUID,
        regions: Optional[List[str]] = None
    ) -> CloudSyncJob:
        """
        Executes a synchronization job with an isolated database session lifecycle.
        Ensures the session is properly closed upon completion or unexpected error.
        """
        db = db_session_factory()
        try:
            engine = ResourceSyncEngine(db)
            return engine.execute_sync(job_id=job_id, regions=regions)
        except Exception:
            logger.exception(f"AsyncSyncRunner failed for job {job_id}")
            raise
        finally:
            db.close()
