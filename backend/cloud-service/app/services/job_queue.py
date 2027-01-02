"""
CloudPilot — Durable PostgreSQL-Backed Job Queue (Phase 3B.7).

Responsibilities:
1. Atomic job claiming via PostgreSQL `SELECT FOR UPDATE SKIP LOCKED`.
2. Safe multi-worker concurrency with zero duplicate claims.
3. Account-level synchronization concurrency protection.
4. Heartbeat tracking and abandoned worker lease expiration recovery.
5. Exponential backoff retry scheduling for recoverable transient failures.
6. Safe transaction lifecycle with PostgreSQL as authoritative queue.
"""

import uuid
from datetime import datetime, timezone, timedelta
from typing import List, Optional, Tuple, Dict, Any

from sqlalchemy import select, or_, and_, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.models.cloud_resource import CloudSyncJob, SyncStatus, CloudWorkerHeartbeat
from app.core.config import (
    WORKER_MAX_ATTEMPTS,
    WORKER_JOB_LEASE_SECONDS,
    WORKER_INITIAL_RETRY_DELAY_SECONDS,
    WORKER_MAX_RETRY_DELAY_SECONDS,
    WORKER_BACKOFF_FACTOR,
)
from app.core.logging import get_logger, correlation_id_ctx, request_id_ctx

logger = get_logger("cloudpilot.job_queue")


class JobQueueService:
    """
    Service for durable PostgreSQL-backed job queue operations.
    Provides atomic claiming, retry management, and crash recovery.
    """

    @staticmethod
    def claim_next_job(
        db: Session,
        worker_id: str
    ) -> Optional[CloudSyncJob]:
        """
        Atomically claims the next eligible PENDING job using PostgreSQL SELECT FOR UPDATE SKIP LOCKED.

        Eligibility Criteria:
        1. status == 'pending'
        2. next_retry_at IS NULL or next_retry_at <= NOW() (retry backoff satisfied)
        3. No other job for the same cloud_account_id is currently 'running'
        4. Oldest jobs claimed first (FIFO by created_at)

        Updates the job to 'running' with worker_id, incremented attempts, and fresh heartbeat.
        Returns the claimed CloudSyncJob or None if queue is empty/ineligible.
        """
        now = datetime.now(timezone.utc)

        try:
            # Fail any queued PENDING jobs belonging to deactivated accounts or workspaces
            db.execute(
                text("""
                    UPDATE cloud_sync_jobs j
                    SET status = 'failed',
                        completed_at = :now,
                        errors = COALESCE(j.errors, '[]'::jsonb) || CAST(:err_entry AS jsonb),
                        updated_at = :now
                    FROM cloud_accounts ca
                    JOIN workspaces w ON w.id = ca.workspace_id
                    WHERE j.cloud_account_id = ca.id
                      AND j.status = 'pending'
                      AND (ca.is_active = FALSE OR w.is_active = FALSE)
                """),
                {
                    "now": now,
                    "err_entry": (
                        '[{"service": "orchestrator", "code": "ACCOUNT_OR_WORKSPACE_INACTIVE", '
                        '"error": "Cancelled queued job because cloud account or workspace is inactive."}]'
                    ),
                },
            )
            db.commit()

            # Subquery: accounts that already have an active RUNNING job
            # Protects account-level consistency across multiple workers
            running_accounts = (
                select(CloudSyncJob.cloud_account_id)
                .where(CloudSyncJob.status == SyncStatus.RUNNING.value)
            )

            # Only eligible jobs for active CloudAccounts in active Workspaces
            active_accounts = text("""
                EXISTS (
                    SELECT 1 FROM cloud_accounts ca
                    JOIN workspaces w ON w.id = ca.workspace_id
                    WHERE ca.id = cloud_sync_jobs.cloud_account_id
                      AND ca.is_active = TRUE
                      AND w.is_active = TRUE
                )
            """)

            # Atomic claim query using row-level exclusive lock with skip locked
            claim_stmt = (
                select(CloudSyncJob.id)
                .where(
                    CloudSyncJob.status == SyncStatus.PENDING.value,
                    or_(
                        CloudSyncJob.next_retry_at.is_(None),
                        CloudSyncJob.next_retry_at <= now
                    ),
                    CloudSyncJob.cloud_account_id.not_in(running_accounts),
                    active_accounts,
                )
                .order_by(CloudSyncJob.created_at.asc())
                .limit(1)
                .with_for_update(skip_locked=True)
            )

            job_id = db.execute(claim_stmt).scalar_one_or_none()
            if not job_id:
                db.rollback()
                return None

            # Fetch the locked row
            job = db.query(CloudSyncJob).filter(CloudSyncJob.id == job_id).first()
            if not job:
                db.rollback()
                return None

            # Transition state atomically with unique fencing lease token
            lease_token = str(uuid.uuid4())
            job.status = SyncStatus.RUNNING.value
            job.worker_id = worker_id
            job.lease_token = lease_token
            if not job.correlation_id:
                job.correlation_id = correlation_id_ctx.get() or request_id_ctx.get() or str(uuid.uuid4())
            job.attempts = (job.attempts or 0) + 1
            job.started_at = now
            job.heartbeat_at = now
            job.updated_at = now

            db.commit()
            db.refresh(job)

            logger.info(
                f"Worker '{worker_id}' successfully claimed job {job.id} "
                f"(account={job.cloud_account_id}, sync_type={job.sync_type}, attempt={job.attempts})",
                extra={
                    "operation": "job_claim",
                    "job_id": str(job.id),
                    "cloud_account_id": str(job.cloud_account_id),
                    "workspace_id": str(job.workspace_id),
                    "worker_id": worker_id,
                    "correlation_id": job.correlation_id,
                    "attempt": job.attempts,
                    "component": "job_queue",
                }
            )

            # Invalidate sync status cache so API clients immediately see RUNNING
            try:
                from app.core.cache import cache_manager
                cache_manager.invalidate_sync_status(job.workspace_id, job.cloud_account_id)
            except Exception as exc:
                logger.warning(f"Failed to invalidate sync status after job claim: {exc}")

            return job

        except Exception as exc:
            db.rollback()
            logger.exception(f"Error during atomic job claim for worker '{worker_id}': {exc}")
            raise

    @staticmethod
    def update_heartbeat(
        db: Session,
        job_id: uuid.UUID,
        worker_id: Optional[str] = None,
        lease_token: Optional[str] = None
    ) -> bool:
        """
        Atomically refreshes heartbeat_at timestamp for an active running job.
        Validates worker_id and fencing lease_token inside the single conditional UPDATE
        to guarantee current lease ownership without check-then-act races.
        Returns True if heartbeat was updated, False if lease was lost.
        """
        now = datetime.now(timezone.utc)
        try:
            clauses = ["id = :job_id", "status = :running_status"]
            params: Dict[str, Any] = {
                "now": now,
                "job_id": job_id,
                "running_status": SyncStatus.RUNNING.value,
            }
            if worker_id:
                clauses.append("worker_id = :worker_id")
                params["worker_id"] = worker_id
            if lease_token:
                clauses.append("lease_token = :lease_token")
                params["lease_token"] = lease_token

            # Parameterized update over static column predicates
            stmt = text(f"""
                UPDATE cloud_sync_jobs
                SET heartbeat_at = :now,
                    updated_at = :now
                WHERE {' AND '.join(clauses)}
            """)  # nosec B608
            res = db.execute(stmt, params)
            if res.rowcount == 0:
                db.rollback()
                logger.warning(
                    f"Heartbeat rejected: worker '{worker_id}' does not hold active lease for job {job_id}",
                    extra={
                        "operation": "heartbeat_rejected",
                        "job_id": str(job_id),
                        "worker_id": str(worker_id) if worker_id else None,
                        "component": "job_queue",
                    }
                )
                return False

            db.commit()
            return True
        except Exception as exc:
            db.rollback()
            logger.warning(f"Failed to update heartbeat for job {job_id}: {exc}")
            return False

    @staticmethod
    def schedule_retry(
        db: Session,
        job_id: uuid.UUID,
        error_message: str,
        code: str = "RETRY_SCHEDULED",
        worker_id: Optional[str] = None,
        lease_token: Optional[str] = None,
    ) -> Optional[CloudSyncJob]:
        """
        Handles job failure with exponential backoff retry scheduling.
        Validates worker_id and lease_token to guarantee current ownership before modifying state.
        If attempts < max_attempts: transitions back to PENDING with next_retry_at.
        If attempts >= max_attempts: transitions to terminal FAILED.
        """
        now = datetime.now(timezone.utc)
        try:
            query = db.query(CloudSyncJob).filter(
                CloudSyncJob.id == job_id,
                CloudSyncJob.status == SyncStatus.RUNNING.value
            )
            if worker_id:
                query = query.filter(CloudSyncJob.worker_id == worker_id)
            if lease_token:
                query = query.filter(CloudSyncJob.lease_token == lease_token)

            job = query.with_for_update().first()
            if not job:
                logger.warning(
                    f"Retry scheduling rejected: worker '{worker_id}' does not hold active lease for job {job_id}",
                    extra={
                        "operation": "retry_rejected",
                        "job_id": str(job_id),
                        "worker_id": str(worker_id) if worker_id else None,
                        "component": "job_queue",
                    }
                )
                return None

            attempts = job.attempts or 1
            max_attempts = job.max_attempts or WORKER_MAX_ATTEMPTS

            if attempts < max_attempts:
                # Exponential backoff delay
                delay = min(
                    WORKER_INITIAL_RETRY_DELAY_SECONDS * (WORKER_BACKOFF_FACTOR ** (attempts - 1)),
                    WORKER_MAX_RETRY_DELAY_SECONDS
                )
                next_retry = now + timedelta(seconds=delay)
                job.status = SyncStatus.PENDING.value
                job.next_retry_at = next_retry
                job.heartbeat_at = None
                job.lease_token = None
                job.errors = list(job.errors or []) + [{
                    "service": "orchestrator",
                    "error": f"Attempt {attempts}/{max_attempts} failed: {error_message}. Retry scheduled in {int(delay)}s.",
                    "code": code,
                    "attempt": attempts,
                    "next_retry_at": next_retry.isoformat(),
                    "timestamp": now.isoformat()
                }]
                try:
                    from app.core.metrics import metrics_registry
                    metrics_registry.record_job_retry(job.sync_type, attempts)
                except Exception:
                    pass
                logger.warning(
                    f"Job {job.id} (account={job.cloud_account_id}) scheduled for retry at "
                    f"{next_retry.isoformat()} (attempt {attempts}/{max_attempts}, backoff={int(delay)}s)",
                    extra={
                        "operation": "retry_scheduled",
                        "job_id": str(job.id),
                        "cloud_account_id": str(job.cloud_account_id),
                        "attempt": attempts,
                        "delay_seconds": int(delay),
                        "component": "job_queue",
                    }
                )
            else:
                job.status = SyncStatus.FAILED.value
                job.completed_at = now
                job.heartbeat_at = None
                job.lease_token = None
                job.errors = list(job.errors or []) + [{
                    "service": "orchestrator",
                    "error": f"Maximum retry attempts ({max_attempts}) exhausted. Final error: {error_message}",
                    "code": "MAX_RETRIES_EXHAUSTED",
                    "attempt": attempts,
                    "timestamp": now.isoformat()
                }]
                logger.error(
                    f"Job {job.id} (account={job.cloud_account_id}) failed permanently: max attempts ({max_attempts}) exhausted"
                )

            job.updated_at = now
            db.commit()
            db.refresh(job)

            try:
                from app.core.cache import cache_manager
                cache_manager.invalidate_sync_status(job.workspace_id, job.cloud_account_id)
            except Exception as exc:
                logger.warning(f"Failed to invalidate sync status after retry schedule: {exc}")

            return job
        except Exception as exc:
            db.rollback()
            logger.exception(f"Failed to schedule retry for job {job_id}: {exc}")
            raise

    @staticmethod
    def recover_abandoned_jobs(
        db: Session,
        lease_seconds: int = WORKER_JOB_LEASE_SECONDS,
        cloud_account_id: Optional[uuid.UUID] = None
    ) -> int:
        """
        Detects and recovers jobs abandoned by crashed or terminated workers.
        Uses SELECT FOR UPDATE SKIP LOCKED to prevent concurrent recovery conflicts.

        Recovery Logic:
        - If attempts < max_attempts: Requeues to PENDING with backoff delay.
        - If attempts >= max_attempts: Marks as FAILED.
        """
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=lease_seconds)

        try:
            # Query for stuck RUNNING jobs whose lease has expired
            query = select(CloudSyncJob.id).where(
                CloudSyncJob.status == SyncStatus.RUNNING.value,
                or_(
                    and_(CloudSyncJob.heartbeat_at.is_not(None), CloudSyncJob.heartbeat_at < cutoff),
                    and_(CloudSyncJob.heartbeat_at.is_(None), CloudSyncJob.started_at < cutoff)
                )
            )

            if cloud_account_id:
                query = query.where(CloudSyncJob.cloud_account_id == cloud_account_id)

            # Prevent recovery race conditions
            locked_stmt = query.with_for_update(skip_locked=True)
            stale_ids = db.execute(locked_stmt).scalars().all()

            if not stale_ids:
                return 0

            stale_jobs = db.query(CloudSyncJob).filter(CloudSyncJob.id.in_(stale_ids)).all()
            recovered_count = 0

            for job in stale_jobs:
                attempts = job.attempts or 1
                max_attempts = job.max_attempts or WORKER_MAX_ATTEMPTS

                # Check if this was a legacy zombie (no heartbeat) or active heartbeat expiration
                err_code = "WORKER_LEASE_EXPIRED" if job.heartbeat_at is not None else "ZOMBIE_JOB_TIMEOUT"

                if attempts < max_attempts:
                    # Requeue job for retry
                    delay = min(
                        WORKER_INITIAL_RETRY_DELAY_SECONDS * (WORKER_BACKOFF_FACTOR ** (attempts - 1)),
                        WORKER_MAX_RETRY_DELAY_SECONDS
                    )
                    job.status = SyncStatus.PENDING.value
                    job.next_retry_at = now + timedelta(seconds=delay)
                    job.heartbeat_at = None
                    job.lease_token = None
                    job.errors = list(job.errors or []) + [{
                        "service": "orchestrator",
                        "error": f"Worker lease expired (no heartbeat for > {lease_seconds}s). Requeued for attempt {attempts + 1}.",
                        "code": err_code,
                        "recovered_at": now.isoformat()
                    }]
                    logger.warning(
                        f"Requeued abandoned job {job.id} (worker='{job.worker_id}', account={job.cloud_account_id})"
                    )
                else:
                    job.status = SyncStatus.FAILED.value
                    job.completed_at = now
                    job.heartbeat_at = None
                    job.lease_token = None
                    job.errors = list(job.errors or []) + [{
                        "service": "orchestrator",
                        "error": f"Worker crashed or lease expired. Maximum attempts ({max_attempts}) exhausted.",
                        "code": err_code if err_code == "ZOMBIE_JOB_TIMEOUT" else "WORKER_CRASHED_EXHAUSTED",
                        "recovered_at": now.isoformat()
                    }]
                    logger.error(
                        f"Failed abandoned job {job.id} (worker='{job.worker_id}'): attempts exhausted ({attempts}/{max_attempts})"
                    )

                job.updated_at = now
                recovered_count += 1

            db.commit()

            if recovered_count > 0:
                try:
                    from app.core.metrics import metrics_registry
                    metrics_registry.record_orphan_recovery(recovered_count)
                except Exception:
                    pass

            # Invalidate sync status cache for all affected accounts
            try:
                from app.core.cache import cache_manager
                for j in stale_jobs:
                    cache_manager.invalidate_sync_status(j.workspace_id, j.cloud_account_id)
            except Exception as exc:
                logger.warning(f"Failed to invalidate sync status after recovery: {exc}")

            return recovered_count

        except Exception as exc:
            db.rollback()
            logger.exception(f"Error recovering abandoned jobs: {exc}")
            return 0

    # ── Background Worker Heartbeat & Fleet Health (Phase 3B.8.1) ───────────

    @staticmethod
    def record_worker_heartbeat(
        db: Session,
        worker_id: str,
        hostname: Optional[str] = None,
        pid: Optional[int] = None,
        current_job_id: Optional[uuid.UUID] = None,
        status: str = "active",
    ) -> None:
        """
        Inserts or updates the heartbeat record for a background worker instance in PostgreSQL.
        """
        now = datetime.now(timezone.utc)
        try:
            stmt = pg_insert(CloudWorkerHeartbeat.__table__).values({
                "worker_id": worker_id,
                "status": status,
                "hostname": hostname,
                "pid": pid,
                "current_job_id": current_job_id,
                "last_heartbeat_at": now,
                "started_at": now,
                "updated_at": now,
            }).on_conflict_do_update(
                index_elements=["worker_id"],
                set_={
                    "status": status,
                    "hostname": hostname,
                    "pid": pid,
                    "current_job_id": current_job_id,
                    "last_heartbeat_at": now,
                    "updated_at": now,
                }
            )
            db.execute(stmt)
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.warning(f"Failed to record worker heartbeat for {worker_id}: {exc}")

    @staticmethod
    def deregister_worker(db: Session, worker_id: str) -> None:
        """Marks a background worker as stopped upon graceful shutdown."""
        now = datetime.now(timezone.utc)
        try:
            db.query(CloudWorkerHeartbeat).filter(
                CloudWorkerHeartbeat.worker_id == worker_id
            ).update({
                "status": "stopped",
                "current_job_id": None,
                "updated_at": now,
            })
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.warning(f"Failed to deregister worker {worker_id}: {exc}")

    @staticmethod
    def get_workers_health(
        db: Session,
        stale_threshold_seconds: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Evaluates worker fleet health using durable PostgreSQL heartbeat records.
        A worker is deemed healthy if its last_heartbeat_at was within stale_threshold_seconds.
        """
        from app.core.config import WORKER_STALE_THRESHOLD_SECONDS
        threshold = stale_threshold_seconds or WORKER_STALE_THRESHOLD_SECONDS
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=threshold)

        workers = db.query(CloudWorkerHeartbeat).all()
        active_healthy: List[Dict[str, Any]] = []
        stale_unhealthy: List[Dict[str, Any]] = []

        for w in workers:
            is_fresh = bool(w.last_heartbeat_at and w.last_heartbeat_at >= cutoff)
            is_active_status = w.status in ("active", "idle", "busy")
            worker_info = {
                "worker_id": w.worker_id,
                "status": w.status,
                "hostname": w.hostname,
                "pid": w.pid,
                "current_job_id": str(w.current_job_id) if w.current_job_id else None,
                "last_heartbeat_at": w.last_heartbeat_at.isoformat() if w.last_heartbeat_at else None,
                "is_healthy": bool(is_fresh and is_active_status),
            }
            if is_active_status and is_fresh:
                active_healthy.append(worker_info)
            elif is_active_status and not is_fresh:
                stale_unhealthy.append(worker_info)

        if not workers or (not active_healthy and stale_unhealthy):
            overall_status = "unhealthy"
        elif not active_healthy and not stale_unhealthy:
            overall_status = "degraded"
        elif stale_unhealthy:
            overall_status = "degraded"
        else:
            overall_status = "healthy"

        return {
            "status": overall_status,
            "service": "cloud-service",
            "database": "connected",
            "active_workers_count": len(active_healthy),
            "stale_workers_count": len(stale_unhealthy),
            "workers": active_healthy + stale_unhealthy,
        }
