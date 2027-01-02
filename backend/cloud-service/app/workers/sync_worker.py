"""
CloudPilot — Durable Cloud Synchronization Worker (Phase 3B.7).

Responsibilities:
1. Operates as an independent, standalone process decoupled from FastAPI API servers.
2. Polls PostgreSQL for eligible pending jobs via atomic SELECT FOR UPDATE SKIP LOCKED.
3. Automatically recovers crashed/abandoned worker jobs via heartbeat lease expiration.
4. Executes AWS discovery using ResourceSyncEngine with isolated DB sessions.
5. Emits periodic heartbeats to maintain lease ownership during long-running discovery.
6. Implements exponential backoff retries for transient/recoverable errors.
7. Handles OS signals (SIGINT, SIGTERM) for graceful drain and shutdown.
"""

import logging
import os
import signal
import socket
import sys
import threading
import time
import uuid
from typing import Optional, Dict, Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import (
    WORKER_POLL_INTERVAL,
    WORKER_HEARTBEAT_INTERVAL,
    WORKER_JOB_LEASE_SECONDS,
    WORKER_GRACEFUL_SHUTDOWN_TIMEOUT,
)
from app.core.database import SessionLocal
from app.core.logging import (
    get_logger,
    setup_logging,
    set_correlation_context,
    reset_correlation_context,
    clear_correlation_context,
)
from app.models.cloud_resource import CloudSyncJob, CostSyncJob, InfrastructureAuditRun, SyncStatus
from app.services.job_queue import JobQueueService
from app.services.audit.drift_engine import (
    AuditJobQueue,
    AuditRunNotFoundError,
    DriftDetectionEngine,
    RecoverableAuditError,
)
from app.services.finops.ingestion import (
    CostIngestionEngine,
    CostSyncJobQueue,
    RecoverableCostSyncError,
)
from app.services.resource_sync import (
    ResourceSyncEngine,
    RecoverableSyncError,
    SyncJobNotFoundError,
    LeaseLostError,
)

logger = get_logger("cloudpilot.sync_worker")


class CloudSyncWorker:
    """
    Independent worker daemon that claims and executes cloud synchronization jobs
    directly from PostgreSQL.
    """

    def __init__(
        self,
        worker_id: Optional[str] = None,
        poll_interval: float = WORKER_POLL_INTERVAL,
        heartbeat_interval: float = WORKER_HEARTBEAT_INTERVAL,
        lease_seconds: int = WORKER_JOB_LEASE_SECONDS,
        shutdown_timeout: float = WORKER_GRACEFUL_SHUTDOWN_TIMEOUT,
        session_factory=SessionLocal,
    ):
        self.worker_id = worker_id or f"worker-{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.poll_interval = poll_interval
        self.heartbeat_interval = heartbeat_interval
        self.lease_seconds = lease_seconds
        self.shutdown_timeout = shutdown_timeout
        self.session_factory = session_factory

        self._stop_requested = threading.Event()
        self._current_job_id: Optional[uuid.UUID] = None
        self._current_job_lock = threading.Lock()
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._heartbeat_stop = threading.Event()

        self._setup_signals()

    def _setup_signals(self) -> None:
        """Configures OS signal handlers for graceful shutdown."""
        try:
            signal.signal(signal.SIGINT, self._handle_signal)
            signal.signal(signal.SIGTERM, self._handle_signal)
        except (ValueError, AttributeError) as exc:
            logger.debug(f"Could not register signal handlers (likely running in non-main thread): {exc}")

    def _handle_signal(self, signum, frame) -> None:
        """Invoked when termination signal is received."""
        sig_name = signal.Signals(signum).name if hasattr(signal, "Signals") else str(signum)
        logger.info(f"Worker '{self.worker_id}' received {sig_name}; initiating graceful shutdown...")
        self.request_stop()

    def request_stop(self) -> None:
        """Requests worker to stop processing new jobs."""
        self._stop_requested.set()

    @property
    def is_running(self) -> bool:
        """Returns True if worker is active and not terminating."""
        return not self._stop_requested.is_set()

    def _heartbeat_ticker(self, job_id: uuid.UUID, lease_token: Optional[str] = None) -> None:
        """Background thread that pulses heartbeat timestamp while a job is running."""
        while not self._heartbeat_stop.is_set() and not self._stop_requested.is_set():
            self._heartbeat_stop.wait(self.heartbeat_interval)
            if self._heartbeat_stop.is_set():
                break

            try:
                db = self.session_factory()
                try:
                    updated = JobQueueService.update_heartbeat(
                        db=db,
                        job_id=job_id,
                        worker_id=self.worker_id,
                        lease_token=lease_token
                    )
                    if updated:
                        JobQueueService.record_worker_heartbeat(
                            db=db,
                            worker_id=self.worker_id,
                            hostname=socket.gethostname(),
                            pid=os.getpid(),
                            current_job_id=job_id,
                            status="busy",
                        )
                        logger.debug(f"Heartbeat pulsed for job {job_id} by {self.worker_id}")
                    else:
                        logger.warning(
                            f"Heartbeat skipped (job {job_id} no longer running or lease lost by {self.worker_id})"
                        )
                        break
                finally:
                    db.close()
            except Exception as exc:
                logger.warning(f"Error pulsing heartbeat for job {job_id}: {exc}")

    def _start_heartbeat(self, job_id: uuid.UUID, lease_token: Optional[str] = None) -> None:
        """Starts the background heartbeat ticker thread for the current job."""
        self._heartbeat_stop.clear()
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_ticker,
            args=(job_id, lease_token),
            daemon=True,
            name=f"heartbeat-{job_id}"
        )
        self._heartbeat_thread.start()

    def _stop_heartbeat(self) -> None:
        """Stops the background heartbeat ticker thread."""
        self._heartbeat_stop.set()
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            self._heartbeat_thread.join(timeout=2.0)
        self._heartbeat_thread = None

    def _execute_job(
        self,
        job_id: uuid.UUID,
        lease_token: Optional[str] = None,
        correlation_id: Optional[str] = None,
        workspace_id: Optional[uuid.UUID] = None,
        cloud_account_id: Optional[uuid.UUID] = None,
    ) -> Optional[CloudSyncJob]:
        """
        Executes a claimed synchronization job with isolated database session and
        heartbeat tracking. Handles transient retries, lease loss, and terminal failures.
        """
        with self._current_job_lock:
            self._current_job_id = job_id

        # If metadata was not passed directly, hydrate from DB
        db = self.session_factory()
        try:
            if not lease_token or not correlation_id:
                job_record = db.query(CloudSyncJob).filter(CloudSyncJob.id == job_id).first()
                if job_record:
                    lease_token = lease_token or job_record.lease_token
                    correlation_id = correlation_id or job_record.correlation_id
                    workspace_id = workspace_id or job_record.workspace_id
                    cloud_account_id = cloud_account_id or job_record.cloud_account_id
        except Exception as hyd_err:
            logger.debug(f"Could not hydrate job metadata for job {job_id}: {hyd_err}")

        # Set execution correlation context with exact token tracking
        ctx_tokens = set_correlation_context(
            correlation_id=correlation_id,
            job_id=str(job_id),
            workspace_id=str(workspace_id) if workspace_id else None,
            cloud_account_id=str(cloud_account_id) if cloud_account_id else None,
            worker_id=self.worker_id,
        )

        self._start_heartbeat(job_id, lease_token=lease_token)

        try:
            # Heartbeat worker status in database as busy
            try:
                JobQueueService.record_worker_heartbeat(
                    db=db,
                    worker_id=self.worker_id,
                    hostname=socket.gethostname(),
                    pid=os.getpid(),
                    current_job_id=job_id,
                    status="busy"
                )
            except Exception:
                pass

            logger.info(
                f"Worker '{self.worker_id}' beginning execution of job {job_id}",
                extra={
                    "operation": "job_start",
                    "job_id": str(job_id),
                    "worker_id": self.worker_id,
                    "component": "sync_worker",
                }
            )
            engine = ResourceSyncEngine(db, worker_id=self.worker_id, lease_token=lease_token)
            result_job = engine.execute_sync(job_id=job_id, raise_on_recoverable=True)
            if result_job:
                db.refresh(result_job)
                db.expunge(result_job)
            logger.info(
                f"Worker '{self.worker_id}' successfully completed job {job_id} "
                f"with status '{result_job.status}'",
                extra={
                    "operation": "job_completed",
                    "job_id": str(job_id),
                    "status": result_job.status,
                    "worker_id": self.worker_id,
                    "component": "sync_worker",
                }
            )
            return result_job

        except LeaseLostError as lease_exc:
            logger.warning(
                f"Worker '{self.worker_id}' lost lease for job {job_id}: {lease_exc}. "
                "Halting execution without mutating job state.",
                extra={
                    "operation": "lease_lost",
                    "job_id": str(job_id),
                    "worker_id": self.worker_id,
                    "error_code": "LEASE_LOST",
                    "component": "sync_worker",
                }
            )
            return None

        except RecoverableSyncError as rec_exc:
            logger.warning(
                f"Recoverable error during job {job_id} on worker '{self.worker_id}': {rec_exc}. "
                "Scheduling exponential backoff retry.",
                extra={
                    "operation": "job_retry_scheduled",
                    "job_id": str(job_id),
                    "worker_id": self.worker_id,
                    "error_code": "TRANSIENT_AWS_ERROR",
                    "component": "sync_worker",
                }
            )
            try:
                retry_db = self.session_factory()
                try:
                    retry_job = JobQueueService.schedule_retry(
                        db=retry_db,
                        job_id=job_id,
                        error_message=str(rec_exc),
                        code="TRANSIENT_AWS_ERROR",
                        worker_id=self.worker_id,
                        lease_token=lease_token,
                    )
                    if retry_job:
                        retry_db.refresh(retry_job)
                        retry_db.expunge(retry_job)
                    return retry_job
                finally:
                    retry_db.close()
            except Exception as retry_err:
                logger.exception(f"Failed to schedule retry for job {job_id}: {retry_err}")
                return None

        except Exception as unhandled_exc:
            logger.exception(f"Fatal error during execution of job {job_id}: {unhandled_exc}")
            try:
                fail_db = self.session_factory()
                try:
                    engine = ResourceSyncEngine(fail_db, worker_id=self.worker_id, lease_token=lease_token)
                    job_to_fail = fail_db.query(CloudSyncJob).filter(CloudSyncJob.id == job_id).first()
                    if job_to_fail and job_to_fail.status == SyncStatus.RUNNING.value:
                        failed_job = engine._fail_job(
                            job_to_fail,
                            f"Worker error: {str(unhandled_exc)}",
                            code="WORKER_EXECUTION_ERROR"
                        )
                        if failed_job:
                            fail_db.refresh(failed_job)
                            fail_db.expunge(failed_job)
                        return failed_job
                finally:
                    fail_db.close()
            except Exception as fail_err:
                logger.exception(f"Failed to record failure for job {job_id}: {fail_err}")
            return None

        finally:
            self._stop_heartbeat()
            try:
                JobQueueService.record_worker_heartbeat(
                    db=db,
                    worker_id=self.worker_id,
                    hostname=socket.gethostname(),
                    pid=os.getpid(),
                    current_job_id=None,
                    status="idle"
                )
            except Exception:
                pass
            db.close()
            reset_correlation_context(ctx_tokens)
            with self._current_job_lock:
                self._current_job_id = None

    def run_once(self) -> Optional[CloudSyncJob]:
        """
        Performs one execution cycle:
        1. Emits worker heartbeat to PostgreSQL.
        2. Recovers abandoned jobs.
        3. Claims next eligible pending job.
        4. Executes the job.
        Returns the completed CloudSyncJob or None if no job was claimed.
        """
        db = self.session_factory()
        try:
            # Heartbeat worker status in database
            JobQueueService.record_worker_heartbeat(
                db=db,
                worker_id=self.worker_id,
                hostname=socket.gethostname(),
                pid=os.getpid(),
                current_job_id=self._current_job_id,
                status="busy" if self._current_job_id else "idle"
            )

            # 1. Crash recovery: recover dead/abandoned jobs
            recovered = JobQueueService.recover_abandoned_jobs(
                db=db,
                lease_seconds=self.lease_seconds
            )
            if recovered > 0:
                logger.info(f"Worker '{self.worker_id}' recovered {recovered} abandoned jobs.")

            # 2. Atomic claim: try to lock and claim next eligible pending job
            claimed_job = JobQueueService.claim_next_job(
                db=db,
                worker_id=self.worker_id
            )
        finally:
            db.close()

        if claimed_job:
            # 3. Execute claimed job in its own isolated lifecycle
            return self._execute_job(
                job_id=claimed_job.id,
                lease_token=claimed_job.lease_token,
                correlation_id=claimed_job.correlation_id,
                workspace_id=claimed_job.workspace_id,
                cloud_account_id=claimed_job.cloud_account_id,
            )

        return None

    def _cost_heartbeat_ticker(self, job_id: uuid.UUID, lease_token: Optional[str] = None) -> None:
        while not self._heartbeat_stop.is_set() and not self._stop_requested.is_set():
            self._heartbeat_stop.wait(self.heartbeat_interval)
            if self._heartbeat_stop.is_set():
                break
            try:
                db = self.session_factory()
                try:
                    CostSyncJobQueue.update_heartbeat(
                        db=db,
                        job_id=job_id,
                        worker_id=self.worker_id,
                        lease_token=lease_token,
                    )
                    JobQueueService.record_worker_heartbeat(
                        db=db,
                        worker_id=self.worker_id,
                        hostname=socket.gethostname(),
                        pid=os.getpid(),
                        current_job_id=job_id,
                        status="busy",
                    )
                finally:
                    db.close()
            except Exception as exc:
                logger.warning(f"Error pulsing heartbeat for cost job {job_id}: {exc}")

    def _execute_cost_job(self, claimed_job: CostSyncJob) -> Optional[CostSyncJob]:
        job_id = claimed_job.id
        lease_token = claimed_job.lease_token
        correlation_id = claimed_job.correlation_id

        with self._current_job_lock:
            self._current_job_id = job_id

        db = self.session_factory()
        ctx_tokens = set_correlation_context(
            correlation_id=correlation_id,
            job_id=str(job_id),
            workspace_id=str(claimed_job.workspace_id),
            cloud_account_id=str(claimed_job.cloud_account_id),
            worker_id=self.worker_id,
        )

        self._heartbeat_stop.clear()
        self._heartbeat_thread = threading.Thread(
            target=self._cost_heartbeat_ticker,
            args=(job_id, lease_token),
            daemon=True,
            name=f"cost-heartbeat-{job_id}",
        )
        self._heartbeat_thread.start()

        try:
            engine = CostIngestionEngine(db, worker_id=self.worker_id, lease_token=lease_token)
            result_job = engine.execute_cost_sync(job_id=job_id, raise_on_recoverable=True)
            if result_job:
                db.refresh(result_job)
                db.expunge(result_job)
            return result_job
        except LeaseLostError as lease_exc:
            logger.warning(f"Worker '{self.worker_id}' lost lease for cost job {job_id}: {lease_exc}")
            return None
        except RecoverableCostSyncError as rec_exc:
            retry_db = self.session_factory()
            try:
                retry_job = CostSyncJobQueue.schedule_retry(
                    db=retry_db,
                    job_id=job_id,
                    error_message=str(rec_exc),
                    code="TRANSIENT_COST_ERROR",
                    worker_id=self.worker_id,
                    lease_token=lease_token,
                )
                if retry_job:
                    retry_db.refresh(retry_job)
                    retry_db.expunge(retry_job)
                return retry_job
            finally:
                retry_db.close()
        except Exception as exc:
            logger.exception(f"Fatal error during cost job {job_id}: {exc}")
            try:
                fail_db = self.session_factory()
                try:
                    engine = CostIngestionEngine(fail_db, worker_id=self.worker_id, lease_token=lease_token)
                    job_to_fail = fail_db.query(CostSyncJob).filter(CostSyncJob.id == job_id).first()
                    if job_to_fail and job_to_fail.status == SyncStatus.RUNNING.value:
                        failed_job = engine._fail_job(
                            job_to_fail,
                            f"Cost worker error: {exc}",
                            code="COST_WORKER_EXECUTION_ERROR",
                        )
                        if failed_job:
                            fail_db.refresh(failed_job)
                            fail_db.expunge(failed_job)
                        return failed_job
                finally:
                    fail_db.close()
            except LeaseLostError as lease_err:
                logger.warning(f"Lost lease failing cost job {job_id}: {lease_err}")
            except Exception as fail_err:
                logger.exception(f"Failed to record fatal failure for cost job {job_id}: {fail_err}")
            return None
        finally:
            self._stop_heartbeat()
            db.close()
            reset_correlation_context(ctx_tokens)
            with self._current_job_lock:
                self._current_job_id = None

    def run_once_cost(self) -> Optional[CostSyncJob]:
        """Performs one cost ingestion poll/recovery cycle without blocking resource sync."""
        db = self.session_factory()
        try:
            CostSyncJobQueue.recover_abandoned_jobs(db=db, lease_seconds=self.lease_seconds)
            claimed_cost = CostSyncJobQueue.claim_next_job(db=db, worker_id=self.worker_id)
        finally:
            db.close()

        if claimed_cost:
            return self._execute_cost_job(claimed_cost)
        return None

    def _audit_heartbeat_ticker(self, audit_run_id: uuid.UUID, lease_token: Optional[str] = None) -> None:
        while not self._heartbeat_stop.is_set() and not self._stop_requested.is_set():
            self._heartbeat_stop.wait(self.heartbeat_interval)
            if self._heartbeat_stop.is_set():
                break
            try:
                db = self.session_factory()
                try:
                    AuditJobQueue.update_heartbeat(
                        db=db,
                        job_id=audit_run_id,
                        worker_id=self.worker_id,
                        lease_token=lease_token,
                    )
                    JobQueueService.record_worker_heartbeat(
                        db=db,
                        worker_id=self.worker_id,
                        hostname=socket.gethostname(),
                        pid=os.getpid(),
                        current_job_id=audit_run_id,
                        status="busy",
                    )
                finally:
                    db.close()
            except Exception as exc:
                logger.warning(f"Error pulsing heartbeat for audit job {audit_run_id}: {exc}")

    def _execute_audit_job(self, claimed_run: InfrastructureAuditRun) -> Optional[InfrastructureAuditRun]:
        run_id = claimed_run.id
        lease_token = claimed_run.lease_token
        correlation_id = claimed_run.correlation_id

        with self._current_job_lock:
            self._current_job_id = run_id

        db = self.session_factory()
        ctx_tokens = set_correlation_context(
            correlation_id=correlation_id,
            job_id=str(run_id),
            workspace_id=str(claimed_run.workspace_id),
            cloud_account_id=str(claimed_run.cloud_account_id),
            worker_id=self.worker_id,
        )

        self._heartbeat_stop.clear()
        self._heartbeat_thread = threading.Thread(
            target=self._audit_heartbeat_ticker,
            args=(run_id, lease_token),
            daemon=True,
            name=f"audit-heartbeat-{run_id}",
        )
        self._heartbeat_thread.start()

        try:
            result_run = DriftDetectionEngine.execute_manual_audit_job(
                db=db,
                audit_run_id=run_id,
                worker_id=self.worker_id,
                lease_token=lease_token,
            )
            if result_run:
                db.refresh(result_run)
                db.expunge(result_run)
            return result_run
        except LeaseLostError as lease_exc:
            logger.warning(f"Worker '{self.worker_id}' lost lease for audit job {run_id}: {lease_exc}")
            return None
        except RecoverableAuditError as rec_exc:
            retry_db = self.session_factory()
            try:
                retry_run = AuditJobQueue.schedule_retry(
                    db=retry_db,
                    job_id=run_id,
                    error_message=str(rec_exc),
                    code="TRANSIENT_AUDIT_ERROR",
                    worker_id=self.worker_id,
                    lease_token=lease_token,
                )
                if retry_run:
                    retry_db.refresh(retry_run)
                    retry_db.expunge(retry_run)
                return retry_run
            finally:
                retry_db.close()
        except Exception as exc:
            logger.exception(f"Fatal error during manual audit job {run_id}: {exc}")
            try:
                fail_db = self.session_factory()
                try:
                    AuditJobQueue.schedule_retry(
                        db=fail_db,
                        job_id=run_id,
                        error_message=f"Worker execution error: {exc}",
                        code="WORKER_EXECUTION_ERROR",
                        worker_id=self.worker_id,
                        lease_token=lease_token,
                    )
                finally:
                    fail_db.close()
            except Exception as fail_err:
                logger.exception(f"Failed to record audit failure for job {run_id}: {fail_err}")
            return None
        finally:
            self._stop_heartbeat()
            db.close()
            reset_correlation_context(ctx_tokens)
            with self._current_job_lock:
                self._current_job_id = None

    def run_once_audit(self) -> Optional[InfrastructureAuditRun]:
        """Performs one durable manual audit poll/recovery cycle without blocking resource sync."""
        db = self.session_factory()
        try:
            AuditJobQueue.recover_abandoned_jobs(db=db, lease_seconds=self.lease_seconds)
            claimed_audit = AuditJobQueue.claim_next_job(db=db, worker_id=self.worker_id)
        finally:
            db.close()

        if claimed_audit:
            return self._execute_audit_job(claimed_audit)
        return None

    def run(self) -> None:
        """
        Main worker execution loop. Continuously polls and processes jobs
        until stop is requested via signal.
        """
        setup_logging()
        logger.info(
            f"CloudPilot Sync Worker '{self.worker_id}' started. "
            f"Poll interval: {self.poll_interval}s, Lease: {self.lease_seconds}s"
        )

        while self.is_running:
            try:
                job = self.run_once()
                if not job and self.is_running:
                    cost_job = self.run_once_cost()
                    if cost_job:
                        continue
                    audit_job = self.run_once_audit()
                    if audit_job:
                        continue
                if not job and self.is_running:
                    # Sleep in small slices so shutdown signals break immediately
                    slices = max(1, int(self.poll_interval / 0.2))
                    for _ in range(slices):
                        if not self.is_running:
                            break
                        time.sleep(self.poll_interval / slices)
            except Exception as loop_exc:
                logger.exception(f"Unhandled error in worker loop for '{self.worker_id}': {loop_exc}")
                time.sleep(min(self.poll_interval, 2.0))

        self._shutdown()

    def _shutdown(self) -> None:
        """Executes graceful shutdown and waits for current job within grace period."""
        logger.info(f"Worker '{self.worker_id}' stopping. Waiting for current job to finish...")
        start_wait = time.time()

        while True:
            with self._current_job_lock:
                current_id = self._current_job_id

            if not current_id:
                logger.info(f"Worker '{self.worker_id}' cleanly drained and stopped.")
                break

            elapsed = time.time() - start_wait
            if elapsed >= self.shutdown_timeout:
                logger.warning(
                    f"Worker '{self.worker_id}' shutdown timeout ({self.shutdown_timeout}s) exceeded. "
                    f"Job {current_id} will be recovered by lease expiration."
                )
                break

            time.sleep(0.5)

        logger.info(f"Worker '{self.worker_id}' shutdown sequence complete.")

        # Deregister worker record
        try:
            db = self.session_factory()
            try:
                JobQueueService.deregister_worker(db=db, worker_id=self.worker_id)
            finally:
                db.close()
        except Exception as exc:
            logger.warning(f"Failed to deregister worker {self.worker_id} on shutdown: {exc}")

    def check_health(self) -> Dict[str, Any]:
        """Inspects worker health including database connectivity and running state."""
        db = self.session_factory()
        try:
            db.execute(text("SELECT 1;"))
            db_status = "connected"
        except Exception:
            db_status = "disconnected"
        finally:
            db.close()

        with self._current_job_lock:
            current_id = self._current_job_id

        return {
            "worker_id": self.worker_id,
            "status": "healthy" if self.is_running and db_status == "connected" else "unhealthy",
            "is_running": self.is_running,
            "database": db_status,
            "current_job_id": str(current_id) if current_id else None,
        }


if __name__ == "__main__":
    worker = CloudSyncWorker()
    worker.run()

