"""
CloudPilot — AWS Cost Ingestion Engine & Durable Cost Job Queue (Phase 3C.4).

Responsibilities:
1. Durable PostgreSQL-backed CostSyncJob queue (`SELECT FOR UPDATE SKIP LOCKED`,
   worker ownership lease tokens, heartbeat updates, exponential backoff retries,
   and crashed-worker recovery) decoupled from resource discovery locks.
2. Ephemeral STS AssumeRole Cost Explorer ingestion (`ce:GetCostAndUsage`).
3. Idempotent Decimal bulk upserts into `cloud_cost_records`.
4. Explicit preservation of missing dates without synthesizing $0.00 entries.
5. Sanitized error reporting (never exposes credentials or external IDs).
"""

import re
import uuid
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import and_, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import (
    WORKER_BACKOFF_FACTOR,
    WORKER_INITIAL_RETRY_DELAY_SECONDS,
    WORKER_JOB_LEASE_SECONDS,
    WORKER_MAX_ATTEMPTS,
    WORKER_MAX_RETRY_DELAY_SECONDS,
)
from app.core.logging import correlation_id_ctx, get_logger, request_id_ctx
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    CloudCostRecord,
    CostGranularity,
    CostSyncJob,
    SyncStatus,
)
from app.providers.aws.cost_explorer import CostExplorerIngestionClient, CostIngestionResult
from app.providers.aws.session import (
    AWSAuthError,
    AWSConnectionError,
    AWSDiscoveryError,
    AWSSessionError,
    AWSSessionManager,
    AWSThrottlingError,
    AWSValidationError,
)
from app.services.resource_sync import ConcurrentSyncError, LeaseLostError

logger = get_logger("cloudpilot.finops.ingestion")


class CostSyncJobNotFoundError(Exception):
    pass


class RecoverableCostSyncError(Exception):
    pass


def sanitize_cost_error(exc: Exception) -> str:
    msg = str(exc)
    msg = re.sub(r"AKIA[0-9A-Z]{16}", "[REDACTED_ACCESS_KEY]", msg)
    msg = re.sub(r"ASIA[0-9A-Z]{16}", "[REDACTED_TEMP_KEY]", msg)
    msg = re.sub(r"(?i)(token|secret|password|externalid|external_id)=[^\s&'\"]+", r"\1=[REDACTED]", msg)
    return msg[:1000]


def is_recoverable_cost_error(exc: Exception) -> bool:
    if isinstance(exc, (AWSThrottlingError, AWSConnectionError, RecoverableCostSyncError)):
        return True
    err_str = str(exc).lower()
    return any(
        tok in err_str
        for tok in ("throttling", "limitexceeded", "requestlimitexceeded", "timeout", "temporarily unavailable")
    )


def _is_account_and_workspace_active(db: Session, account_id: uuid.UUID, workspace_id: uuid.UUID) -> bool:
    row = db.execute(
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


class CostSyncJobQueue:
    """Durable PostgreSQL queue manager for `cost_sync_jobs`."""

    @staticmethod
    def claim_next_job(db: Session, worker_id: str) -> Optional[CostSyncJob]:
        now = datetime.now(timezone.utc)
        try:
            # Fail any queued PENDING cost jobs for deactivated accounts or workspaces
            db.execute(
                text("""
                    UPDATE cost_sync_jobs j
                    SET status = 'failed',
                        completed_at = :now,
                        error_details = COALESCE(j.error_details, '[]'::jsonb) || CAST(:err AS jsonb),
                        updated_at = :now
                    FROM cloud_accounts ca
                    JOIN workspaces w ON w.id = ca.workspace_id
                    WHERE j.cloud_account_id = ca.id
                      AND j.status = 'pending'
                      AND (ca.is_active = FALSE OR w.is_active = FALSE)
                """),
                {
                    "now": now,
                    "err": '[{"code": "ACCOUNT_OR_WORKSPACE_INACTIVE", "error": "Cancelled queued cost job because cloud account or workspace is inactive."}]',
                },
            )
            db.commit()

            running_accounts = (
                select(CostSyncJob.cloud_account_id)
                .where(CostSyncJob.status == SyncStatus.RUNNING.value)
            )
            active_accounts = text("""
                EXISTS (
                    SELECT 1 FROM cloud_accounts ca
                    JOIN workspaces w ON w.id = ca.workspace_id
                    WHERE ca.id = cost_sync_jobs.cloud_account_id
                      AND ca.is_active = TRUE
                      AND w.is_active = TRUE
                )
            """)
            claim_stmt = (
                select(CostSyncJob.id)
                .where(
                    CostSyncJob.status == SyncStatus.PENDING.value,
                    or_(
                        CostSyncJob.next_retry_at.is_(None),
                        CostSyncJob.next_retry_at <= now,
                    ),
                    CostSyncJob.cloud_account_id.not_in(running_accounts),
                    active_accounts,
                )
                .order_by(CostSyncJob.created_at.asc())
                .limit(1)
                .with_for_update(skip_locked=True)
            )
            job_id = db.execute(claim_stmt).scalar_one_or_none()
            if not job_id:
                db.rollback()
                return None

            job = db.query(CostSyncJob).filter(CostSyncJob.id == job_id).first()
            if not job:
                db.rollback()
                return None

            lease_token = str(uuid.uuid4())
            job.status = SyncStatus.RUNNING.value
            job.worker_id = worker_id
            job.lease_token = lease_token
            if not job.correlation_id:
                job.correlation_id = correlation_id_ctx.get() or request_id_ctx.get() or str(uuid.uuid4())
            job.started_at = now
            job.heartbeat_at = now
            job.updated_at = now

            db.commit()
            db.refresh(job)
            return job
        except Exception:
            db.rollback()
            raise

    @staticmethod
    def update_heartbeat(
        db: Session,
        job_id: uuid.UUID,
        worker_id: Optional[str] = None,
        lease_token: Optional[str] = None,
    ) -> bool:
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
                UPDATE cost_sync_jobs
                SET heartbeat_at = :now, updated_at = :now
                WHERE {' AND '.join(clauses)}
            """)  # nosec B608
            res = db.execute(stmt, params)
            db.commit()
            return bool(res.rowcount and res.rowcount > 0)
        except Exception:
            db.rollback()
            return False

    @staticmethod
    def schedule_retry(
        db: Session,
        job_id: uuid.UUID,
        error_message: str,
        code: str = "COST_RETRY_SCHEDULED",
        worker_id: Optional[str] = None,
        lease_token: Optional[str] = None,
    ) -> Optional[CostSyncJob]:
        now = datetime.now(timezone.utc)
        try:
            query = db.query(CostSyncJob).filter(
                CostSyncJob.id == job_id,
                CostSyncJob.status == SyncStatus.RUNNING.value,
            )
            if worker_id:
                query = query.filter(CostSyncJob.worker_id == worker_id)
            if lease_token:
                query = query.filter(CostSyncJob.lease_token == lease_token)

            job = query.with_for_update().first()
            if not job:
                return None

            next_retry_num = (job.retry_count or 0) + 1
            max_retries = job.max_retries if job.max_retries is not None else WORKER_MAX_ATTEMPTS

            if next_retry_num <= max_retries:
                delay = min(
                    WORKER_INITIAL_RETRY_DELAY_SECONDS * (WORKER_BACKOFF_FACTOR ** (next_retry_num - 1)),
                    WORKER_MAX_RETRY_DELAY_SECONDS,
                )
                next_retry_at = now + timedelta(seconds=delay)
                job.retry_count = next_retry_num
                job.status = SyncStatus.PENDING.value
                job.next_retry_at = next_retry_at
                job.heartbeat_at = None
                job.lease_token = None
                job.error_details = list(job.error_details or []) + [{
                    "code": code,
                    "error": f"Retry {next_retry_num}/{max_retries} scheduled in {int(delay)}s: {error_message}",
                    "timestamp": now.isoformat(),
                }]
            else:
                job.status = SyncStatus.FAILED.value
                job.completed_at = now
                job.heartbeat_at = None
                job.lease_token = None
                job.error_details = list(job.error_details or []) + [{
                    "code": "MAX_RETRIES_EXHAUSTED",
                    "error": f"Maximum cost sync retries ({max_retries}) exhausted: {error_message}",
                    "timestamp": now.isoformat(),
                }]

            job.updated_at = now
            db.commit()
            db.refresh(job)
            return job
        except Exception:
            db.rollback()
            raise

    @staticmethod
    def recover_abandoned_jobs(
        db: Session,
        lease_seconds: int = WORKER_JOB_LEASE_SECONDS,
        cloud_account_id: Optional[uuid.UUID] = None,
    ) -> int:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=lease_seconds)
        try:
            query = select(CostSyncJob.id).where(
                CostSyncJob.status == SyncStatus.RUNNING.value,
                or_(
                    and_(CostSyncJob.heartbeat_at.is_not(None), CostSyncJob.heartbeat_at < cutoff),
                    and_(CostSyncJob.heartbeat_at.is_(None), CostSyncJob.started_at < cutoff),
                ),
            )
            if cloud_account_id:
                query = query.where(CostSyncJob.cloud_account_id == cloud_account_id)

            stale_ids = db.execute(query.with_for_update(skip_locked=True)).scalars().all()
            if not stale_ids:
                db.rollback()
                return 0

            stale_jobs = db.query(CostSyncJob).filter(CostSyncJob.id.in_(stale_ids)).all()
            for job in stale_jobs:
                next_retry_num = (job.retry_count or 0) + 1
                max_retries = job.max_retries if job.max_retries is not None else WORKER_MAX_ATTEMPTS
                if next_retry_num <= max_retries:
                    delay = min(
                        WORKER_INITIAL_RETRY_DELAY_SECONDS * (WORKER_BACKOFF_FACTOR ** (next_retry_num - 1)),
                        WORKER_MAX_RETRY_DELAY_SECONDS,
                    )
                    job.retry_count = next_retry_num
                    job.status = SyncStatus.PENDING.value
                    job.next_retry_at = now + timedelta(seconds=delay)
                    job.heartbeat_at = None
                    job.lease_token = None
                    job.worker_id = None
                    job.error_details = list(job.error_details or []) + [{
                        "code": "ORPHAN_COST_JOB_RECOVERED",
                        "error": f"Worker lease expired; requeued (retry {next_retry_num}/{max_retries}).",
                        "timestamp": now.isoformat(),
                    }]
                else:
                    job.status = SyncStatus.FAILED.value
                    job.completed_at = now
                    job.heartbeat_at = None
                    job.lease_token = None
                    job.error_details = list(job.error_details or []) + [{
                        "code": "ORPHAN_MAX_RETRIES_EXHAUSTED",
                        "error": "Worker lease expired and max retries exhausted.",
                        "timestamp": now.isoformat(),
                    }]
                job.updated_at = now

            db.commit()
            return len(stale_jobs)
        except Exception:
            db.rollback()
            raise


class CostIngestionEngine:
    """
    Executes AWS Cost Explorer ingestion jobs cleanly inside fenced transactions.
    """

    def __init__(
        self,
        db: Session,
        worker_id: Optional[str] = None,
        lease_token: Optional[str] = None,
    ):
        self.db = db
        self.worker_id = worker_id
        self.lease_token = lease_token

    def create_cost_sync_job(
        self,
        cloud_account_id: uuid.UUID,
        workspace_id: uuid.UUID,
        start_date: date,
        end_date: date,
        granularity: str = CostGranularity.DAILY.value,
        triggered_by_user_id: Optional[int] = None,
        correlation_id: Optional[str] = None,
    ) -> CostSyncJob:
        norm_gran = CostExplorerIngestionClient.validate_query_params(start_date, end_date, granularity)
        now_utc = datetime.now(timezone.utc)
        job = CostSyncJob(
            cloud_account_id=cloud_account_id,
            workspace_id=workspace_id,
            triggered_by_user_id=triggered_by_user_id,
            status=SyncStatus.PENDING.value,
            start_date=start_date,
            end_date=end_date,
            granularity=norm_gran,
            correlation_id=correlation_id or correlation_id_ctx.get() or request_id_ctx.get(),
            started_at=now_utc,
        )
        self.db.add(job)
        self.db.commit()
        self.db.refresh(job)
        return job

    def _acquire_cost_account_lock(self, cloud_account_id: uuid.UUID) -> bool:
        """PostgreSQL transaction advisory lock isolated from resource-sync locks."""
        lock_key = f"cost_sync:{cloud_account_id}"
        acquired = self.db.execute(
            text("SELECT pg_try_advisory_xact_lock(hashtext(:key))"),
            {"key": lock_key},
        ).scalar()
        return bool(acquired)

    def _verify_lease_ownership(self, job_id: uuid.UUID, lock_row: bool = False) -> None:
        if not (self.worker_id and self.lease_token):
            return
        query = self.db.query(CostSyncJob.lease_token).filter(
            CostSyncJob.id == job_id,
            CostSyncJob.worker_id == self.worker_id,
            CostSyncJob.status == SyncStatus.RUNNING.value,
        )
        if lock_row:
            query = query.with_for_update()
        current_lease = query.scalar()
        if current_lease != self.lease_token:
            self.db.rollback()
            raise LeaseLostError(
                f"Worker '{self.worker_id}' lost lease token {self.lease_token} for cost job {job_id}"
            )

    def _fail_job(self, job: CostSyncJob, error_message: str, code: str = "COST_SYNC_FAILED") -> CostSyncJob:
        now_utc = datetime.now(timezone.utc)
        errors = list(job.error_details or []) + [{
            "code": code,
            "error": error_message,
            "timestamp": now_utc.isoformat(),
        }]
        if self.worker_id and self.lease_token:
            import json as _json
            stmt = text("""
                UPDATE cost_sync_jobs
                SET status = :status,
                    completed_at = :completed_at,
                    heartbeat_at = NULL,
                    error_details = CAST(:errors AS jsonb),
                    updated_at = :updated_at
                WHERE id = :job_id
                  AND worker_id = :worker_id
                  AND lease_token = :lease_token
                  AND status = 'running'
            """)
            res = self.db.execute(stmt, {
                "status": SyncStatus.FAILED.value,
                "completed_at": now_utc,
                "errors": _json.dumps(errors),
                "updated_at": now_utc,
                "job_id": job.id,
                "worker_id": self.worker_id,
                "lease_token": self.lease_token,
            })
            if res.rowcount == 0:
                self.db.rollback()
                raise LeaseLostError(f"Lease lost failing cost job {job.id}")
            self.db.commit()
            self.db.refresh(job)
            return job

        job.status = SyncStatus.FAILED.value
        job.completed_at = now_utc
        job.heartbeat_at = None
        job.error_details = errors
        job.updated_at = now_utc
        self.db.commit()
        self.db.refresh(job)
        return job

    def execute_cost_sync(
        self,
        job_id: uuid.UUID,
        raise_on_recoverable: bool = False,
    ) -> CostSyncJob:
        job = self.db.query(CostSyncJob).filter(CostSyncJob.id == job_id).first()
        if not job:
            raise CostSyncJobNotFoundError(f"Cost sync job {job_id} not found.")

        CostSyncJobQueue.recover_abandoned_jobs(self.db, cloud_account_id=job.cloud_account_id)
        active = self.db.query(CostSyncJob).filter(
            CostSyncJob.cloud_account_id == job.cloud_account_id,
            CostSyncJob.id != job.id,
            CostSyncJob.status == SyncStatus.RUNNING.value,
        ).first()
        if active:
            raise ConcurrentSyncError(f"Cost sync job {active.id} is already running for account {job.cloud_account_id}.")

        if self.worker_id and self.lease_token:
            self._verify_lease_ownership(job.id)

        now_utc = datetime.now(timezone.utc)
        if job.status != SyncStatus.RUNNING.value:
            job.status = SyncStatus.RUNNING.value
            job.started_at = now_utc
        job.heartbeat_at = now_utc
        self.db.commit()
        self.db.refresh(job)

        account = self.db.query(CloudAccount).filter(CloudAccount.id == job.cloud_account_id).first()
        if not account or not _is_account_and_workspace_active(self.db, job.cloud_account_id, job.workspace_id):
            return self._fail_job(job, "Cloud account or workspace is missing or inactive.", code="ACCOUNT_OR_WORKSPACE_INACTIVE")
        if account.provider != "aws":
            return self._fail_job(job, f"Unsupported provider '{account.provider}' for Cost Explorer.", code="UNSUPPORTED_PROVIDER")

        try:
            session_manager = AWSSessionManager.from_cloud_account(account)
            session_manager.assume_role()
            ce_client = CostExplorerIngestionClient(session_manager)
            ingestion = ce_client.fetch_cost_and_usage(
                start_date=job.start_date,
                end_date=job.end_date,
                granularity=job.granularity,
            )
        except LeaseLostError:
            raise
        except AWSSessionError as exc:
            err = sanitize_cost_error(exc)
            if raise_on_recoverable and is_recoverable_cost_error(exc):
                raise RecoverableCostSyncError(err) from exc
            return self._fail_job(job, err, code=getattr(exc, "code", "AWS_COST_ERROR"))
        except Exception as exc:
            err = sanitize_cost_error(exc)
            if raise_on_recoverable and is_recoverable_cost_error(exc):
                raise RecoverableCostSyncError(err) from exc
            return self._fail_job(job, f"Unexpected cost ingestion error: {err}", code="COST_INGESTION_ERROR")

        return self._finalize_ingestion(job, account, ingestion)

    def _finalize_ingestion(
        self,
        job: CostSyncJob,
        account: CloudAccount,
        ingestion: CostIngestionResult,
    ) -> CostSyncJob:
        now_utc = datetime.now(timezone.utc)
        try:
            self._verify_lease_ownership(job.id, lock_row=True)

            if not self._acquire_cost_account_lock(account.id):
                self.db.rollback()
                raise ConcurrentSyncError(f"Could not acquire cost ingestion lock for account {account.id}")

            # Re-verify account & workspace remain active before persisting billing records
            if not _is_account_and_workspace_active(self.db, account.id, account.workspace_id):
                return self._fail_job(
                    job,
                    "Aborted cost ingestion persistence because cloud account or workspace was deactivated.",
                    code="ACCOUNT_OR_WORKSPACE_INACTIVE",
                )

            records_count = 0
            totals_by_currency: Dict[str, Decimal] = {}
            services_seen = set()

            if ingestion.records:
                rows_to_upsert = []
                # Deduplicate within batch by unique key in case AWS splits buckets identically
                dedup_map: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
                for r in ingestion.records:
                    ukey = (
                        account.id,
                        r["usage_date"],
                        r["granularity"],
                        r["service"],
                        r["region"],
                        r["usage_type"],
                        r["currency"],
                    )
                    if ukey in dedup_map:
                        dedup_map[ukey]["unblended_cost"] += r["unblended_cost"]
                        if r["amortized_cost"] is not None:
                            prev_am = dedup_map[ukey]["amortized_cost"] or Decimal("0")
                            dedup_map[ukey]["amortized_cost"] = prev_am + r["amortized_cost"]
                        dedup_map[ukey]["estimated"] = dedup_map[ukey]["estimated"] or r["estimated"]
                    else:
                        dedup_map[ukey] = dict(r)

                for r in dedup_map.values():
                    cur = r["currency"]
                    totals_by_currency[cur] = totals_by_currency.get(cur, Decimal("0")) + r["unblended_cost"]
                    services_seen.add(r["service"])
                    rows_to_upsert.append({
                        "id": uuid.uuid4(),
                        "cloud_account_id": account.id,
                        "workspace_id": account.workspace_id,
                        "billing_period_start": r["billing_period_start"],
                        "billing_period_end": r["billing_period_end"],
                        "usage_date": r["usage_date"],
                        "granularity": r["granularity"],
                        "service": r["service"],
                        "region": r["region"],
                        "usage_type": r["usage_type"],
                        "currency": cur,
                        "unblended_cost": r["unblended_cost"],
                        "amortized_cost": r["amortized_cost"],
                        "estimated": r["estimated"],
                        "source": r["source"],
                        "ingestion_timestamp": now_utc,
                        "created_at": now_utc,
                        "updated_at": now_utc,
                    })

                records_count = len(rows_to_upsert)
                stmt = pg_insert(CloudCostRecord.__table__).values(rows_to_upsert)
                stmt = stmt.on_conflict_do_update(
                    constraint="uq_cost_record_identity",
                    set_={
                        "billing_period_start": stmt.excluded.billing_period_start,
                        "billing_period_end": stmt.excluded.billing_period_end,
                        "unblended_cost": stmt.excluded.unblended_cost,
                        "amortized_cost": stmt.excluded.amortized_cost,
                        "estimated": stmt.excluded.estimated,
                        "ingestion_timestamp": stmt.excluded.ingestion_timestamp,
                        "updated_at": now_utc,
                    },
                )
                self.db.execute(stmt)

            # Determine honest final job status distinguishing missing data from $0 cost
            if ingestion.buckets_received == 0:
                final_status = SyncStatus.FAILED.value
                error_append = [{
                    "code": "NO_COST_BUCKETS_RETURNED",
                    "error": "AWS Cost Explorer returned 0 time buckets for the requested period.",
                    "timestamp": now_utc.isoformat(),
                }]
            elif ingestion.missing_dates:
                final_status = SyncStatus.PARTIAL_FAILURE.value
                error_append = [{
                    "code": "MISSING_COST_DATES",
                    "error": f"Cost Explorer omitted {len(ingestion.missing_dates)} date bucket(s) in range.",
                    "timestamp": now_utc.isoformat(),
                }]
            else:
                final_status = SyncStatus.COMPLETED.value
                error_append = []

            summary_payload = {
                "pages_fetched": ingestion.pages_fetched,
                "buckets_received": ingestion.buckets_received,
                "records_upserted": records_count,
                "services_count": len(services_seen),
                "missing_dates_count": len(ingestion.missing_dates),
                "totals_by_currency": {k: str(v) for k, v in sorted(totals_by_currency.items())},
            }

            self._verify_lease_ownership(job.id, lock_row=True)

            if self.worker_id and self.lease_token:
                import json as _json
                merged_errors = list(job.error_details or []) + error_append
                upd = text("""
                    UPDATE cost_sync_jobs
                    SET status = :status,
                        records_ingested = :records_ingested,
                        missing_dates = CAST(:missing_dates AS jsonb),
                        summary = CAST(:summary AS jsonb),
                        error_details = CAST(:error_details AS jsonb),
                        completed_at = :completed_at,
                        heartbeat_at = NULL,
                        updated_at = :updated_at
                    WHERE id = :job_id
                      AND worker_id = :worker_id
                      AND lease_token = :lease_token
                      AND status = 'running'
                """)
                res = self.db.execute(upd, {
                    "status": final_status,
                    "records_ingested": records_count,
                    "missing_dates": _json.dumps(ingestion.missing_dates),
                    "summary": _json.dumps(summary_payload),
                    "error_details": _json.dumps(merged_errors),
                    "completed_at": now_utc,
                    "updated_at": now_utc,
                    "job_id": job.id,
                    "worker_id": self.worker_id,
                    "lease_token": self.lease_token,
                })
                if res.rowcount == 0:
                    self.db.rollback()
                    raise LeaseLostError(f"Lease lost finalizing cost job {job.id}")
            else:
                job.status = final_status
                job.records_ingested = records_count
                job.missing_dates = ingestion.missing_dates
                job.summary = summary_payload
                if error_append:
                    job.error_details = list(job.error_details or []) + error_append
                job.completed_at = now_utc
                job.heartbeat_at = None
                job.updated_at = now_utc

            self.db.commit()
            self.db.refresh(job)

        except (LeaseLostError, ConcurrentSyncError):
            self.db.rollback()
            raise
        except Exception:
            self.db.rollback()
            raise

        # Post-commit FinOps cache invalidation (never rolls back committed billing records)
        try:
            from app.core.cache import cache_manager
            cache_manager.invalidate_account_cache(account.workspace_id, account.id)
        except Exception as exc:
            logger.warning(f"Post-cost-sync cache invalidation failed for account {account.id}: {exc}")

        logger.info(
            f"Cost ingestion job {job.id} finalized with status '{job.status}': "
            f"{job.records_ingested} records, {len(ingestion.missing_dates)} missing dates.",
            extra={
                "operation": "cost_sync_finalize",
                "job_id": str(job.id),
                "cloud_account_id": str(account.id),
                "workspace_id": str(account.workspace_id),
                "status": job.status,
                "component": "finops",
            },
        )
        return job
