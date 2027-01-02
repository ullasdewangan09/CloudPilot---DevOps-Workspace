"""
CloudPilot — Infrastructure Drift Detection Engine & Durable Audit Queue (Phase 3C.5).

Responsibilities:
1. Deterministic drift detection per (cloud_account_id, resource_type, region) scope:
   - RESOURCE_ADDED: Newly discovered or re-activated resource absent from active snapshots.
   - RESOURCE_REMOVED: Previously present resource absent in a COMPLETED discovery scope
     (including empty completed scopes). Never emitted for failed or partial scopes.
   - RESOURCE_MODIFIED: Present resource whose canonical SHA-256 fingerprint changed, with
     sanitized before/after evidence and changed field paths.
   - Unchanged resources tracked accurately without fabricating duplicate events.
2. Stale sync overwrite prevention via timestamp guards (both Python & SQL ON CONFLICT WHERE).
3. Strict transactional integration inside ResourceSyncEngine._finalize_sync under PostgreSQL
   advisory locks and worker (worker_id, lease_token) fencing.
4. Durable PostgreSQL job queue (AuditJobQueue) supporting manual account audits executed by
   CloudSyncWorker (SELECT FOR UPDATE SKIP LOCKED, lease tokens, heartbeats, retries, recovery).
"""

import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from sqlalchemy import func, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.cache import cache_manager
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
    AuditTriggerSource,
    CloudResource,
    CloudSyncJob,
    DriftChangeType,
    InfrastructureAuditRun,
    InfrastructureDriftEvent,
    InfrastructureResourceSnapshot,
    SnapshotState,
    SyncStatus,
)
from app.services.audit.fingerprint import (
    build_canonical_snapshot_payload,
    classify_drift_severity,
    compute_config_fingerprint,
    diff_canonical_configs,
)

logger = get_logger("cloudpilot.audit.drift_engine")


class AuditRunNotFoundError(Exception):
    pass


class RecoverableAuditError(Exception):
    pass


def sanitize_audit_error(exc: Exception) -> str:
    msg = str(exc)
    msg = re.sub(r"AKIA[0-9A-Z]{16}", "[REDACTED_ACCESS_KEY]", msg)
    msg = re.sub(r"ASIA[0-9A-Z]{16}", "[REDACTED_TEMP_KEY]", msg)
    msg = re.sub(r"(?i)(token|secret|password|external_id|externalid)=[^\s&'\"]+", r"\1=[REDACTED]", msg)
    return msg[:1000]


def _scope_failed_summary(resource_type: str, region: str, message: Optional[str], code: Optional[str]) -> Dict[str, Any]:
    return {
        "resource_type": resource_type,
        "region": region,
        "error": sanitize_audit_error(Exception(message or "Scope failed")) if message else "Scope failed",
        "code": code or "SCOPE_FAILED",
    }


def _account_lock_id(account_id: uuid.UUID) -> int:
    """Stable signed 63-bit PostgreSQL advisory lock key scoped cleanly per cloud account."""
    return int.from_bytes(account_id.bytes[:8], "big", signed=False) & ((1 << 62) - 1)


def _acquire_account_lock(db: Session, account_id: uuid.UUID) -> bool:
    res = db.execute(
        text("SELECT pg_try_advisory_xact_lock(:key)"),
        {"key": _account_lock_id(account_id)},
    ).scalar()
    return bool(res)


class DriftDetectionEngine:
    """
    Transactional Infrastructure Drift & Snapshot Reconciliation Engine.
    """

    @staticmethod
    def _evaluate_scope_into_run(
        db: Session,
        account: CloudAccount,
        resource_type: str,
        region: str,
        current_items: List[Dict[str, Any]],
        resource_id_map: Dict[str, uuid.UUID],
        audit_run: InfrastructureAuditRun,
        sync_job_id: Optional[uuid.UUID],
        timestamp: datetime,
    ) -> Dict[str, Any]:
        """
        Compares current normalized resource items in a COMPLETED (account, resource_type, region)
        scope against persisted InfrastructureResourceSnapshot records.
        Upserts snapshots and inserts idempotent InfrastructureDriftEvent rows.
        Returns scope counters and stale-skip flag.
        """
        # 1. Monotonic timestamp guard: never allow an older job/sync timestamp to overwrite newer snapshots
        max_existing_ts = (
            db.query(func.max(InfrastructureResourceSnapshot.snapshot_timestamp))
            .filter(
                InfrastructureResourceSnapshot.cloud_account_id == account.id,
                InfrastructureResourceSnapshot.resource_type == resource_type,
                InfrastructureResourceSnapshot.region == region,
            )
            .scalar()
        )
        if max_existing_ts is not None:
            cmp_existing = max_existing_ts if max_existing_ts.tzinfo else max_existing_ts.replace(tzinfo=timezone.utc)
            cmp_incoming = timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=timezone.utc)
            if cmp_incoming < cmp_existing:
                logger.warning(
                    f"Skipping stale drift evaluation for ({resource_type}, {region}) on account {account.id}: "
                    f"incoming={cmp_incoming.isoformat()} < existing={cmp_existing.isoformat()}",
                    extra={
                        "operation": "audit_stale_skipped",
                        "cloud_account_id": str(account.id),
                        "workspace_id": str(account.workspace_id),
                        "resource_type": resource_type,
                    },
                )
                return {
                    "stale_skipped": True,
                    "evaluated": 0,
                    "added": 0,
                    "removed": 0,
                    "modified": 0,
                    "unchanged": 0,
                }

        # 2. Lock existing snapshots for this exact scope within transaction
        existing_snaps: List[InfrastructureResourceSnapshot] = (
            db.query(InfrastructureResourceSnapshot)
            .filter(
                InfrastructureResourceSnapshot.cloud_account_id == account.id,
                InfrastructureResourceSnapshot.resource_type == resource_type,
                InfrastructureResourceSnapshot.region == region,
            )
            .with_for_update()
            .all()
        )
        existing_by_pid: Dict[str, InfrastructureResourceSnapshot] = {
            s.provider_resource_id: s for s in existing_snaps
        }

        # 3. Canonicalize & fingerprint current items keyed by provider_resource_id
        current_by_pid: Dict[str, Dict[str, Any]] = {}
        for item in current_items:
            pid = str(item.get("provider_resource_id") or "").strip()
            if not pid:
                continue
            canonical = build_canonical_snapshot_payload(
                provider=item.get("provider") or account.provider or "aws",
                resource_type=resource_type,
                region=region,
                provider_resource_id=pid,
                name=item.get("name"),
                status=item.get("status"),
                tags=item.get("tags"),
                metadata=item.get("metadata"),
            )
            fp = compute_config_fingerprint(canonical)
            current_by_pid[pid] = {
                "provider": canonical["provider"],
                "name": canonical["name"],
                "resource_status": canonical["status"],
                "tags": canonical["tags"],
                "canonical": canonical,
                "fingerprint": fp,
                "resource_id": resource_id_map.get(pid) or item.get("resource_id"),
            }

        added = 0
        removed = 0
        modified = 0
        unchanged = 0

        drift_rows: List[Dict[str, Any]] = []
        snapshot_rows: List[Dict[str, Any]] = []

        # 4. Evaluate additions, modifications, and unchanged resources
        for pid, cur in current_by_pid.items():
            prev = existing_by_pid.get(pid)
            res_uuid = cur["resource_id"]

            if prev is None or prev.snapshot_state == SnapshotState.REMOVED.value:
                added += 1
                prev_fp = prev.config_fingerprint if prev else None
                changed = ["presence"] if prev is None else ["presence", "status"]
                drift_rows.append({
                    "id": uuid.uuid4(),
                    "audit_run_id": audit_run.id,
                    "cloud_account_id": account.id,
                    "workspace_id": account.workspace_id,
                    "resource_id": res_uuid,
                    "sync_job_id": sync_job_id,
                    "resource_type": resource_type,
                    "region": region,
                    "provider_resource_id": pid,
                    "resource_name": cur["name"],
                    "change_type": DriftChangeType.RESOURCE_ADDED.value,
                    "severity": classify_drift_severity(
                        DriftChangeType.RESOURCE_ADDED.value,
                        resource_type,
                        changed,
                    ),
                    "previous_fingerprint": prev_fp,
                    "current_fingerprint": cur["fingerprint"],
                    "changed_fields": changed,
                    "before_state": None,
                    "after_state": cur["canonical"],
                    "summary": (
                        f"Resource '{cur['name']}' ({resource_type}, {pid}) added in region {region}."
                    ),
                    "detected_at": timestamp,
                    "created_at": timestamp,
                })
            elif cur["fingerprint"] != prev.config_fingerprint:
                modified += 1
                prev_canonical = prev.normalized_config if isinstance(prev.normalized_config, dict) else {}
                changed_fields, before_ev, after_ev = diff_canonical_configs(prev_canonical, cur["canonical"])
                if not changed_fields:
                    changed_fields = ["configuration"]
                    before_ev = prev_canonical
                    after_ev = cur["canonical"]
                drift_rows.append({
                    "id": uuid.uuid4(),
                    "audit_run_id": audit_run.id,
                    "cloud_account_id": account.id,
                    "workspace_id": account.workspace_id,
                    "resource_id": res_uuid,
                    "sync_job_id": sync_job_id,
                    "resource_type": resource_type,
                    "region": region,
                    "provider_resource_id": pid,
                    "resource_name": cur["name"],
                    "change_type": DriftChangeType.RESOURCE_MODIFIED.value,
                    "severity": classify_drift_severity(
                        DriftChangeType.RESOURCE_MODIFIED.value,
                        resource_type,
                        changed_fields,
                    ),
                    "previous_fingerprint": prev.config_fingerprint,
                    "current_fingerprint": cur["fingerprint"],
                    "changed_fields": changed_fields,
                    "before_state": before_ev,
                    "after_state": after_ev,
                    "summary": (
                        f"Resource '{cur['name']}' ({resource_type}, {pid}) modified in {region}: "
                        f"{', '.join(changed_fields[:5])}"
                        + ("..." if len(changed_fields) > 5 else "")
                    ),
                    "detected_at": timestamp,
                    "created_at": timestamp,
                })
            else:
                unchanged += 1

            snapshot_rows.append({
                "id": prev.id if prev else uuid.uuid4(),
                "cloud_account_id": account.id,
                "workspace_id": account.workspace_id,
                "resource_id": res_uuid,
                "provider": cur["provider"],
                "resource_type": resource_type,
                "region": region,
                "provider_resource_id": pid,
                "name": cur["name"],
                "snapshot_state": SnapshotState.PRESENT.value,
                "resource_status": cur["resource_status"],
                "tags": cur["tags"],
                "normalized_config": cur["canonical"],
                "config_fingerprint": cur["fingerprint"],
                "last_audit_run_id": audit_run.id,
                "last_sync_job_id": sync_job_id,
                "snapshot_timestamp": timestamp,
                "created_at": prev.created_at if prev else timestamp,
                "updated_at": timestamp,
            })

        # 5. Evaluate removals for previously PRESENT snapshots missing from this COMPLETED scope
        for pid, prev in existing_by_pid.items():
            if prev.snapshot_state == SnapshotState.PRESENT.value and pid not in current_by_pid:
                removed += 1
                prev_canonical = prev.normalized_config if isinstance(prev.normalized_config, dict) else {}
                drift_rows.append({
                    "id": uuid.uuid4(),
                    "audit_run_id": audit_run.id,
                    "cloud_account_id": account.id,
                    "workspace_id": account.workspace_id,
                    "resource_id": prev.resource_id,
                    "sync_job_id": sync_job_id,
                    "resource_type": resource_type,
                    "region": region,
                    "provider_resource_id": pid,
                    "resource_name": prev.name or pid,
                    "change_type": DriftChangeType.RESOURCE_REMOVED.value,
                    "severity": classify_drift_severity(
                        DriftChangeType.RESOURCE_REMOVED.value,
                        resource_type,
                        ["presence"],
                    ),
                    "previous_fingerprint": prev.config_fingerprint,
                    "current_fingerprint": None,
                    "changed_fields": ["presence"],
                    "before_state": prev_canonical,
                    "after_state": None,
                    "summary": (
                        f"Resource '{prev.name or pid}' ({resource_type}, {pid}) removed from region {region}."
                    ),
                    "detected_at": timestamp,
                    "created_at": timestamp,
                })
                snapshot_rows.append({
                    "id": prev.id,
                    "cloud_account_id": account.id,
                    "workspace_id": account.workspace_id,
                    "resource_id": prev.resource_id,
                    "provider": prev.provider,
                    "resource_type": resource_type,
                    "region": region,
                    "provider_resource_id": pid,
                    "name": prev.name,
                    "snapshot_state": SnapshotState.REMOVED.value,
                    "resource_status": "deleted",
                    "tags": prev.tags or {},
                    "normalized_config": prev.normalized_config or {},
                    "config_fingerprint": prev.config_fingerprint,
                    "last_audit_run_id": audit_run.id,
                    "last_sync_job_id": sync_job_id,
                    "snapshot_timestamp": timestamp,
                    "created_at": prev.created_at,
                    "updated_at": timestamp,
                })

        # 6. Idempotent drift event persistence (unique per audit_run + resource_type + region + pid + change_type)
        if drift_rows:
            stmt = pg_insert(InfrastructureDriftEvent).values(drift_rows)
            stmt = stmt.on_conflict_do_nothing(constraint="uq_drift_event_audit_resource_change")
            db.execute(stmt)

        # 7. Atomic snapshot upsert with SQL-level monotonic timestamp fencing
        if snapshot_rows:
            snap_stmt = pg_insert(InfrastructureResourceSnapshot).values(snapshot_rows)
            snap_stmt = snap_stmt.on_conflict_do_update(
                constraint="uq_infra_snapshot_scope_resource",
                set_={
                    "resource_id": snap_stmt.excluded.resource_id,
                    "name": snap_stmt.excluded.name,
                    "snapshot_state": snap_stmt.excluded.snapshot_state,
                    "resource_status": snap_stmt.excluded.resource_status,
                    "tags": snap_stmt.excluded.tags,
                    "normalized_config": snap_stmt.excluded.normalized_config,
                    "config_fingerprint": snap_stmt.excluded.config_fingerprint,
                    "last_audit_run_id": snap_stmt.excluded.last_audit_run_id,
                    "last_sync_job_id": snap_stmt.excluded.last_sync_job_id,
                    "snapshot_timestamp": snap_stmt.excluded.snapshot_timestamp,
                    "updated_at": snap_stmt.excluded.updated_at,
                },
                where=text(
                    "infrastructure_resource_snapshots.snapshot_timestamp <= EXCLUDED.snapshot_timestamp"
                ),
            )
            db.execute(snap_stmt)

        evaluated = len(current_by_pid)
        return {
            "stale_skipped": False,
            "evaluated": evaluated,
            "added": added,
            "removed": removed,
            "modified": modified,
            "unchanged": unchanged,
        }

    @classmethod
    def audit_sync_scopes(
        cls,
        db: Session,
        account: CloudAccount,
        sync_job: CloudSyncJob,
        scope_results: List[Any],
        timestamp: datetime,
        verify_lease_fn: Optional[Callable[[], None]] = None,
        triggered_by_user_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Executes inline drift detection inside ResourceSyncEngine._finalize_sync.
        Only evaluates COMPLETED discovery scopes; failed scopes are preserved untouched.
        """
        if verify_lease_fn:
            verify_lease_fn()

        completed_scopes = [s for s in scope_results if getattr(s, "success", False)]
        failed_scopes = [s for s in scope_results if not getattr(s, "success", False)]

        scopes_evaluated_meta = [
            {"resource_type": s.resource_type, "region": s.region} for s in completed_scopes
        ]
        scopes_failed_meta = [
            _scope_failed_summary(
                s.resource_type,
                s.region,
                getattr(s, "error_message", None),
                getattr(s, "error_code", None),
            )
            for s in failed_scopes
        ]

        if completed_scopes and failed_scopes:
            run_status = SyncStatus.PARTIAL_FAILURE.value
        elif failed_scopes and not completed_scopes:
            run_status = SyncStatus.FAILED.value
        else:
            run_status = SyncStatus.COMPLETED.value

        corr_id = (
            getattr(sync_job, "correlation_id", None)
            or correlation_id_ctx.get()
            or request_id_ctx.get()
        )

        audit_run = InfrastructureAuditRun(
            cloud_account_id=account.id,
            workspace_id=account.workspace_id,
            sync_job_id=sync_job.id,
            triggered_by_user_id=triggered_by_user_id or getattr(sync_job, "triggered_by_user_id", None),
            trigger_source=AuditTriggerSource.SYNC_PIPELINE.value,
            status=SyncStatus.RUNNING.value,
            scopes_evaluated=scopes_evaluated_meta,
            scopes_failed=scopes_failed_meta,
            correlation_id=corr_id,
            started_at=timestamp,
        )
        db.add(audit_run)
        db.flush()

        total_evaluated = 0
        total_added = 0
        total_removed = 0
        total_modified = 0
        total_unchanged = 0
        error_details: List[Dict[str, Any]] = list(scopes_failed_meta)

        for scope in completed_scopes:
            if verify_lease_fn:
                verify_lease_fn()

            # Load current CloudResource primary IDs for FK linking
            db_res_rows = (
                db.query(CloudResource.provider_resource_id, CloudResource.id)
                .filter(
                    CloudResource.cloud_account_id == account.id,
                    CloudResource.resource_type == scope.resource_type,
                    CloudResource.region == scope.region,
                )
                .all()
            )
            resource_id_map = {row[0]: row[1] for row in db_res_rows}

            res_stats = cls._evaluate_scope_into_run(
                db=db,
                account=account,
                resource_type=scope.resource_type,
                region=scope.region,
                current_items=list(getattr(scope, "resources", []) or []),
                resource_id_map=resource_id_map,
                audit_run=audit_run,
                sync_job_id=sync_job.id,
                timestamp=timestamp,
            )
            if res_stats["stale_skipped"]:
                error_details.append({
                    "resource_type": scope.resource_type,
                    "region": scope.region,
                    "code": "STALE_TIMESTAMP_SKIPPED",
                    "error": "Skipped snapshot mutation because a newer committed snapshot exists.",
                })
                continue

            total_evaluated += res_stats["evaluated"]
            total_added += res_stats["added"]
            total_removed += res_stats["removed"]
            total_modified += res_stats["modified"]
            total_unchanged += res_stats["unchanged"]

        if verify_lease_fn:
            verify_lease_fn()

        audit_run.status = run_status
        audit_run.resources_evaluated = total_evaluated
        audit_run.added_count = total_added
        audit_run.removed_count = total_removed
        audit_run.modified_count = total_modified
        audit_run.unchanged_count = total_unchanged
        audit_run.error_details = error_details
        audit_run.completed_at = datetime.now(timezone.utc)
        audit_run.summary = {
            "trigger_source": AuditTriggerSource.SYNC_PIPELINE.value,
            "sync_job_id": str(sync_job.id),
            "scopes_evaluated_count": len(completed_scopes),
            "scopes_failed_count": len(failed_scopes),
            "resources_evaluated": total_evaluated,
            "added": total_added,
            "removed": total_removed,
            "modified": total_modified,
            "unchanged": total_unchanged,
        }
        db.flush()

        return {
            "audit_run_id": str(audit_run.id),
            "status": run_status,
            "added": total_added,
            "removed": total_removed,
            "modified": total_modified,
            "unchanged": total_unchanged,
            "evaluated": total_evaluated,
        }

    @classmethod
    def _verify_manual_run_lease(
        cls,
        db: Session,
        audit_run_id: uuid.UUID,
        worker_id: str,
        lease_token: str,
        lock_row: bool = False,
    ) -> InfrastructureAuditRun:
        from app.services.resource_sync import LeaseLostError
        query = db.query(InfrastructureAuditRun).filter(InfrastructureAuditRun.id == audit_run_id)
        if lock_row:
            query = query.with_for_update()
        run = query.first()
        if not run:
            raise AuditRunNotFoundError(f"Audit run {audit_run_id} not found")
        if run.status != SyncStatus.RUNNING.value or run.worker_id != worker_id or run.lease_token != lease_token:
            raise LeaseLostError(
                f"Worker '{worker_id}' lost lease ownership for audit run {audit_run_id}."
            )
        return run

    @classmethod
    def execute_manual_audit_job(
        cls,
        db: Session,
        audit_run_id: uuid.UUID,
        worker_id: Optional[str] = None,
        lease_token: Optional[str] = None,
    ) -> InfrastructureAuditRun:
        """
        Executes a durable manual InfrastructureAuditRun queued for a CloudAccount.
        Reconciles active CloudResource records and active snapshots across safe scopes
        without risking false removals on previously failed discovery scopes.
        """
        from app.services.resource_sync import ConcurrentSyncError, LeaseLostError
        run = db.query(InfrastructureAuditRun).filter(InfrastructureAuditRun.id == audit_run_id).first()
        if not run:
            raise AuditRunNotFoundError(f"Audit run {audit_run_id} not found")

        account = db.query(CloudAccount).filter(CloudAccount.id == run.cloud_account_id).first()
        if not account:
            raise AuditRunNotFoundError(f"Cloud account {run.cloud_account_id} not found")

        if not _acquire_account_lock(db, account.id):
            db.rollback()
            raise ConcurrentSyncError(
                f"Could not acquire database lock for manual audit on account {account.id}."
            )

        if worker_id and lease_token:
            try:
                run = cls._verify_manual_run_lease(db, audit_run_id, worker_id, lease_token, lock_row=True)
            except LeaseLostError:
                db.rollback()
                raise
        else:
            if run.status == SyncStatus.PENDING.value:
                run.status = SyncStatus.RUNNING.value
                run.started_at = datetime.now(timezone.utc)
                db.flush()

        # Verify both CloudAccount and parent Workspace remain active under lock
        still_active = db.execute(
            text("""
                SELECT 1
                FROM cloud_accounts ca
                JOIN workspaces w ON w.id = ca.workspace_id
                WHERE ca.id = :account_id
                  AND w.id = :workspace_id
                  AND ca.is_active = TRUE
                  AND w.is_active = TRUE
            """),
            {"account_id": account.id, "workspace_id": account.workspace_id},
        ).scalar()
        if not still_active:
            now_fail = datetime.now(timezone.utc)
            fail_err = [{
                "code": "ACCOUNT_OR_WORKSPACE_INACTIVE",
                "error": "Aborted manual audit execution because cloud account or workspace was deactivated.",
                "timestamp": now_fail.isoformat(),
            }]
            if worker_id and lease_token:
                res = db.execute(
                    text("""
                        UPDATE infrastructure_audit_runs
                        SET status = 'failed',
                            completed_at = :completed_at,
                            heartbeat_at = NULL,
                            error_details = CAST(:errors AS jsonb),
                            updated_at = :completed_at
                        WHERE id = :run_id
                          AND worker_id = :worker_id
                          AND lease_token = :lease_token
                          AND status = 'running'
                    """),
                    {
                        "completed_at": now_fail,
                        "errors": json.dumps(fail_err),
                        "run_id": audit_run_id,
                        "worker_id": worker_id,
                        "lease_token": lease_token,
                    },
                )
                if res.rowcount == 0:
                    db.rollback()
                    raise LeaseLostError(
                        f"Fencing violation aborting inactive manual audit {audit_run_id}."
                    )
                db.commit()
                db.refresh(run)
                return run
            run.status = SyncStatus.FAILED.value
            run.completed_at = now_fail
            run.heartbeat_at = None
            run.error_details = fail_err
            db.commit()
            db.refresh(run)
            return run

        now_utc = datetime.now(timezone.utc)

        # Optional scope filters saved inside request summary
        req_filters = run.summary if isinstance(run.summary, dict) else {}
        filter_types: Optional[Set[str]] = (
            {str(rt).strip() for rt in req_filters["resource_types"]}
            if req_filters.get("resource_types")
            else None
        )
        filter_regions: Optional[Set[str]] = (
            {str(rg).strip() for rg in req_filters["regions"]}
            if req_filters.get("regions")
            else None
        )

        # Inspect latest sync job to detect failed/unsafe discovery scopes
        failed_scope_keys: Set[Tuple[str, str]] = set()
        scopes_failed_meta: List[Dict[str, Any]] = []
        latest_sync = (
            db.query(CloudSyncJob)
            .filter(
                CloudSyncJob.cloud_account_id == account.id,
                CloudSyncJob.status.in_([
                    SyncStatus.COMPLETED.value,
                    SyncStatus.PARTIAL_FAILURE.value,
                    SyncStatus.FAILED.value,
                ]),
            )
            .order_by(CloudSyncJob.created_at.desc())
            .first()
        )
        if latest_sync and isinstance(latest_sync.errors, list):
            for err in latest_sync.errors:
                if isinstance(err, dict) and err.get("resource_type") and err.get("region"):
                    rt = str(err["resource_type"])
                    rg = str(err["region"])
                    if (rt, rg) not in failed_scope_keys:
                        failed_scope_keys.add((rt, rg))
                        scopes_failed_meta.append(
                            _scope_failed_summary(rt, rg, err.get("error"), err.get("code"))
                        )

        # Gather all known scopes across active CloudResource rows and PRESENT snapshots
        active_resources: List[CloudResource] = (
            db.query(CloudResource)
            .filter(
                CloudResource.cloud_account_id == account.id,
                CloudResource.is_deleted.is_(False),
            )
            .all()
        )
        present_snapshot_scopes: List[Tuple[str, str]] = (
            db.query(
                InfrastructureResourceSnapshot.resource_type,
                InfrastructureResourceSnapshot.region,
            )
            .filter(
                InfrastructureResourceSnapshot.cloud_account_id == account.id,
                InfrastructureResourceSnapshot.snapshot_state == SnapshotState.PRESENT.value,
            )
            .distinct()
            .all()
        )

        resources_by_scope: Dict[Tuple[str, str], List[CloudResource]] = {}
        all_scope_keys: Set[Tuple[str, str]] = set((row[0], row[1]) for row in present_snapshot_scopes)
        for res in active_resources:
            key = (res.resource_type, res.region)
            all_scope_keys.add(key)
            resources_by_scope.setdefault(key, []).append(res)

        if filter_types is not None:
            all_scope_keys = {k for k in all_scope_keys if k[0] in filter_types}
        if filter_regions is not None:
            all_scope_keys = {k for k in all_scope_keys if k[1] in filter_regions}

        safe_scopes = sorted(k for k in all_scope_keys if k not in failed_scope_keys)
        skipped_failed_scopes = [
            f for f in scopes_failed_meta
            if (filter_types is None or f["resource_type"] in filter_types)
            and (filter_regions is None or f["region"] in filter_regions)
        ]

        total_evaluated = 0
        total_added = 0
        total_removed = 0
        total_modified = 0
        total_unchanged = 0
        scopes_evaluated_meta: List[Dict[str, str]] = []
        error_details: List[Dict[str, Any]] = list(skipped_failed_scopes)

        for rt, rg in safe_scopes:
            if worker_id and lease_token:
                cls._verify_manual_run_lease(db, audit_run_id, worker_id, lease_token)

            scope_resources = resources_by_scope.get((rt, rg), [])
            current_items = [
                {
                    "resource_id": res.id,
                    "provider": res.provider,
                    "provider_resource_id": res.provider_resource_id,
                    "name": res.name,
                    "status": res.status,
                    "tags": res.tags or {},
                    "metadata": res.resource_metadata or {},
                }
                for res in scope_resources
            ]
            resource_id_map = {res.provider_resource_id: res.id for res in scope_resources}

            res_stats = cls._evaluate_scope_into_run(
                db=db,
                account=account,
                resource_type=rt,
                region=rg,
                current_items=current_items,
                resource_id_map=resource_id_map,
                audit_run=run,
                sync_job_id=latest_sync.id if latest_sync else None,
                timestamp=now_utc,
            )
            scopes_evaluated_meta.append({"resource_type": rt, "region": rg})
            if res_stats["stale_skipped"]:
                error_details.append({
                    "resource_type": rt,
                    "region": rg,
                    "code": "STALE_TIMESTAMP_SKIPPED",
                    "error": "Skipped snapshot mutation because a newer committed snapshot exists.",
                })
                continue

            total_evaluated += res_stats["evaluated"]
            total_added += res_stats["added"]
            total_removed += res_stats["removed"]
            total_modified += res_stats["modified"]
            total_unchanged += res_stats["unchanged"]

        if skipped_failed_scopes and safe_scopes:
            final_status = SyncStatus.PARTIAL_FAILURE.value
        elif skipped_failed_scopes and not safe_scopes:
            final_status = SyncStatus.FAILED.value
        else:
            final_status = SyncStatus.COMPLETED.value

        completed_at = datetime.now(timezone.utc)
        summary_data = {
            "trigger_source": run.trigger_source,
            "resource_types": sorted(filter_types) if filter_types else None,
            "regions": sorted(filter_regions) if filter_regions else None,
            "scopes_evaluated_count": len(scopes_evaluated_meta),
            "scopes_failed_count": len(skipped_failed_scopes),
            "resources_evaluated": total_evaluated,
            "added": total_added,
            "removed": total_removed,
            "modified": total_modified,
            "unchanged": total_unchanged,
        }

        if worker_id and lease_token:
            stmt = text("""
                UPDATE infrastructure_audit_runs
                SET status = :status,
                    scopes_evaluated = :scopes_evaluated,
                    scopes_failed = :scopes_failed,
                    resources_evaluated = :resources_evaluated,
                    added_count = :added_count,
                    removed_count = :removed_count,
                    modified_count = :modified_count,
                    unchanged_count = :unchanged_count,
                    error_details = :error_details,
                    summary = :summary,
                    heartbeat_at = NULL,
                    completed_at = :completed_at,
                    updated_at = :updated_at
                WHERE id = :run_id
                  AND worker_id = :worker_id
                  AND lease_token = :lease_token
                  AND status = 'running'
            """)
            res = db.execute(stmt, {
                "status": final_status,
                "scopes_evaluated": json.dumps(scopes_evaluated_meta),
                "scopes_failed": json.dumps(skipped_failed_scopes),
                "resources_evaluated": total_evaluated,
                "added_count": total_added,
                "removed_count": total_removed,
                "modified_count": total_modified,
                "unchanged_count": total_unchanged,
                "error_details": json.dumps(error_details),
                "summary": json.dumps(summary_data),
                "completed_at": completed_at,
                "updated_at": completed_at,
                "run_id": audit_run_id,
                "worker_id": worker_id,
                "lease_token": lease_token,
            })
            if res.rowcount == 0:
                db.rollback()
                raise LeaseLostError(
                    f"Fencing violation finalizing manual audit run {audit_run_id} for worker '{worker_id}'."
                )
            db.commit()
            db.refresh(run)
        else:
            run.status = final_status
            run.scopes_evaluated = scopes_evaluated_meta
            run.scopes_failed = skipped_failed_scopes
            run.resources_evaluated = total_evaluated
            run.added_count = total_added
            run.removed_count = total_removed
            run.modified_count = total_modified
            run.unchanged_count = total_unchanged
            run.error_details = error_details
            run.summary = summary_data
            run.heartbeat_at = None
            run.completed_at = completed_at
            db.commit()
            db.refresh(run)

        try:
            cache_manager.invalidate_account_cache(account.workspace_id, account.id)
        except Exception as exc:
            logger.warning(f"Audit cache invalidation warning (PostgreSQL authoritative): {exc}")

        return run


class AuditJobQueue:
    """Durable PostgreSQL job queue for manual `infrastructure_audit_runs`."""

    @staticmethod
    def claim_next_job(db: Session, worker_id: str) -> Optional[InfrastructureAuditRun]:
        now = datetime.now(timezone.utc)
        try:
            # Fail any queued PENDING manual audit jobs for deactivated accounts or workspaces
            db.execute(
                text("""
                    UPDATE infrastructure_audit_runs r
                    SET status = 'failed',
                        completed_at = :now,
                        error_details = COALESCE(r.error_details, '[]'::jsonb) || CAST(:err AS jsonb),
                        updated_at = :now
                    FROM cloud_accounts ca
                    JOIN workspaces w ON w.id = ca.workspace_id
                    WHERE r.cloud_account_id = ca.id
                      AND r.status = 'pending'
                      AND r.trigger_source = 'manual_audit'
                      AND (ca.is_active = FALSE OR w.is_active = FALSE)
                """),
                {
                    "now": now,
                    "err": '[{"code": "ACCOUNT_OR_WORKSPACE_INACTIVE", "error": "Cancelled queued manual audit because cloud account or workspace is inactive."}]',
                },
            )
            db.commit()

            running_accounts = (
                select(InfrastructureAuditRun.cloud_account_id)
                .where(InfrastructureAuditRun.status == SyncStatus.RUNNING.value)
            )
            active_accounts = text("""
                EXISTS (
                    SELECT 1 FROM cloud_accounts ca
                    JOIN workspaces w ON w.id = ca.workspace_id
                    WHERE ca.id = infrastructure_audit_runs.cloud_account_id
                      AND ca.is_active = TRUE
                      AND w.is_active = TRUE
                )
            """)
            claim_stmt = (
                select(InfrastructureAuditRun.id)
                .where(
                    InfrastructureAuditRun.status == SyncStatus.PENDING.value,
                    InfrastructureAuditRun.trigger_source == AuditTriggerSource.MANUAL_AUDIT.value,
                    or_(
                        InfrastructureAuditRun.next_retry_at.is_(None),
                        InfrastructureAuditRun.next_retry_at <= now,
                    ),
                    InfrastructureAuditRun.cloud_account_id.not_in(running_accounts),
                    active_accounts,
                )
                .order_by(InfrastructureAuditRun.created_at.asc())
                .limit(1)
                .with_for_update(skip_locked=True)
            )
            run_id = db.execute(claim_stmt).scalar_one_or_none()
            if not run_id:
                return None

            run = (
                db.query(InfrastructureAuditRun)
                .filter(InfrastructureAuditRun.id == run_id)
                .first()
            )
            if not run or run.status != SyncStatus.PENDING.value:
                return None

            # Ensure no concurrent manual audit claimed this account simultaneously
            already_running = (
                db.query(InfrastructureAuditRun.id)
                .filter(
                    InfrastructureAuditRun.cloud_account_id == run.cloud_account_id,
                    InfrastructureAuditRun.status == SyncStatus.RUNNING.value,
                    InfrastructureAuditRun.id != run.id,
                )
                .first()
            )
            if already_running:
                db.rollback()
                return None

            lease_token = uuid.uuid4().hex
            run.status = SyncStatus.RUNNING.value
            run.worker_id = worker_id
            run.lease_token = lease_token
            run.heartbeat_at = now
            run.started_at = now
            run.next_retry_at = None

            db.commit()
            db.refresh(run)
            return run
        except Exception as exc:
            db.rollback()
            logger.error(f"Error claiming manual audit job for worker {worker_id}: {exc}")
            return None

    @staticmethod
    def update_heartbeat(
        db: Session,
        job_id: uuid.UUID,
        worker_id: str,
        lease_token: Optional[str] = None,
    ) -> bool:
        try:
            filters = [
                InfrastructureAuditRun.id == job_id,
                InfrastructureAuditRun.worker_id == worker_id,
                InfrastructureAuditRun.status == SyncStatus.RUNNING.value,
            ]
            if lease_token:
                filters.append(InfrastructureAuditRun.lease_token == lease_token)
            updated = (
                db.query(InfrastructureAuditRun)
                .filter(*filters)
                .update(
                    {"heartbeat_at": datetime.now(timezone.utc), "updated_at": datetime.now(timezone.utc)},
                    synchronize_session=False,
                )
            )
            db.commit()
            return bool(updated > 0)
        except Exception:
            db.rollback()
            return False

    @staticmethod
    def schedule_retry(
        db: Session,
        job_id: uuid.UUID,
        error_message: str,
        code: str = "TRANSIENT_AUDIT_ERROR",
        worker_id: Optional[str] = None,
        lease_token: Optional[str] = None,
    ) -> Optional[InfrastructureAuditRun]:
        try:
            run = (
                db.query(InfrastructureAuditRun)
                .filter(InfrastructureAuditRun.id == job_id)
                .with_for_update()
                .first()
            )
            if not run or run.status != SyncStatus.RUNNING.value:
                db.rollback()
                return None
            if worker_id and lease_token and (run.worker_id != worker_id or run.lease_token != lease_token):
                db.rollback()
                return None

            now = datetime.now(timezone.utc)
            next_attempt = int(run.retry_count or 0) + 1
            errors = list(run.error_details or [])
            errors.append({
                "code": code,
                "error": sanitize_audit_error(Exception(error_message)),
                "attempt": next_attempt,
                "timestamp": now.isoformat(),
            })

            if next_attempt < (run.max_retries or WORKER_MAX_ATTEMPTS):
                delay = min(
                    WORKER_MAX_RETRY_DELAY_SECONDS,
                    int(WORKER_INITIAL_RETRY_DELAY_SECONDS * (WORKER_BACKOFF_FACTOR ** (next_attempt - 1))),
                )
                run.status = SyncStatus.PENDING.value
                run.retry_count = next_attempt
                run.next_retry_at = now + timedelta(seconds=delay)
                run.worker_id = None
                run.lease_token = None
                run.heartbeat_at = None
                run.error_details = errors
            else:
                run.status = SyncStatus.FAILED.value
                run.retry_count = next_attempt
                run.worker_id = None
                run.lease_token = None
                run.heartbeat_at = None
                run.completed_at = now
                run.error_details = errors

            db.commit()
            db.refresh(run)
            return run
        except Exception:
            db.rollback()
            return None

    @staticmethod
    def recover_abandoned_jobs(db: Session, lease_seconds: int = WORKER_JOB_LEASE_SECONDS) -> int:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=lease_seconds)
        recovered = 0
        try:
            stale_ids = (
                db.execute(
                    select(InfrastructureAuditRun.id)
                    .where(
                        InfrastructureAuditRun.status == SyncStatus.RUNNING.value,
                        InfrastructureAuditRun.trigger_source == AuditTriggerSource.MANUAL_AUDIT.value,
                        or_(
                            (InfrastructureAuditRun.heartbeat_at.is_not(None))
                            & (InfrastructureAuditRun.heartbeat_at < cutoff),
                            (InfrastructureAuditRun.heartbeat_at.is_(None))
                            & (InfrastructureAuditRun.started_at < cutoff),
                        ),
                    )
                    .with_for_update(skip_locked=True)
                )
                .scalars()
                .all()
            )
            for rid in stale_ids:
                run = db.query(InfrastructureAuditRun).filter(InfrastructureAuditRun.id == rid).first()
                if not run:
                    continue
                next_attempt = int(run.retry_count or 0) + 1
                errors = list(run.error_details or [])
                errors.append({
                    "code": "ORPHAN_LEASE_EXPIRED",
                    "error": f"Worker '{run.worker_id}' exceeded lease timeout ({lease_seconds}s).",
                    "timestamp": now.isoformat(),
                })
                if next_attempt < (run.max_retries or WORKER_MAX_ATTEMPTS):
                    run.status = SyncStatus.PENDING.value
                    run.retry_count = next_attempt
                    run.next_retry_at = now + timedelta(seconds=5)
                else:
                    run.status = SyncStatus.FAILED.value
                    run.retry_count = next_attempt
                    run.completed_at = now
                run.worker_id = None
                run.lease_token = None
                run.heartbeat_at = None
                run.error_details = errors
                recovered += 1
            if recovered:
                db.commit()
            return recovered
        except Exception as exc:
            db.rollback()
            logger.error(f"Error recovering abandoned manual audit jobs: {exc}")
            return 0
