"""
CloudPilot — Infrastructure Drift & Audit Query, Caching & Trigger Service (Phase 3C.5).

Responsibilities:
1. Authenticated, RBAC-enforced access to workspace/account drift summaries, paginated drift
   events, event detail, resource drift history, and audit execution history.
2. Enforces workspace membership & active cloud account isolation BEFORE any cache lookup.
3. Supports Owner/Admin durable manual audit triggering (PostgreSQL InfrastructureAuditRun
   PENDING job with 409 overlap guard — zero FastAPI BackgroundTasks).
4. Versioned Redis cache-aside storage with generation counters & seamless PostgreSQL fallback.
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, Type

from fastapi import HTTPException, status
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.cache import cache_manager
from app.core.config import CACHE_TTL_LIST
from app.core.correlation import get_current_correlation_id
from app.core.logging import get_logger
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    AuditTriggerSource,
    CloudResource,
    DriftChangeType,
    InfrastructureAuditRun,
    InfrastructureDriftEvent,
    InfrastructureResourceSnapshot,
    InsightSeverity,
    ResourceType,
    SnapshotState,
    SyncStatus,
)
from app.schemas.cloud_resource import (
    AuditRunListResponse,
    AuditRunResponse,
    AuditTriggerRequest,
    AuditTriggerResponse,
    DriftEventListResponse,
    DriftEventResponse,
    DriftSummaryResponse,
)
from app.services.audit.fingerprint import sanitize_state_dict
from app.services.cloud_account_service import _require_workspace_access, get_cloud_account
from app.services.relationship_service import _get_authorized_active_resource

logger = get_logger("cloudpilot.audit_service")


def _validate_pagination(page: int, limit: int) -> Tuple[int, int]:
    if page < 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="page must be >= 1.")
    if limit < 1 or limit > 100:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="limit must be between 1 and 100.")
    return page, limit


def _validate_enum_filter(value: Optional[str], valid_values: set, field_name: str, normalize_case: str = "lower") -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    if normalize_case == "upper":
        cleaned = cleaned.upper()
    elif normalize_case == "lower":
        cleaned = cleaned.lower()
    if cleaned not in valid_values:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {field_name} '{value}'. Allowed values: {sorted(valid_values)}",
        )
    return cleaned


def _cached_or_compute(
    db: Session,
    cache_key: str,
    generation_check_fn: Optional[Callable[[], bool]],
    model_cls: Type[BaseModel],
    bypass_cache: bool,
    compute_fn: Callable[[], BaseModel],
    ttl: int = CACHE_TTL_LIST,
) -> Any:
    if not bypass_cache:
        cached = cache_manager.get(cache_key)
        if cached is not None and isinstance(cached, dict):
            try:
                return model_cls(**cached)
            except Exception as exc:
                logger.warning(f"Ignoring malformed audit cache payload: {type(exc).__name__}")

    result = compute_fn()
    try:
        if generation_check_fn is None or generation_check_fn():
            cache_manager.set(cache_key, result.model_dump(mode="json"), ttl=ttl)
    except Exception:
        pass
    return result


def _sanitize_drift_event_response(ev: InfrastructureDriftEvent) -> DriftEventResponse:
    return DriftEventResponse(
        id=ev.id,
        audit_run_id=ev.audit_run_id,
        cloud_account_id=ev.cloud_account_id,
        workspace_id=ev.workspace_id,
        resource_id=ev.resource_id,
        sync_job_id=ev.sync_job_id,
        resource_type=ev.resource_type,
        region=ev.region,
        provider_resource_id=ev.provider_resource_id,
        resource_name=ev.resource_name,
        change_type=ev.change_type,
        severity=ev.severity,
        previous_fingerprint=ev.previous_fingerprint,
        current_fingerprint=ev.current_fingerprint,
        changed_fields=list(ev.changed_fields or []),
        before_state=sanitize_state_dict(ev.before_state),
        after_state=sanitize_state_dict(ev.after_state),
        summary=ev.summary,
        detected_at=ev.detected_at,
        created_at=ev.created_at,
    )


def _build_drift_summary(
    db: Session,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
) -> DriftSummaryResponse:
    active_account_ids_subq = (
        db.query(CloudAccount.id)
        .filter(
            CloudAccount.workspace_id == workspace_id,
            CloudAccount.is_active.is_(True),
        )
    )

    event_filters = [
        InfrastructureDriftEvent.workspace_id == workspace_id,
        InfrastructureDriftEvent.cloud_account_id.in_(active_account_ids_subq),
    ]
    snap_filters = [
        InfrastructureResourceSnapshot.workspace_id == workspace_id,
        InfrastructureResourceSnapshot.cloud_account_id.in_(active_account_ids_subq),
    ]
    run_filters = [
        InfrastructureAuditRun.workspace_id == workspace_id,
        InfrastructureAuditRun.cloud_account_id.in_(active_account_ids_subq),
    ]

    if cloud_account_id is not None:
        event_filters.append(InfrastructureDriftEvent.cloud_account_id == cloud_account_id)
        snap_filters.append(InfrastructureResourceSnapshot.cloud_account_id == cloud_account_id)
        run_filters.append(InfrastructureAuditRun.cloud_account_id == cloud_account_id)

    total_events = db.query(func.count(InfrastructureDriftEvent.id)).filter(*event_filters).scalar() or 0

    by_change_rows = (
        db.query(InfrastructureDriftEvent.change_type, func.count(InfrastructureDriftEvent.id))
        .filter(*event_filters)
        .group_by(InfrastructureDriftEvent.change_type)
        .all()
    )
    by_change_type = {row[0]: int(row[1]) for row in by_change_rows}

    by_sev_rows = (
        db.query(InfrastructureDriftEvent.severity, func.count(InfrastructureDriftEvent.id))
        .filter(*event_filters)
        .group_by(InfrastructureDriftEvent.severity)
        .all()
    )
    by_severity = {row[0]: int(row[1]) for row in by_sev_rows}

    by_rt_rows = (
        db.query(InfrastructureDriftEvent.resource_type, func.count(InfrastructureDriftEvent.id))
        .filter(*event_filters)
        .group_by(InfrastructureDriftEvent.resource_type)
        .all()
    )
    by_resource_type = {row[0]: int(row[1]) for row in by_rt_rows}

    snap_rows = (
        db.query(InfrastructureResourceSnapshot.snapshot_state, func.count(InfrastructureResourceSnapshot.id))
        .filter(*snap_filters)
        .group_by(InfrastructureResourceSnapshot.snapshot_state)
        .all()
    )
    snap_counts = {row[0]: int(row[1]) for row in snap_rows}

    latest_run = (
        db.query(InfrastructureAuditRun)
        .filter(*run_filters)
        .order_by(InfrastructureAuditRun.created_at.desc())
        .first()
    )

    recent_events = (
        db.query(InfrastructureDriftEvent)
        .filter(*event_filters)
        .order_by(InfrastructureDriftEvent.detected_at.desc())
        .limit(10)
        .all()
    )

    return DriftSummaryResponse(
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        total_events=int(total_events),
        by_change_type=by_change_type,
        by_severity=by_severity,
        by_resource_type=by_resource_type,
        active_snapshots=snap_counts.get(SnapshotState.PRESENT.value, 0),
        removed_snapshots=snap_counts.get(SnapshotState.REMOVED.value, 0),
        latest_audit_run=AuditRunResponse.model_validate(latest_run) if latest_run else None,
        recent_events=[_sanitize_drift_event_response(e) for e in recent_events],
    )


def get_workspace_drift_summary(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    bypass_cache: bool = False,
) -> DriftSummaryResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)

    if cloud_account_id is not None:
        account = get_cloud_account(db, current_user_id, cloud_account_id)
        if account.workspace_id != workspace_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Cloud account not found in the specified workspace.",
            )
        gen = cache_manager.get_generation(workspace_id, cloud_account_id)
        cache_key = cache_manager.build_audit_account_key(
            workspace_id, cloud_account_id, "summary", {}, generation=gen
        )
        gen_check = lambda: cache_manager.get_generation(workspace_id, cloud_account_id) == gen
    else:
        ws_gen = cache_manager.get_workspace_generation(workspace_id)
        cache_key = cache_manager.build_audit_workspace_key(
            workspace_id, "summary", {}, ws_generation=ws_gen
        )
        gen_check = lambda: cache_manager.get_workspace_generation(workspace_id) == ws_gen

    return _cached_or_compute(
        db=db,
        cache_key=cache_key,
        generation_check_fn=gen_check,
        model_cls=DriftSummaryResponse,
        bypass_cache=bypass_cache,
        compute_fn=lambda: _build_drift_summary(db, workspace_id, cloud_account_id),
    )


def get_account_drift_summary(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    bypass_cache: bool = False,
) -> DriftSummaryResponse:
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=False)

    gen = cache_manager.get_generation(account.workspace_id, account.id)
    cache_key = cache_manager.build_audit_account_key(
        account.workspace_id, account.id, "summary", {}, generation=gen
    )
    return _cached_or_compute(
        db=db,
        cache_key=cache_key,
        generation_check_fn=lambda: cache_manager.get_generation(account.workspace_id, account.id) == gen,
        model_cls=DriftSummaryResponse,
        bypass_cache=bypass_cache,
        compute_fn=lambda: _build_drift_summary(db, account.workspace_id, account.id),
    )


def list_drift_events(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    resource_type: Optional[str] = None,
    region: Optional[str] = None,
    change_type: Optional[str] = None,
    severity: Optional[str] = None,
    audit_run_id: Optional[uuid.UUID] = None,
    provider_resource_id: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> DriftEventListResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)
    page, limit = _validate_pagination(page, limit)

    norm_change = _validate_enum_filter(
        change_type, {c.value for c in DriftChangeType}, "change_type", normalize_case="upper"
    )
    norm_sev = _validate_enum_filter(
        severity, {s.value for s in InsightSeverity}, "severity", normalize_case="lower"
    )
    norm_rt = resource_type.strip().lower() if resource_type else None
    norm_region = region.strip().lower() if region else None
    norm_pid = provider_resource_id.strip() if provider_resource_id else None

    if cloud_account_id is not None:
        account = get_cloud_account(db, current_user_id, cloud_account_id)
        if account.workspace_id != workspace_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Cloud account not found in the specified workspace.",
            )

    params = {
        "cloud_account_id": str(cloud_account_id) if cloud_account_id else None,
        "resource_type": norm_rt,
        "region": norm_region,
        "change_type": norm_change,
        "severity": norm_sev,
        "audit_run_id": str(audit_run_id) if audit_run_id else None,
        "provider_resource_id": norm_pid,
        "page": page,
        "limit": limit,
    }
    if cloud_account_id is not None:
        gen = cache_manager.get_generation(workspace_id, cloud_account_id)
        cache_key = cache_manager.build_audit_account_key(
            workspace_id, cloud_account_id, "events", params, generation=gen
        )
        gen_check = lambda: cache_manager.get_generation(workspace_id, cloud_account_id) == gen
    else:
        ws_gen = cache_manager.get_workspace_generation(workspace_id)
        cache_key = cache_manager.build_audit_workspace_key(
            workspace_id, "events", params, ws_generation=ws_gen
        )
        gen_check = lambda: cache_manager.get_workspace_generation(workspace_id) == ws_gen

    def _compute() -> DriftEventListResponse:
        active_account_ids = (
            db.query(CloudAccount.id)
            .filter(
                CloudAccount.workspace_id == workspace_id,
                CloudAccount.is_active.is_(True),
            )
        )
        query = db.query(InfrastructureDriftEvent).filter(
            InfrastructureDriftEvent.workspace_id == workspace_id,
            InfrastructureDriftEvent.cloud_account_id.in_(active_account_ids),
        )
        if cloud_account_id is not None:
            query = query.filter(InfrastructureDriftEvent.cloud_account_id == cloud_account_id)
        if norm_rt:
            query = query.filter(InfrastructureDriftEvent.resource_type == norm_rt)
        if norm_region:
            query = query.filter(InfrastructureDriftEvent.region == norm_region)
        if norm_change:
            query = query.filter(InfrastructureDriftEvent.change_type == norm_change)
        if norm_sev:
            query = query.filter(InfrastructureDriftEvent.severity == norm_sev)
        if audit_run_id is not None:
            query = query.filter(InfrastructureDriftEvent.audit_run_id == audit_run_id)
        if norm_pid:
            query = query.filter(InfrastructureDriftEvent.provider_resource_id == norm_pid)

        total = query.count()
        rows = (
            query.order_by(InfrastructureDriftEvent.detected_at.desc(), InfrastructureDriftEvent.created_at.desc())
            .offset((page - 1) * limit)
            .limit(limit)
            .all()
        )
        return DriftEventListResponse(
            items=[_sanitize_drift_event_response(ev) for ev in rows],
            total=total,
            page=page,
            limit=limit,
        )

    return _cached_or_compute(
        db=db,
        cache_key=cache_key,
        generation_check_fn=gen_check,
        model_cls=DriftEventListResponse,
        bypass_cache=bypass_cache,
        compute_fn=_compute,
    )


def get_drift_event_detail(
    db: Session,
    current_user_id: int,
    event_id: uuid.UUID,
) -> DriftEventResponse:
    ev = db.query(InfrastructureDriftEvent).filter(InfrastructureDriftEvent.id == event_id).first()
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Drift event not found.")
    _require_workspace_access(db, ev.workspace_id, current_user_id, require_write=False)
    account = get_cloud_account(db, current_user_id, ev.cloud_account_id)
    if account.workspace_id != ev.workspace_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Drift event not found.")
    return _sanitize_drift_event_response(ev)


def get_resource_drift_history(
    db: Session,
    current_user_id: int,
    resource_id: uuid.UUID,
    change_type: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> DriftEventListResponse:
    res = _get_authorized_active_resource(db, current_user_id, resource_id)
    page, limit = _validate_pagination(page, limit)
    norm_change = _validate_enum_filter(
        change_type, {c.value for c in DriftChangeType}, "change_type", normalize_case="upper"
    )

    gen = cache_manager.get_generation(res.workspace_id, res.cloud_account_id)
    params = {"change_type": norm_change, "page": page, "limit": limit}
    cache_key = cache_manager.build_audit_resource_key(
        res.workspace_id, res.cloud_account_id, res.id, "history", params, generation=gen
    )

    def _compute() -> DriftEventListResponse:
        query = db.query(InfrastructureDriftEvent).filter(
            InfrastructureDriftEvent.workspace_id == res.workspace_id,
            InfrastructureDriftEvent.cloud_account_id == res.cloud_account_id,
            or_(
                InfrastructureDriftEvent.resource_id == res.id,
                (
                    (InfrastructureDriftEvent.resource_type == res.resource_type)
                    & (InfrastructureDriftEvent.region == res.region)
                    & (InfrastructureDriftEvent.provider_resource_id == res.provider_resource_id)
                ),
            ),
        )
        if norm_change:
            query = query.filter(InfrastructureDriftEvent.change_type == norm_change)

        total = query.count()
        rows = (
            query.order_by(InfrastructureDriftEvent.detected_at.desc(), InfrastructureDriftEvent.created_at.desc())
            .offset((page - 1) * limit)
            .limit(limit)
            .all()
        )
        return DriftEventListResponse(
            items=[_sanitize_drift_event_response(ev) for ev in rows],
            total=total,
            page=page,
            limit=limit,
        )

    return _cached_or_compute(
        db=db,
        cache_key=cache_key,
        generation_check_fn=lambda: cache_manager.get_generation(res.workspace_id, res.cloud_account_id) == gen,
        model_cls=DriftEventListResponse,
        bypass_cache=bypass_cache,
        compute_fn=_compute,
    )


def list_audit_runs(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    status_filter: Optional[str] = None,
    trigger_source: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> AuditRunListResponse:
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=False)
    page, limit = _validate_pagination(page, limit)

    norm_status = _validate_enum_filter(
        status_filter, {s.value for s in SyncStatus}, "status", normalize_case="lower"
    )
    norm_src = _validate_enum_filter(
        trigger_source, {t.value for t in AuditTriggerSource}, "trigger_source", normalize_case="lower"
    )

    gen = cache_manager.get_generation(account.workspace_id, account.id)
    params = {"status": norm_status, "trigger_source": norm_src, "page": page, "limit": limit}
    cache_key = cache_manager.build_audit_account_key(
        account.workspace_id, account.id, "runs", params, generation=gen
    )

    def _compute() -> AuditRunListResponse:
        query = db.query(InfrastructureAuditRun).filter(
            InfrastructureAuditRun.workspace_id == account.workspace_id,
            InfrastructureAuditRun.cloud_account_id == account.id,
        )
        if norm_status:
            query = query.filter(InfrastructureAuditRun.status == norm_status)
        if norm_src:
            query = query.filter(InfrastructureAuditRun.trigger_source == norm_src)

        total = query.count()
        rows = (
            query.order_by(InfrastructureAuditRun.created_at.desc())
            .offset((page - 1) * limit)
            .limit(limit)
            .all()
        )
        return AuditRunListResponse(
            items=[AuditRunResponse.model_validate(r) for r in rows],
            total=total,
            page=page,
            limit=limit,
        )

    return _cached_or_compute(
        db=db,
        cache_key=cache_key,
        generation_check_fn=lambda: cache_manager.get_generation(account.workspace_id, account.id) == gen,
        model_cls=AuditRunListResponse,
        bypass_cache=bypass_cache,
        compute_fn=_compute,
    )


def get_audit_run_detail(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    audit_run_id: uuid.UUID,
) -> AuditRunResponse:
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=False)

    run = (
        db.query(InfrastructureAuditRun)
        .filter(
            InfrastructureAuditRun.id == audit_run_id,
            InfrastructureAuditRun.cloud_account_id == account.id,
            InfrastructureAuditRun.workspace_id == account.workspace_id,
        )
        .first()
    )
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit run not found.")
    return AuditRunResponse.model_validate(run)


def trigger_manual_audit(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    payload: Optional[AuditTriggerRequest] = None,
) -> AuditTriggerResponse:
    """
    Queues a durable manual InfrastructureAuditRun in PostgreSQL for execution by CloudSyncWorker.
    Enforces Owner/Admin write permission and 409 Conflict overlap protection per account.
    Never uses FastAPI BackgroundTasks.
    """
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=True)

    # Lock CloudAccount row during enqueue to prevent concurrent audit check race conditions
    locked_account = (
        db.query(CloudAccount)
        .filter(CloudAccount.id == account.id, CloudAccount.is_active.is_(True))
        .with_for_update()
        .first()
    )
    if not locked_account:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud account not found.")

    active_audit = (
        db.query(InfrastructureAuditRun)
        .filter(
            InfrastructureAuditRun.cloud_account_id == account.id,
            InfrastructureAuditRun.status.in_([SyncStatus.PENDING.value, SyncStatus.RUNNING.value]),
        )
        .first()
    )
    if active_audit:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"An infrastructure audit run ({active_audit.id}) is already {active_audit.status} "
                f"for cloud account {account.id}."
            ),
        )

    valid_types = {rt.value for rt in ResourceType}
    req_types = None
    req_regions = None
    if payload and payload.resource_types:
        cleaned_types = []
        for rt in payload.resource_types:
            c = rt.strip().lower()
            if c not in valid_types:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Unsupported resource_type filter '{rt}'.",
                )
            cleaned_types.append(c)
        req_types = sorted(set(cleaned_types))
    if payload and payload.regions:
        req_regions = sorted({r.strip().lower() for r in payload.regions if r and r.strip()}) or None

    corr_id = get_current_correlation_id()
    now_utc = datetime.now(timezone.utc)
    run = InfrastructureAuditRun(
        cloud_account_id=account.id,
        workspace_id=account.workspace_id,
        triggered_by_user_id=current_user_id,
        trigger_source=AuditTriggerSource.MANUAL_AUDIT.value,
        status=SyncStatus.PENDING.value,
        correlation_id=corr_id,
        summary={
            "trigger_source": AuditTriggerSource.MANUAL_AUDIT.value,
            "resource_types": req_types,
            "regions": req_regions,
        },
        started_at=now_utc,
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    try:
        cache_manager.invalidate_account_cache(account.workspace_id, account.id)
    except Exception as exc:
        logger.warning(f"Audit enqueue cache invalidation warning: {exc}")

    return AuditTriggerResponse(
        audit_run_id=run.id,
        cloud_account_id=account.id,
        status=run.status,
        trigger_source=run.trigger_source,
        message="Durable manual infrastructure drift audit queued for background worker execution.",
        created_at=run.created_at,
    )
