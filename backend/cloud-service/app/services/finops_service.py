"""
CloudPilot — Cloud FinOps Query, Budget Management & Caching Service (Phase 3C.4).

Responsibilities:
1. Authenticated, RBAC-enforced access to Cost Explorer analytics, trends, anomalies,
   advisory recommendations, internal CloudPilot budgets, and durable cost sync jobs.
2. Strict PostgreSQL tenant/account authorization verified BEFORE any Redis lookup.
3. Versioned cache-aside storage with generation race protection and seamless
   PostgreSQL fallback when Redis is unavailable.
"""

import uuid
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Callable, Optional, Tuple, Type

from fastapi import HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.cache import cache_manager
from app.core.config import CACHE_TTL_LIST
from app.core.correlation import get_current_correlation_id
from app.core.logging import get_logger
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import Budget, CostGranularity, CostSyncJob, SyncStatus
from app.providers.aws.cost_explorer import MAX_COST_LOOKBACK_DAYS
from app.providers.aws.session import AWSValidationError
from app.schemas.cloud_resource import (
    BudgetCreate,
    BudgetEvaluationResponse,
    BudgetListResponse,
    BudgetUpdate,
    CostAnomalyListResponse,
    CostSummaryResponse,
    CostSyncJobListResponse,
    CostSyncJobResponse,
    CostSyncRequest,
    CostSyncTriggerResponse,
    CostTrendsResponse,
    DailyCostListResponse,
    FinOpsRecommendationListResponse,
    MonthlyCostListResponse,
    ServiceCostListResponse,
)
from app.services.cloud_account_service import _require_workspace_access, get_cloud_account
from app.services.finops.analytics import CostAnalyticsService
from app.services.finops.anomalies import CostAnomalyDetector
from app.services.finops.budgets import BudgetService
from app.services.finops.ingestion import CostIngestionEngine, CostSyncJobQueue
from app.services.finops.recommendations import FinOpsRecommendationEngine

logger = get_logger("cloudpilot.finops_service")


def _validate_date_window(
    start_date: Optional[date],
    end_date: Optional[date],
    default_days: int = 30,
) -> Tuple[date, date]:
    today = datetime.now(timezone.utc).date()
    eff_end = end_date or today
    eff_start = start_date or (eff_end - timedelta(days=default_days - 1))
    if eff_start > eff_end:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="start_date must be less than or equal to end_date.",
        )
    if (eff_end - eff_start).days > MAX_COST_LOOKBACK_DAYS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Requested date window exceeds maximum {MAX_COST_LOOKBACK_DAYS} days.",
        )
    return eff_start, eff_end


def _normalize_currency(currency: Optional[str]) -> Optional[str]:
    if currency is None or not currency.strip():
        return None
    norm = currency.strip().upper()
    if not norm.isalpha() or not (3 <= len(norm) <= 10):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid currency '{currency}'. Expected ISO code such as USD or EUR.",
        )
    return norm


def _validate_optional_account_in_workspace(
    db: Session,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID],
    include_inactive: bool = False,
) -> None:
    if cloud_account_id is None:
        return
    q = db.query(CloudAccount).filter(
        CloudAccount.id == cloud_account_id,
        CloudAccount.workspace_id == workspace_id,
    )
    if not include_inactive:
        q = q.filter(CloudAccount.is_active == True)
    acct = q.first()
    if not acct:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cloud account not found in this workspace.",
        )


def _cached_fetch(
    cache_key: str,
    model_cls: Type[BaseModel],
    get_gen_fn: Callable[[], int],
    initial_gen: int,
    compute_fn: Callable[[], BaseModel],
    bypass_cache: bool,
) -> Any:
    if not bypass_cache:
        cached = cache_manager.get(cache_key)
        if isinstance(cached, dict):
            try:
                return model_cls.model_validate(cached)
            except Exception as exc:
                logger.warning(f"Malformed FinOps cache payload for '{cache_key}': {exc}")

    result = compute_fn()
    if get_gen_fn() == initial_gen:
        try:
            cache_manager.set(cache_key, result.model_dump(mode="json"), ttl=CACHE_TTL_LIST)
        except Exception as exc:
            logger.warning(f"Failed to populate FinOps cache key '{cache_key}': {exc}")
    return result


# ── Cost Ingestion Triggers & Job Tracking ───────────────────────────────────

def trigger_account_cost_sync(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    req: Optional[CostSyncRequest] = None,
) -> CostSyncTriggerResponse:
    """
    Creates a durable PENDING CostSyncJob in PostgreSQL for execution by CloudSyncWorker.
    Requires Owner or Admin workspace role. Never invokes FastAPI BackgroundTasks.
    """
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=True)

    if not account.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot ingest costs for an inactive cloud account.",
        )

    today = datetime.now(timezone.utc).date()
    eff_end = (req.end_date if req and req.end_date else today)
    eff_start = (req.start_date if req and req.start_date else (eff_end - timedelta(days=30)))
    granularity = req.granularity if req else CostGranularity.DAILY.value

    CostSyncJobQueue.recover_abandoned_jobs(db, cloud_account_id=account.id)

    # Lock active CloudAccount row continuously across check + insert to prevent concurrent enqueue races
    locked_account = (
        db.query(CloudAccount)
        .filter(CloudAccount.id == account.id, CloudAccount.is_active == True)
        .with_for_update()
        .first()
    )
    if not locked_account:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cloud account not found.",
        )

    active = db.query(CostSyncJob).filter(
        CostSyncJob.cloud_account_id == account.id,
        CostSyncJob.status.in_([SyncStatus.PENDING.value, SyncStatus.RUNNING.value]),
    ).first()
    if active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A cost ingestion job ({active.id}) is already {active.status} for this cloud account.",
        )

    engine = CostIngestionEngine(db)
    try:
        job = engine.create_cost_sync_job(
            cloud_account_id=account.id,
            workspace_id=account.workspace_id,
            start_date=eff_start,
            end_date=eff_end,
            granularity=granularity,
            triggered_by_user_id=current_user_id,
            correlation_id=get_current_correlation_id(),
        )
    except AWSValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=exc.message)

    return CostSyncTriggerResponse(
        job_id=job.id,
        cloud_account_id=account.id,
        status=job.status,
        start_date=job.start_date,
        end_date=job.end_date,
        granularity=job.granularity,
        message="Cost ingestion job accepted and queued for durable worker execution",
        created_at=job.created_at,
    )


def list_cost_sync_jobs(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    page: int = 1,
    limit: int = 20,
) -> CostSyncJobListResponse:
    account = get_cloud_account(db, current_user_id, account_id)
    query = db.query(CostSyncJob).filter(
        CostSyncJob.cloud_account_id == account.id,
        CostSyncJob.workspace_id == account.workspace_id,
    )
    total = query.count()
    rows = (
        query.order_by(CostSyncJob.started_at.desc(), CostSyncJob.id.asc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )
    return CostSyncJobListResponse(
        items=[CostSyncJobResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        limit=limit,
    )


def get_cost_sync_job(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    job_id: uuid.UUID,
) -> CostSyncJobResponse:
    account = get_cloud_account(db, current_user_id, account_id)
    job = db.query(CostSyncJob).filter(
        CostSyncJob.id == job_id,
        CostSyncJob.cloud_account_id == account.id,
        CostSyncJob.workspace_id == account.workspace_id,
    ).first()
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cost sync job not found.")
    return CostSyncJobResponse.model_validate(job)


# ── Cost Analytics Queries (Cached with PG Fallback) ─────────────────────────

def get_costs_summary(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    start_date: Optional[date] = None,
    end_date: Optional[date] = None,
    currency: Optional[str] = None,
    granularity: str = CostGranularity.DAILY.value,
    include_inactive: bool = False,
    bypass_cache: bool = False,
) -> CostSummaryResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)
    _validate_optional_account_in_workspace(db, workspace_id, cloud_account_id, include_inactive=include_inactive)
    s_date, e_date = _validate_date_window(start_date, end_date)
    norm_cur = _normalize_currency(currency)
    norm_gran = (granularity or "DAILY").upper().strip()
    if norm_gran not in ("DAILY", "MONTHLY"):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid granularity")

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_finops_workspace_key(
        workspace_id=workspace_id,
        subscope="summary",
        params={
            "account_id": str(cloud_account_id) if cloud_account_id else None,
            "start": s_date.isoformat(),
            "end": e_date.isoformat(),
            "currency": norm_cur,
            "granularity": norm_gran,
            "include_inactive": bool(include_inactive),
        },
        ws_generation=ws_gen,
    )
    return _cached_fetch(
        cache_key=cache_key,
        model_cls=CostSummaryResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=lambda: CostAnalyticsService.get_cost_summary(
            db, workspace_id, s_date, e_date, cloud_account_id, norm_cur, norm_gran, include_inactive=include_inactive
        ),
        bypass_cache=bypass_cache,
    )


def get_costs_daily(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    start_date: Optional[date] = None,
    end_date: Optional[date] = None,
    service: Optional[str] = None,
    currency: Optional[str] = None,
    page: int = 1,
    limit: int = 50,
    include_inactive: bool = False,
    bypass_cache: bool = False,
) -> DailyCostListResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)
    _validate_optional_account_in_workspace(db, workspace_id, cloud_account_id, include_inactive=include_inactive)
    s_date, e_date = _validate_date_window(start_date, end_date)
    norm_cur = _normalize_currency(currency)

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_finops_workspace_key(
        workspace_id=workspace_id,
        subscope="daily",
        params={
            "account_id": str(cloud_account_id) if cloud_account_id else None,
            "start": s_date.isoformat(),
            "end": e_date.isoformat(),
            "service": service,
            "currency": norm_cur,
            "page": page,
            "limit": limit,
            "include_inactive": bool(include_inactive),
        },
        ws_generation=ws_gen,
    )
    return _cached_fetch(
        cache_key=cache_key,
        model_cls=DailyCostListResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=lambda: CostAnalyticsService.get_daily_costs(
            db, workspace_id, s_date, e_date, cloud_account_id, service, norm_cur, page, limit, include_inactive=include_inactive
        ),
        bypass_cache=bypass_cache,
    )


def get_costs_monthly(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    start_date: Optional[date] = None,
    end_date: Optional[date] = None,
    service: Optional[str] = None,
    currency: Optional[str] = None,
    page: int = 1,
    limit: int = 24,
    include_inactive: bool = False,
    bypass_cache: bool = False,
) -> MonthlyCostListResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)
    _validate_optional_account_in_workspace(db, workspace_id, cloud_account_id, include_inactive=include_inactive)
    s_date, e_date = _validate_date_window(start_date, end_date, default_days=180)
    norm_cur = _normalize_currency(currency)

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_finops_workspace_key(
        workspace_id=workspace_id,
        subscope="monthly",
        params={
            "account_id": str(cloud_account_id) if cloud_account_id else None,
            "start": s_date.isoformat(),
            "end": e_date.isoformat(),
            "service": service,
            "currency": norm_cur,
            "page": page,
            "limit": limit,
            "include_inactive": bool(include_inactive),
        },
        ws_generation=ws_gen,
    )
    return _cached_fetch(
        cache_key=cache_key,
        model_cls=MonthlyCostListResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=lambda: CostAnalyticsService.get_monthly_costs(
            db, workspace_id, s_date, e_date, cloud_account_id, service, norm_cur, page, limit, include_inactive=include_inactive
        ),
        bypass_cache=bypass_cache,
    )


def get_costs_services(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    start_date: Optional[date] = None,
    end_date: Optional[date] = None,
    currency: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
    include_inactive: bool = False,
    bypass_cache: bool = False,
) -> ServiceCostListResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)
    _validate_optional_account_in_workspace(db, workspace_id, cloud_account_id, include_inactive=include_inactive)
    s_date, e_date = _validate_date_window(start_date, end_date)
    norm_cur = _normalize_currency(currency)

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_finops_workspace_key(
        workspace_id=workspace_id,
        subscope="services",
        params={
            "account_id": str(cloud_account_id) if cloud_account_id else None,
            "start": s_date.isoformat(),
            "end": e_date.isoformat(),
            "currency": norm_cur,
            "page": page,
            "limit": limit,
            "include_inactive": bool(include_inactive),
        },
        ws_generation=ws_gen,
    )
    return _cached_fetch(
        cache_key=cache_key,
        model_cls=ServiceCostListResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=lambda: CostAnalyticsService.get_service_breakdown(
            db, workspace_id, s_date, e_date, cloud_account_id, norm_cur, page, limit, include_inactive=include_inactive
        ),
        bypass_cache=bypass_cache,
    )


def get_costs_trends(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    start_date: Optional[date] = None,
    end_date: Optional[date] = None,
    currency: Optional[str] = None,
    include_inactive: bool = False,
    bypass_cache: bool = False,
) -> CostTrendsResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)
    _validate_optional_account_in_workspace(db, workspace_id, cloud_account_id, include_inactive=include_inactive)
    s_date, e_date = _validate_date_window(start_date, end_date)
    norm_cur = _normalize_currency(currency)

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_finops_workspace_key(
        workspace_id=workspace_id,
        subscope="trends",
        params={
            "account_id": str(cloud_account_id) if cloud_account_id else None,
            "start": s_date.isoformat(),
            "end": e_date.isoformat(),
            "currency": norm_cur,
            "include_inactive": bool(include_inactive),
        },
        ws_generation=ws_gen,
    )
    return _cached_fetch(
        cache_key=cache_key,
        model_cls=CostTrendsResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=lambda: CostAnalyticsService.get_cost_trends(
            db, workspace_id, s_date, e_date, cloud_account_id, norm_cur, include_inactive=include_inactive
        ),
        bypass_cache=bypass_cache,
    )


def get_costs_anomalies(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    start_date: Optional[date] = None,
    end_date: Optional[date] = None,
    service: Optional[str] = None,
    currency: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
    include_inactive: bool = False,
    bypass_cache: bool = False,
) -> CostAnomalyListResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)
    _validate_optional_account_in_workspace(db, workspace_id, cloud_account_id, include_inactive=include_inactive)
    s_date, e_date = _validate_date_window(start_date, end_date)
    norm_cur = _normalize_currency(currency)

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_finops_workspace_key(
        workspace_id=workspace_id,
        subscope="anomalies",
        params={
            "account_id": str(cloud_account_id) if cloud_account_id else None,
            "start": s_date.isoformat(),
            "end": e_date.isoformat(),
            "service": service,
            "currency": norm_cur,
            "page": page,
            "limit": limit,
            "include_inactive": bool(include_inactive),
        },
        ws_generation=ws_gen,
    )
    return _cached_fetch(
        cache_key=cache_key,
        model_cls=CostAnomalyListResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=lambda: CostAnomalyDetector.detect_anomalies(
            db, workspace_id, s_date, e_date, cloud_account_id, service, norm_cur, page, limit, include_inactive=include_inactive
        ),
        bypass_cache=bypass_cache,
    )


def get_costs_recommendations(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    start_date: Optional[date] = None,
    end_date: Optional[date] = None,
    currency: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
    include_inactive: bool = False,
    bypass_cache: bool = False,
) -> FinOpsRecommendationListResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)
    _validate_optional_account_in_workspace(db, workspace_id, cloud_account_id, include_inactive=include_inactive)
    s_date, e_date = _validate_date_window(start_date, end_date)
    norm_cur = _normalize_currency(currency)

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_finops_workspace_key(
        workspace_id=workspace_id,
        subscope="recommendations",
        params={
            "account_id": str(cloud_account_id) if cloud_account_id else None,
            "start": s_date.isoformat(),
            "end": e_date.isoformat(),
            "currency": norm_cur,
            "page": page,
            "limit": limit,
            "include_inactive": bool(include_inactive),
        },
        ws_generation=ws_gen,
    )
    return _cached_fetch(
        cache_key=cache_key,
        model_cls=FinOpsRecommendationListResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=lambda: FinOpsRecommendationEngine.generate_recommendations(
            db, workspace_id, s_date, e_date, cloud_account_id, norm_cur, page, limit, include_inactive=include_inactive
        ),
        bypass_cache=bypass_cache,
    )


# ── Budget CRUD & Evaluation ─────────────────────────────────────────────────

def list_budgets(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    enabled: Optional[bool] = None,
    as_of_date: Optional[date] = None,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> BudgetListResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)
    _validate_optional_account_in_workspace(db, workspace_id, cloud_account_id)

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_finops_workspace_key(
        workspace_id=workspace_id,
        subscope="budgets",
        params={
            "account_id": str(cloud_account_id) if cloud_account_id else None,
            "enabled": enabled,
            "as_of": as_of_date.isoformat() if as_of_date else None,
            "page": page,
            "limit": limit,
        },
        ws_generation=ws_gen,
    )

    def _compute() -> BudgetListResponse:
        q = db.query(Budget).filter(Budget.workspace_id == workspace_id)
        if cloud_account_id is not None:
            q = q.filter(Budget.cloud_account_id == cloud_account_id)
        if enabled is not None:
            q = q.filter(Budget.enabled == enabled)
        total = q.count()
        rows = (
            q.order_by(Budget.created_at.desc(), Budget.id.asc())
            .offset((page - 1) * limit)
            .limit(limit)
            .all()
        )
        evaluated = [BudgetService.evaluate_budget(db, b, as_of_date=as_of_date) for b in rows]
        return BudgetListResponse(items=evaluated, total=total, page=page, limit=limit)

    return _cached_fetch(
        cache_key=cache_key,
        model_cls=BudgetListResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=_compute,
        bypass_cache=bypass_cache,
    )


def create_budget(
    db: Session,
    current_user_id: int,
    data: BudgetCreate,
) -> BudgetEvaluationResponse:
    _require_workspace_access(db, data.workspace_id, current_user_id, require_write=True)
    _validate_optional_account_in_workspace(db, data.workspace_id, data.cloud_account_id)

    budget = Budget(
        workspace_id=data.workspace_id,
        cloud_account_id=data.cloud_account_id,
        created_by_user_id=current_user_id,
        budget_name=data.budget_name.strip(),
        amount=data.amount,
        currency=data.currency,
        period=data.period,
        threshold_percent=data.threshold_percent,
        critical_threshold_percent=data.critical_threshold_percent,
        enabled=data.enabled,
    )
    db.add(budget)
    db.commit()
    db.refresh(budget)

    if budget.cloud_account_id:
        cache_manager.invalidate_account_cache(budget.workspace_id, budget.cloud_account_id)
    else:
        cache_manager.invalidate_workspace_finops_cache(budget.workspace_id)

    return BudgetService.evaluate_budget(db, budget)


def get_budget_detail(
    db: Session,
    current_user_id: int,
    budget_id: uuid.UUID,
    as_of_date: Optional[date] = None,
) -> BudgetEvaluationResponse:
    budget = db.query(Budget).filter(Budget.id == budget_id).first()
    if not budget:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Budget not found.")
    _require_workspace_access(db, budget.workspace_id, current_user_id, require_write=False)
    return BudgetService.evaluate_budget(db, budget, as_of_date=as_of_date)


def update_budget(
    db: Session,
    current_user_id: int,
    budget_id: uuid.UUID,
    data: BudgetUpdate,
) -> BudgetEvaluationResponse:
    budget = db.query(Budget).filter(Budget.id == budget_id).first()
    if not budget:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Budget not found.")
    _require_workspace_access(db, budget.workspace_id, current_user_id, require_write=True)

    new_thresh = Decimal(data.threshold_percent if data.threshold_percent is not None else budget.threshold_percent)
    new_crit = Decimal(data.critical_threshold_percent if data.critical_threshold_percent is not None else budget.critical_threshold_percent)
    if new_crit < new_thresh:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="critical_threshold_percent must be >= threshold_percent.",
        )

    if data.budget_name is not None:
        budget.budget_name = data.budget_name.strip()
    if data.amount is not None:
        budget.amount = data.amount
    if data.currency is not None:
        budget.currency = data.currency
    budget.threshold_percent = new_thresh
    budget.critical_threshold_percent = new_crit
    if data.enabled is not None:
        budget.enabled = data.enabled

    db.commit()
    db.refresh(budget)

    if budget.cloud_account_id:
        cache_manager.invalidate_account_cache(budget.workspace_id, budget.cloud_account_id)
    else:
        cache_manager.invalidate_workspace_finops_cache(budget.workspace_id)

    return BudgetService.evaluate_budget(db, budget)


def delete_budget(
    db: Session,
    current_user_id: int,
    budget_id: uuid.UUID,
) -> None:
    budget = db.query(Budget).filter(Budget.id == budget_id).first()
    if not budget:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Budget not found.")
    _require_workspace_access(db, budget.workspace_id, current_user_id, require_write=True)

    ws_id = budget.workspace_id
    acct_id = budget.cloud_account_id
    db.delete(budget)
    db.commit()

    if acct_id:
        cache_manager.invalidate_account_cache(ws_id, acct_id)
    else:
        cache_manager.invalidate_workspace_finops_cache(ws_id)
