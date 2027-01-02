"""
CloudPilot — Cloud Cost Intelligence & FinOps REST API Router (Phase 3C.4).

Exposes authenticated, RBAC-enforced, tenant-isolated endpoints for:
- Historical cost summaries, daily/monthly spending, service/region breakdowns, and trends
- Deterministic spending anomaly detection & advisory FinOps recommendations
- Internal CloudPilot budget CRUD & threshold evaluation
- Durable Cost Explorer ingestion job triggering & status tracking
"""

import uuid
from datetime import date
from typing import Optional

from fastapi import APIRouter, Body, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.cloud_resource import CostGranularity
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
from app.services.finops_service import (
    create_budget,
    delete_budget,
    get_budget_detail,
    get_cost_sync_job,
    get_costs_anomalies,
    get_costs_daily,
    get_costs_monthly,
    get_costs_recommendations,
    get_costs_services,
    get_costs_summary,
    get_costs_trends,
    list_budgets,
    list_cost_sync_jobs,
    trigger_account_cost_sync,
    update_budget,
)

router = APIRouter()


# ── Cost Analytics Endpoints ─────────────────────────────────────────────────

@router.get(
    "/costs/summary",
    response_model=CostSummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Get cloud cost summary across a workspace or cloud account",
)
def read_costs_summary(
    workspace_id: uuid.UUID = Query(...),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    start_date: Optional[date] = Query(default=None),
    end_date: Optional[date] = Query(default=None),
    currency: Optional[str] = Query(default=None),
    granularity: str = Query(default=CostGranularity.DAILY.value),
    include_inactive: bool = Query(default=False, description="Include historical costs from deactivated accounts"),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_costs_summary(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        start_date=start_date,
        end_date=end_date,
        currency=currency,
        granularity=granularity,
        include_inactive=include_inactive,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/costs/daily",
    response_model=DailyCostListResponse,
    status_code=status.HTTP_200_OK,
    summary="Get daily cloud spending series",
)
def read_costs_daily(
    workspace_id: uuid.UUID = Query(...),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    start_date: Optional[date] = Query(default=None),
    end_date: Optional[date] = Query(default=None),
    service: Optional[str] = Query(default=None),
    currency: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=50, ge=1, le=366),
    include_inactive: bool = Query(default=False),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_costs_daily(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        start_date=start_date,
        end_date=end_date,
        service=service,
        currency=currency,
        page=page,
        limit=limit,
        include_inactive=include_inactive,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/costs/monthly",
    response_model=MonthlyCostListResponse,
    status_code=status.HTTP_200_OK,
    summary="Get monthly cloud spending series",
)
def read_costs_monthly(
    workspace_id: uuid.UUID = Query(...),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    start_date: Optional[date] = Query(default=None),
    end_date: Optional[date] = Query(default=None),
    service: Optional[str] = Query(default=None),
    currency: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=24, ge=1, le=100),
    include_inactive: bool = Query(default=False),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_costs_monthly(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        start_date=start_date,
        end_date=end_date,
        service=service,
        currency=currency,
        page=page,
        limit=limit,
        include_inactive=include_inactive,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/costs/services",
    response_model=ServiceCostListResponse,
    status_code=status.HTTP_200_OK,
    summary="Get spending breakdown grouped by AWS service",
)
def read_costs_services(
    workspace_id: uuid.UUID = Query(...),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    start_date: Optional[date] = Query(default=None),
    end_date: Optional[date] = Query(default=None),
    currency: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    include_inactive: bool = Query(default=False),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_costs_services(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        start_date=start_date,
        end_date=end_date,
        currency=currency,
        page=page,
        limit=limit,
        include_inactive=include_inactive,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/costs/trends",
    response_model=CostTrendsResponse,
    status_code=status.HTTP_200_OK,
    summary="Get period-over-period cost comparison and daily trend series",
)
def read_costs_trends(
    workspace_id: uuid.UUID = Query(...),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    start_date: Optional[date] = Query(default=None),
    end_date: Optional[date] = Query(default=None),
    currency: Optional[str] = Query(default=None),
    include_inactive: bool = Query(default=False),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_costs_trends(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        start_date=start_date,
        end_date=end_date,
        currency=currency,
        include_inactive=include_inactive,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/costs/anomalies",
    response_model=CostAnomalyListResponse,
    status_code=status.HTTP_200_OK,
    summary="Detect deterministic daily spending anomalies",
)
def read_costs_anomalies(
    workspace_id: uuid.UUID = Query(...),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    start_date: Optional[date] = Query(default=None),
    end_date: Optional[date] = Query(default=None),
    service: Optional[str] = Query(default=None),
    currency: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    include_inactive: bool = Query(default=False),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_costs_anomalies(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        start_date=start_date,
        end_date=end_date,
        service=service,
        currency=currency,
        page=page,
        limit=limit,
        include_inactive=include_inactive,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/costs/recommendations",
    response_model=FinOpsRecommendationListResponse,
    status_code=status.HTTP_200_OK,
    summary="Get advisory FinOps optimization recommendations",
)
def read_costs_recommendations(
    workspace_id: uuid.UUID = Query(...),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    start_date: Optional[date] = Query(default=None),
    end_date: Optional[date] = Query(default=None),
    currency: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    include_inactive: bool = Query(default=False),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_costs_recommendations(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        start_date=start_date,
        end_date=end_date,
        currency=currency,
        page=page,
        limit=limit,
        include_inactive=include_inactive,
        bypass_cache=bypass_cache,
    )


# ── Budget Management Endpoints ──────────────────────────────────────────────

@router.get(
    "/budgets",
    response_model=BudgetListResponse,
    status_code=status.HTTP_200_OK,
    summary="List and evaluate CloudPilot budgets in a workspace",
)
def read_budgets(
    workspace_id: uuid.UUID = Query(...),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    enabled: Optional[bool] = Query(default=None),
    as_of_date: Optional[date] = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return list_budgets(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        enabled=enabled,
        as_of_date=as_of_date,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )


@router.post(
    "/budgets",
    response_model=BudgetEvaluationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a CloudPilot monthly budget (Owner/Admin)",
)
def create_workspace_budget(
    data: BudgetCreate,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return create_budget(db=db, current_user_id=current_user.id, data=data)


@router.get(
    "/budgets/{budget_id}",
    response_model=BudgetEvaluationResponse,
    status_code=status.HTTP_200_OK,
    summary="Get budget detail and threshold evaluation",
)
def read_budget_detail(
    budget_id: uuid.UUID,
    as_of_date: Optional[date] = Query(default=None),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_budget_detail(
        db=db,
        current_user_id=current_user.id,
        budget_id=budget_id,
        as_of_date=as_of_date,
    )


@router.patch(
    "/budgets/{budget_id}",
    response_model=BudgetEvaluationResponse,
    status_code=status.HTTP_200_OK,
    summary="Update a CloudPilot budget (Owner/Admin)",
)
def update_workspace_budget(
    budget_id: uuid.UUID,
    data: BudgetUpdate,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return update_budget(db=db, current_user_id=current_user.id, budget_id=budget_id, data=data)


@router.delete(
    "/budgets/{budget_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a CloudPilot budget (Owner/Admin)",
)
def delete_workspace_budget(
    budget_id: uuid.UUID,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    delete_budget(db=db, current_user_id=current_user.id, budget_id=budget_id)
    return None


# ── Cost Ingestion Trigger & Job Tracking Endpoints ──────────────────────────

@router.post(
    "/accounts/{account_id}/costs/sync",
    response_model=CostSyncTriggerResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Enqueue durable AWS Cost Explorer ingestion job (Owner/Admin)",
)
def enqueue_account_cost_sync(
    account_id: uuid.UUID,
    req: Optional[CostSyncRequest] = Body(default=None),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return trigger_account_cost_sync(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        req=req,
    )


@router.get(
    "/accounts/{account_id}/costs/sync/jobs",
    response_model=CostSyncJobListResponse,
    status_code=status.HTTP_200_OK,
    summary="List cost ingestion jobs for a cloud account",
)
def read_cost_sync_jobs(
    account_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return list_cost_sync_jobs(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        page=page,
        limit=limit,
    )


@router.get(
    "/accounts/{account_id}/costs/sync/jobs/{job_id}",
    response_model=CostSyncJobResponse,
    status_code=status.HTTP_200_OK,
    summary="Get a specific cost ingestion job status",
)
def read_cost_sync_job_detail(
    account_id: uuid.UUID,
    job_id: uuid.UUID,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_cost_sync_job(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        job_id=job_id,
    )
