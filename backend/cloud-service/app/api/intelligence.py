"""
CloudPilot — Infrastructure Intelligence REST API Router (Phase 3C.2).

Exposes authenticated, RBAC-enforced, tenant-isolated endpoints for:
- Workspace, account, and resource-level infrastructure insights
- Bounded graph topology traversal and account/workspace topology summaries
- Orphan resource diagnostics
- Connectivity association diagnostics
- Security group exposure analysis
- Bounded blast-radius impact analysis
- Deterministic on-demand re-analysis (zero AWS API calls)
"""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.cloud_resource import InsightStatus
from app.schemas.cloud_resource import (
    AccountTopologySummaryResponse,
    BlastRadiusResponse,
    ConnectivityDiagnosticsResponse,
    ExposureAnalysisResponse,
    InfrastructureInsightListResponse,
    InfrastructureInsightResponse,
    IntelligenceAnalysisRunResponse,
    OrphanAnalysisResponse,
    ResourceTopologyResponse,
    WorkspaceTopologySummaryResponse,
)
from app.services.intelligence import DEFAULT_BLAST_RADIUS_DEPTH, DEFAULT_TOPOLOGY_DEPTH, MAX_TRAVERSAL_DEPTH
from app.services.intelligence_service import (
    get_account_connectivity_diagnostics,
    get_account_exposure_analysis,
    get_account_orphan_analysis,
    get_account_topology_summary,
    get_insight_detail,
    get_resource_blast_radius,
    get_resource_topology,
    get_workspace_topology_summary,
    list_account_insights,
    list_resource_insights,
    list_workspace_insights,
    run_account_intelligence_analysis,
)

router = APIRouter()


# ── Insight Endpoints ────────────────────────────────────────────────────────

@router.get(
    "/intelligence/insights",
    response_model=InfrastructureInsightListResponse,
    status_code=status.HTTP_200_OK,
    summary="List infrastructure intelligence insights across a workspace",
)
def get_workspace_insights(
    workspace_id: uuid.UUID = Query(..., description="Workspace UUID"),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    resource_id: Optional[uuid.UUID] = Query(default=None),
    category: Optional[str] = Query(default=None, description="orphan, connectivity, exposure, topology, blast_radius"),
    severity: Optional[str] = Query(default=None, description="critical, high, medium, low, informational"),
    status_filter: Optional[str] = Query(default=InsightStatus.ACTIVE.value, alias="status", description="active or resolved"),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items, total = list_workspace_insights(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        resource_id=resource_id,
        category=category,
        severity=severity,
        status_filter=status_filter,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )
    return InfrastructureInsightListResponse(items=items, total=total, page=page, limit=limit)


@router.get(
    "/intelligence/insights/{insight_id}",
    response_model=InfrastructureInsightResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve details of a specific infrastructure insight",
)
def get_insight_by_id(
    insight_id: uuid.UUID,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_insight_detail(db=db, current_user_id=current_user.id, insight_id=insight_id)


@router.get(
    "/accounts/{account_id}/insights",
    response_model=InfrastructureInsightListResponse,
    status_code=status.HTTP_200_OK,
    summary="List infrastructure intelligence insights for a cloud account",
)
def get_account_insights(
    account_id: uuid.UUID,
    resource_id: Optional[uuid.UUID] = Query(default=None),
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=InsightStatus.ACTIVE.value, alias="status"),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items, total = list_account_insights(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        resource_id=resource_id,
        category=category,
        severity=severity,
        status_filter=status_filter,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )
    return InfrastructureInsightListResponse(items=items, total=total, page=page, limit=limit)


@router.get(
    "/resources/{resource_id}/insights",
    response_model=InfrastructureInsightListResponse,
    status_code=status.HTTP_200_OK,
    summary="List infrastructure intelligence insights associated with a specific resource",
)
def get_resource_insights(
    resource_id: uuid.UUID,
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=InsightStatus.ACTIVE.value, alias="status"),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items, total = list_resource_insights(
        db=db,
        current_user_id=current_user.id,
        resource_id=resource_id,
        category=category,
        severity=severity,
        status_filter=status_filter,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )
    return InfrastructureInsightListResponse(items=items, total=total, page=page, limit=limit)


@router.post(
    "/accounts/{account_id}/intelligence/analyze",
    response_model=IntelligenceAnalysisRunResponse,
    status_code=status.HTTP_200_OK,
    summary="Trigger deterministic intelligence re-analysis on already-synced account inventory",
)
def trigger_account_intelligence_analysis(
    account_id: uuid.UUID,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return run_account_intelligence_analysis(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
    )


# ── Topology, Diagnostics, Exposure & Blast-Radius Endpoints ─────────────────

@router.get(
    "/intelligence/topology",
    response_model=WorkspaceTopologySummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Get workspace-level infrastructure topology summary",
)
def get_workspace_topology(
    workspace_id: uuid.UUID = Query(..., description="Workspace UUID"),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_workspace_topology_summary(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/accounts/{account_id}/topology",
    response_model=AccountTopologySummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Get cloud-account-level infrastructure topology summary",
)
def get_account_topology(
    account_id: uuid.UUID,
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_account_topology_summary(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/resources/{resource_id}/topology",
    response_model=ResourceTopologyResponse,
    status_code=status.HTTP_200_OK,
    summary="Get bounded multi-level topology traversal rooted at a specific resource",
)
def get_resource_topology_endpoint(
    resource_id: uuid.UUID,
    depth: int = Query(default=DEFAULT_TOPOLOGY_DEPTH, ge=1, le=MAX_TRAVERSAL_DEPTH),
    direction: str = Query(default="all", description="all, outgoing, or incoming"),
    relationship_type: Optional[str] = Query(default=None),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_resource_topology(
        db=db,
        current_user_id=current_user.id,
        resource_id=resource_id,
        depth=depth,
        direction=direction,
        relationship_type=relationship_type,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/accounts/{account_id}/orphans",
    response_model=OrphanAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Run orphan resource analysis for a cloud account",
)
def get_account_orphans(
    account_id: uuid.UUID,
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_account_orphan_analysis(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/accounts/{account_id}/connectivity",
    response_model=ConnectivityDiagnosticsResponse,
    status_code=status.HTTP_200_OK,
    summary="Get infrastructure connectivity association diagnostics for a cloud account",
)
def get_account_connectivity(
    account_id: uuid.UUID,
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_account_connectivity_diagnostics(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/accounts/{account_id}/exposure",
    response_model=ExposureAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Get security group ingress exposure analysis for a cloud account",
)
def get_account_exposure(
    account_id: uuid.UUID,
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_account_exposure_analysis(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/resources/{resource_id}/blast-radius",
    response_model=BlastRadiusResponse,
    status_code=status.HTTP_200_OK,
    summary="Evaluate bounded dependency blast radius for a specific resource",
)
def get_resource_blast_radius_endpoint(
    resource_id: uuid.UUID,
    max_depth: int = Query(default=DEFAULT_BLAST_RADIUS_DEPTH, ge=1, le=MAX_TRAVERSAL_DEPTH),
    relationship_type: Optional[str] = Query(default=None),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_resource_blast_radius(
        db=db,
        current_user_id=current_user.id,
        resource_id=resource_id,
        max_depth=max_depth,
        relationship_type=relationship_type,
        bypass_cache=bypass_cache,
    )
