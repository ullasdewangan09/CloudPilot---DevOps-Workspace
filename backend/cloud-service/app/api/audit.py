"""
CloudPilot — Infrastructure Drift Detection & Audit REST API Router (Phase 3C.5).

Exposes authenticated, RBAC-enforced, tenant-isolated endpoints for:
- Workspace & Cloud Account drift summaries
- Paginated & filtered infrastructure drift event listings and event details
- Resource-specific drift change history
- Audit execution run history and detail
- Owner/Admin durable manual audit job triggering (HTTP 202 Accepted)
"""

import uuid
from typing import Optional

from fastapi import APIRouter, Body, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.schemas.cloud_resource import (
    AuditRunListResponse,
    AuditRunResponse,
    AuditTriggerRequest,
    AuditTriggerResponse,
    DriftEventListResponse,
    DriftEventResponse,
    DriftSummaryResponse,
)
from app.services.audit_service import (
    get_account_drift_summary,
    get_audit_run_detail,
    get_drift_event_detail,
    get_resource_drift_history,
    get_workspace_drift_summary,
    list_audit_runs,
    list_drift_events,
    trigger_manual_audit,
)

router = APIRouter()


@router.get(
    "/audit/drift/summary",
    response_model=DriftSummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Get workspace-level infrastructure drift summary",
)
def read_workspace_drift_summary(
    workspace_id: uuid.UUID = Query(...),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_workspace_drift_summary(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/accounts/{account_id}/audit/drift/summary",
    response_model=DriftSummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Get account-level infrastructure drift summary",
)
def read_account_drift_summary(
    account_id: uuid.UUID,
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_account_drift_summary(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/audit/drift/events",
    response_model=DriftEventListResponse,
    status_code=status.HTTP_200_OK,
    summary="List infrastructure drift events with filtering and pagination",
)
def read_drift_events(
    workspace_id: uuid.UUID = Query(...),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    resource_type: Optional[str] = Query(default=None),
    region: Optional[str] = Query(default=None),
    change_type: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    audit_run_id: Optional[uuid.UUID] = Query(default=None),
    provider_resource_id: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return list_drift_events(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        resource_type=resource_type,
        region=region,
        change_type=change_type,
        severity=severity,
        audit_run_id=audit_run_id,
        provider_resource_id=provider_resource_id,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/audit/drift/events/{event_id}",
    response_model=DriftEventResponse,
    status_code=status.HTTP_200_OK,
    summary="Get detailed evidence for a single drift event",
)
def read_drift_event_detail(
    event_id: uuid.UUID,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_drift_event_detail(
        db=db,
        current_user_id=current_user.id,
        event_id=event_id,
    )


@router.get(
    "/resources/{resource_id}/audit/drift/history",
    response_model=DriftEventListResponse,
    status_code=status.HTTP_200_OK,
    summary="Get chronological drift history for a specific cloud resource",
)
def read_resource_drift_history(
    resource_id: uuid.UUID,
    change_type: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_resource_drift_history(
        db=db,
        current_user_id=current_user.id,
        resource_id=resource_id,
        change_type=change_type,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/accounts/{account_id}/audit/runs",
    response_model=AuditRunListResponse,
    status_code=status.HTTP_200_OK,
    summary="List infrastructure audit run history for a cloud account",
)
def read_audit_runs(
    account_id: uuid.UUID,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    trigger_source: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return list_audit_runs(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        status_filter=status_filter,
        trigger_source=trigger_source,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/accounts/{account_id}/audit/runs/{audit_run_id}",
    response_model=AuditRunResponse,
    status_code=status.HTTP_200_OK,
    summary="Get details for a specific infrastructure audit run",
)
def read_audit_run_detail(
    account_id: uuid.UUID,
    audit_run_id: uuid.UUID,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_audit_run_detail(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        audit_run_id=audit_run_id,
    )


@router.post(
    "/accounts/{account_id}/audit",
    response_model=AuditTriggerResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Queue a durable infrastructure drift audit job for a cloud account",
)
def post_manual_audit(
    account_id: uuid.UUID,
    payload: Optional[AuditTriggerRequest] = Body(default=None),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return trigger_manual_audit(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        payload=payload,
    )
