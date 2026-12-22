"""
CloudPilot — Cloud Security Posture REST API Router (Phase 3C.3).

Exposes authenticated, RBAC-enforced, tenant-isolated endpoints for:
- Security rule catalog & IAM permission requirements
- Workspace, account, and resource-level security posture findings
- Workspace & account security posture summaries and severity/category breakdowns
- On-demand deterministic re-assessment (Owner/Admin only, zero AWS mutation)
"""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.cloud_resource import InsightStatus
from app.schemas.cloud_resource import (
    AccountSecuritySummaryResponse,
    SecurityAssessmentRunResponse,
    SecurityFindingListResponse,
    SecurityFindingResponse,
    SecurityRuleCatalogResponse,
    WorkspaceSecuritySummaryResponse,
)
from app.services.security_service import (
    get_account_security_summary,
    get_security_finding_detail,
    get_security_rule_catalog,
    get_workspace_security_summary,
    list_account_security_findings,
    list_resource_security_findings,
    list_workspace_security_findings,
    trigger_account_security_analysis,
)

router = APIRouter()


@router.get(
    "/security/rules",
    response_model=SecurityRuleCatalogResponse,
    status_code=status.HTTP_200_OK,
    summary="List deterministic security posture rules and required AWS permissions",
)
def get_rules_catalog(
    current_user=Depends(get_current_user),
):
    return get_security_rule_catalog()


@router.get(
    "/security/findings",
    response_model=SecurityFindingListResponse,
    status_code=status.HTTP_200_OK,
    summary="List security posture findings across a workspace",
)
def get_workspace_findings(
    workspace_id: uuid.UUID = Query(..., description="Workspace UUID"),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None),
    resource_id: Optional[uuid.UUID] = Query(default=None),
    rule_id: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    classification: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=InsightStatus.ACTIVE.value, alias="status"),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return list_workspace_security_findings(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        resource_id=resource_id,
        rule_id=rule_id,
        category=category,
        severity=severity,
        classification=classification,
        status_filter=status_filter,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/security/findings/{finding_id}",
    response_model=SecurityFindingResponse,
    status_code=status.HTTP_200_OK,
    summary="Get security posture finding detail",
)
def get_finding_by_id(
    finding_id: uuid.UUID,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_security_finding_detail(db=db, current_user_id=current_user.id, finding_id=finding_id)


@router.get(
    "/security/summary",
    response_model=WorkspaceSecuritySummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Get workspace-level security posture summary",
)
def get_workspace_posture_summary(
    workspace_id: uuid.UUID = Query(..., description="Workspace UUID"),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_workspace_security_summary(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/accounts/{account_id}/security/summary",
    response_model=AccountSecuritySummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Get account-level security posture summary",
)
def get_account_posture_summary(
    account_id: uuid.UUID,
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_account_security_summary(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        bypass_cache=bypass_cache,
    )


@router.get(
    "/accounts/{account_id}/security/findings",
    response_model=SecurityFindingListResponse,
    status_code=status.HTTP_200_OK,
    summary="List security posture findings for a cloud account",
)
def get_account_findings(
    account_id: uuid.UUID,
    rule_id: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    classification: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=InsightStatus.ACTIVE.value, alias="status"),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return list_account_security_findings(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        rule_id=rule_id,
        category=category,
        severity=severity,
        classification=classification,
        status_filter=status_filter,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )


@router.post(
    "/accounts/{account_id}/security/analyze",
    response_model=SecurityAssessmentRunResponse,
    status_code=status.HTTP_200_OK,
    summary="Trigger deterministic security posture re-assessment for a cloud account (Owner/Admin)",
)
def analyze_account_security(
    account_id: uuid.UUID,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return trigger_account_security_analysis(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
    )


@router.get(
    "/resources/{resource_id}/security/findings",
    response_model=SecurityFindingListResponse,
    status_code=status.HTTP_200_OK,
    summary="List security posture findings for an individual resource",
)
def get_resource_findings(
    resource_id: uuid.UUID,
    rule_id: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    classification: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=InsightStatus.ACTIVE.value, alias="status"),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    bypass_cache: bool = Query(default=False),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return list_resource_security_findings(
        db=db,
        current_user_id=current_user.id,
        resource_id=resource_id,
        rule_id=rule_id,
        category=category,
        severity=severity,
        classification=classification,
        status_filter=status_filter,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )
