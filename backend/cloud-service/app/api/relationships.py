"""
CloudPilot — Resource Relationship Query REST Endpoints (Phase 3C.1).

Provides authenticated, tenant-isolated read-only endpoints to query
connected AWS infrastructure relationships across workspaces, cloud accounts,
and individual resources.
"""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.schemas.cloud_resource import (
    CloudResourceRelationshipListResponse,
    ResourceConnectionsResponse,
)
from app.services.relationship_service import (
    list_account_relationships,
    list_resource_connections,
    list_resource_relationships,
    list_workspace_relationships,
)

router = APIRouter()


@router.get(
    "/relationships",
    response_model=CloudResourceRelationshipListResponse,
    status_code=status.HTTP_200_OK,
    summary="List infrastructure resource relationships visible to a workspace",
)
def get_workspace_relationships(
    workspace_id: uuid.UUID = Query(..., description="Workspace UUID to query relationships for"),
    cloud_account_id: Optional[uuid.UUID] = Query(default=None, description="Optional CloudAccount UUID filter"),
    relationship_type: Optional[str] = Query(default=None, description="Filter by relationship_type (in_subnet, belongs_to_vpc, uses_security_group)"),
    source_resource_id: Optional[uuid.UUID] = Query(default=None, description="Filter by source resource UUID"),
    target_resource_id: Optional[uuid.UUID] = Query(default=None, description="Filter by target resource UUID"),
    source_type: Optional[str] = Query(default=None, description="Filter by source resource_type"),
    target_type: Optional[str] = Query(default=None, description="Filter by target resource_type"),
    page: int = Query(default=1, ge=1, description="Page number"),
    limit: int = Query(default=20, ge=1, le=100, description="Items per page"),
    bypass_cache: bool = Query(default=False, description="Bypass Redis cache"),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items, total = list_workspace_relationships(
        db=db,
        current_user_id=current_user.id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        relationship_type=relationship_type,
        source_resource_id=source_resource_id,
        target_resource_id=target_resource_id,
        source_type=source_type,
        target_type=target_type,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )
    return CloudResourceRelationshipListResponse(items=items, total=total, page=page, limit=limit)


@router.get(
    "/accounts/{account_id}/relationships",
    response_model=CloudResourceRelationshipListResponse,
    status_code=status.HTTP_200_OK,
    summary="List infrastructure resource relationships for a cloud account",
)
def get_account_relationships(
    account_id: uuid.UUID,
    relationship_type: Optional[str] = Query(default=None, description="Filter by relationship_type"),
    source_resource_id: Optional[uuid.UUID] = Query(default=None, description="Filter by source resource UUID"),
    target_resource_id: Optional[uuid.UUID] = Query(default=None, description="Filter by target resource UUID"),
    source_type: Optional[str] = Query(default=None, description="Filter by source resource_type"),
    target_type: Optional[str] = Query(default=None, description="Filter by target resource_type"),
    page: int = Query(default=1, ge=1, description="Page number"),
    limit: int = Query(default=20, ge=1, le=100, description="Items per page"),
    bypass_cache: bool = Query(default=False, description="Bypass Redis cache"),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items, total = list_account_relationships(
        db=db,
        current_user_id=current_user.id,
        account_id=account_id,
        relationship_type=relationship_type,
        source_resource_id=source_resource_id,
        target_resource_id=target_resource_id,
        source_type=source_type,
        target_type=target_type,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )
    return CloudResourceRelationshipListResponse(items=items, total=total, page=page, limit=limit)


@router.get(
    "/resources/{resource_id}/relationships",
    response_model=CloudResourceRelationshipListResponse,
    status_code=status.HTTP_200_OK,
    summary="Get incoming and outgoing relationships for a specific resource",
)
def get_resource_relationships(
    resource_id: uuid.UUID,
    direction: str = Query(default="all", description="Filter direction: 'all', 'outgoing', or 'incoming'"),
    relationship_type: Optional[str] = Query(default=None, description="Filter by relationship_type"),
    page: int = Query(default=1, ge=1, description="Page number"),
    limit: int = Query(default=20, ge=1, le=100, description="Items per page"),
    bypass_cache: bool = Query(default=False, description="Bypass Redis cache"),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items, total = list_resource_relationships(
        db=db,
        current_user_id=current_user.id,
        resource_id=resource_id,
        direction=direction,
        relationship_type=relationship_type,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )
    return CloudResourceRelationshipListResponse(items=items, total=total, page=page, limit=limit)


@router.get(
    "/resources/{resource_id}/connections",
    response_model=ResourceConnectionsResponse,
    status_code=status.HTTP_200_OK,
    summary="Get resources directly connected to a specific resource",
)
def get_resource_connections(
    resource_id: uuid.UUID,
    direction: str = Query(default="all", description="Filter direction: 'all', 'outgoing', or 'incoming'"),
    relationship_type: Optional[str] = Query(default=None, description="Filter by relationship_type"),
    page: int = Query(default=1, ge=1, description="Page number"),
    limit: int = Query(default=20, ge=1, le=100, description="Items per page"),
    bypass_cache: bool = Query(default=False, description="Bypass Redis cache"),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items, total = list_resource_connections(
        db=db,
        current_user_id=current_user.id,
        resource_id=resource_id,
        direction=direction,
        relationship_type=relationship_type,
        page=page,
        limit=limit,
        bypass_cache=bypass_cache,
    )
    return ResourceConnectionsResponse(
        resource_id=resource_id,
        items=items,
        total=total,
        page=page,
        limit=limit,
    )
