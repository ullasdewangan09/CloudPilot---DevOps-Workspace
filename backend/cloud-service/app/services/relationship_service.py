"""
CloudPilot — Resource Relationship Query & Caching Service (Phase 3C.1).

Responsibilities:
1. Authenticated, RBAC-enforced read-only queries for workspace, account, and resource relationships.
2. N+1 query prevention using eager joinedload and aliased source/target joins.
3. Strict tenant and cloud account isolation enforced before any cache lookup.
4. Redis caching with deterministic query hashing, generation-counter race protection,
   and automatic fallback to PostgreSQL when Redis is unavailable.
"""

import uuid
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy import or_
from sqlalchemy.orm import Session, aliased, joinedload

from app.core.cache import cache_manager
from app.core.config import CACHE_TTL_LIST
from app.core.logging import get_logger
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import CloudResource, CloudResourceRelationship
from app.schemas.cloud_resource import (
    CloudResourceRelationshipResponse,
    ConnectedResourceNodeSchema,
    ResourceConnectionItem,
)
from app.services.cloud_account_service import _require_workspace_access, get_cloud_account

logger = get_logger("cloudpilot.relationship_service")

VALID_DIRECTIONS = {"all", "outgoing", "incoming"}


def _normalize_str(val: Optional[str]) -> Optional[str]:
    if val is None:
        return None
    cleaned = val.lower().strip()
    return cleaned if cleaned else None


def _execute_relationship_query(
    db: Session,
    workspace_id: uuid.UUID,
    account_id: Optional[uuid.UUID] = None,
    relationship_type: Optional[str] = None,
    source_resource_id: Optional[uuid.UUID] = None,
    target_resource_id: Optional[uuid.UUID] = None,
    source_type: Optional[str] = None,
    target_type: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
) -> Tuple[List[CloudResourceRelationship], int]:
    """
    Shared database-side filtered & paginated relationship query.
    Excludes relationships belonging to inactive cloud accounts or soft-deleted resources.
    Uses aliased joins for type filtering and joinedload to eliminate N+1 queries.
    """
    src_alias = aliased(CloudResource)
    tgt_alias = aliased(CloudResource)

    query = (
        db.query(CloudResourceRelationship)
        .join(CloudAccount, CloudResourceRelationship.cloud_account_id == CloudAccount.id)
        .join(src_alias, CloudResourceRelationship.source_resource_id == src_alias.id)
        .join(tgt_alias, CloudResourceRelationship.target_resource_id == tgt_alias.id)
        .options(
            joinedload(CloudResourceRelationship.source_resource),
            joinedload(CloudResourceRelationship.target_resource),
        )
        .filter(
            CloudResourceRelationship.workspace_id == workspace_id,
            CloudAccount.is_active == True,
            src_alias.is_deleted == False,
            tgt_alias.is_deleted == False,
        )
    )

    if account_id is not None:
        query = query.filter(CloudResourceRelationship.cloud_account_id == account_id)

    if relationship_type:
        query = query.filter(CloudResourceRelationship.relationship_type == relationship_type)

    if source_resource_id is not None:
        query = query.filter(CloudResourceRelationship.source_resource_id == source_resource_id)

    if target_resource_id is not None:
        query = query.filter(CloudResourceRelationship.target_resource_id == target_resource_id)

    if source_type:
        query = query.filter(src_alias.resource_type == source_type)

    if target_type:
        query = query.filter(tgt_alias.resource_type == target_type)

    total = query.count()
    offset = (page - 1) * limit
    items = (
        query.order_by(
            CloudResourceRelationship.created_at.desc(),
            CloudResourceRelationship.id.asc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )
    return items, total


def _get_authorized_active_resource(
    db: Session,
    current_user_id: int,
    resource_id: uuid.UUID,
) -> CloudResource:
    """
    Loads an active CloudResource belonging to an active CloudAccount and verifies
    the caller holds at least read membership in its workspace.
    """
    resource = (
        db.query(CloudResource)
        .join(CloudAccount, CloudResource.cloud_account_id == CloudAccount.id)
        .filter(
            CloudResource.id == resource_id,
            CloudResource.is_deleted == False,
            CloudAccount.is_active == True,
        )
        .first()
    )
    if not resource:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )

    _require_workspace_access(db, resource.workspace_id, current_user_id, require_write=False)
    return resource


def list_workspace_relationships(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    relationship_type: Optional[str] = None,
    source_resource_id: Optional[uuid.UUID] = None,
    target_resource_id: Optional[uuid.UUID] = None,
    source_type: Optional[str] = None,
    target_type: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> Tuple[List[Any], int]:
    """
    Paginated, filtered list of infrastructure relationships within a workspace.
    Enforces workspace read RBAC before cache lookup.
    """
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)

    if cloud_account_id is not None:
        account = get_cloud_account(db, current_user_id, cloud_account_id)
        if account.workspace_id != workspace_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Cloud account not found in the specified workspace",
            )

    norm_rel_type = _normalize_str(relationship_type)
    norm_src_type = _normalize_str(source_type)
    norm_tgt_type = _normalize_str(target_type)

    cache_params = {
        "cloud_account_id": cloud_account_id,
        "relationship_type": norm_rel_type,
        "source_resource_id": source_resource_id,
        "target_resource_id": target_resource_id,
        "source_type": norm_src_type,
        "target_type": norm_tgt_type,
        "page": page,
        "limit": limit,
    }

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_workspace_relationships_key(
        workspace_id=workspace_id,
        params=cache_params,
        ws_generation=ws_gen,
    )

    if not bypass_cache:
        cached_data = cache_manager.get(cache_key)
        if cached_data and isinstance(cached_data, dict) and "items" in cached_data and "total" in cached_data:
            try:
                cached_items = [
                    CloudResourceRelationshipResponse.model_validate(item)
                    for item in cached_data["items"]
                ]
                return cached_items, int(cached_data["total"])
            except Exception as exc:
                logger.warning(f"Malformed workspace relationship cache for key '{cache_key}': {exc}")

    items, total = _execute_relationship_query(
        db=db,
        workspace_id=workspace_id,
        account_id=cloud_account_id,
        relationship_type=norm_rel_type,
        source_resource_id=source_resource_id,
        target_resource_id=target_resource_id,
        source_type=norm_src_type,
        target_type=norm_tgt_type,
        page=page,
        limit=limit,
    )

    current_ws_gen = cache_manager.get_workspace_generation(workspace_id)
    if current_ws_gen == ws_gen:
        try:
            serialized = [
                CloudResourceRelationshipResponse.model_validate(item).model_dump()
                for item in items
            ]
            cache_manager.set(cache_key, {"items": serialized, "total": total}, ttl=CACHE_TTL_LIST)
        except Exception as exc:
            logger.warning(f"Failed to cache workspace relationships for key '{cache_key}': {exc}")

    return items, total


def list_account_relationships(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    relationship_type: Optional[str] = None,
    source_resource_id: Optional[uuid.UUID] = None,
    target_resource_id: Optional[uuid.UUID] = None,
    source_type: Optional[str] = None,
    target_type: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> Tuple[List[Any], int]:
    """
    Paginated, filtered list of infrastructure relationships for a specific cloud account.
    Enforces account existence and workspace RBAC before cache lookup.
    """
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=False)

    norm_rel_type = _normalize_str(relationship_type)
    norm_src_type = _normalize_str(source_type)
    norm_tgt_type = _normalize_str(target_type)

    cache_params = {
        "relationship_type": norm_rel_type,
        "source_resource_id": source_resource_id,
        "target_resource_id": target_resource_id,
        "source_type": norm_src_type,
        "target_type": norm_tgt_type,
        "page": page,
        "limit": limit,
    }

    gen = cache_manager.get_generation(account.workspace_id, account.id)
    cache_key = cache_manager.build_account_relationships_key(
        workspace_id=account.workspace_id,
        account_id=account.id,
        params=cache_params,
        generation=gen,
    )

    if not bypass_cache:
        cached_data = cache_manager.get(cache_key)
        if cached_data and isinstance(cached_data, dict) and "items" in cached_data and "total" in cached_data:
            try:
                cached_items = [
                    CloudResourceRelationshipResponse.model_validate(item)
                    for item in cached_data["items"]
                ]
                return cached_items, int(cached_data["total"])
            except Exception as exc:
                logger.warning(f"Malformed account relationship cache for key '{cache_key}': {exc}")

    items, total = _execute_relationship_query(
        db=db,
        workspace_id=account.workspace_id,
        account_id=account.id,
        relationship_type=norm_rel_type,
        source_resource_id=source_resource_id,
        target_resource_id=target_resource_id,
        source_type=norm_src_type,
        target_type=norm_tgt_type,
        page=page,
        limit=limit,
    )

    current_gen = cache_manager.get_generation(account.workspace_id, account.id)
    if current_gen == gen:
        try:
            serialized = [
                CloudResourceRelationshipResponse.model_validate(item).model_dump()
                for item in items
            ]
            cache_manager.set(cache_key, {"items": serialized, "total": total}, ttl=CACHE_TTL_LIST)
        except Exception as exc:
            logger.warning(f"Failed to cache account relationships for key '{cache_key}': {exc}")

    return items, total


def _query_resource_scoped_relationships(
    db: Session,
    resource: CloudResource,
    direction: str,
    relationship_type: Optional[str],
    page: int,
    limit: int,
) -> Tuple[List[CloudResourceRelationship], int]:
    src_alias = aliased(CloudResource)
    tgt_alias = aliased(CloudResource)

    query = (
        db.query(CloudResourceRelationship)
        .join(src_alias, CloudResourceRelationship.source_resource_id == src_alias.id)
        .join(tgt_alias, CloudResourceRelationship.target_resource_id == tgt_alias.id)
        .options(
            joinedload(CloudResourceRelationship.source_resource),
            joinedload(CloudResourceRelationship.target_resource),
        )
        .filter(
            CloudResourceRelationship.cloud_account_id == resource.cloud_account_id,
            CloudResourceRelationship.workspace_id == resource.workspace_id,
            src_alias.is_deleted == False,
            tgt_alias.is_deleted == False,
        )
    )

    if direction == "outgoing":
        query = query.filter(CloudResourceRelationship.source_resource_id == resource.id)
    elif direction == "incoming":
        query = query.filter(CloudResourceRelationship.target_resource_id == resource.id)
    else:
        query = query.filter(
            or_(
                CloudResourceRelationship.source_resource_id == resource.id,
                CloudResourceRelationship.target_resource_id == resource.id,
            )
        )

    if relationship_type:
        query = query.filter(CloudResourceRelationship.relationship_type == relationship_type)

    total = query.count()
    offset = (page - 1) * limit
    items = (
        query.order_by(
            CloudResourceRelationship.created_at.desc(),
            CloudResourceRelationship.id.asc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )
    return items, total


def list_resource_relationships(
    db: Session,
    current_user_id: int,
    resource_id: uuid.UUID,
    direction: str = "all",
    relationship_type: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> Tuple[List[Any], int]:
    """
    Retrieves incoming and/or outgoing relationships for a single resource.
    Validates direction and verifies tenant RBAC before cache lookup.
    """
    norm_dir = (direction or "all").lower().strip()
    if norm_dir not in VALID_DIRECTIONS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid direction '{direction}'. Must be one of: all, outgoing, incoming",
        )

    resource = _get_authorized_active_resource(db, current_user_id, resource_id)
    norm_rel_type = _normalize_str(relationship_type)

    cache_params = {
        "direction": norm_dir,
        "relationship_type": norm_rel_type,
        "page": page,
        "limit": limit,
    }
    gen = cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id)
    cache_key = cache_manager.build_resource_relationships_key(
        workspace_id=resource.workspace_id,
        account_id=resource.cloud_account_id,
        resource_id=resource.id,
        params=cache_params,
        generation=gen,
    )

    if not bypass_cache:
        cached_data = cache_manager.get(cache_key)
        if cached_data and isinstance(cached_data, dict) and "items" in cached_data and "total" in cached_data:
            try:
                cached_items = [
                    CloudResourceRelationshipResponse.model_validate(item)
                    for item in cached_data["items"]
                ]
                return cached_items, int(cached_data["total"])
            except Exception as exc:
                logger.warning(f"Malformed resource relationship cache for key '{cache_key}': {exc}")

    items, total = _query_resource_scoped_relationships(
        db=db,
        resource=resource,
        direction=norm_dir,
        relationship_type=norm_rel_type,
        page=page,
        limit=limit,
    )

    current_gen = cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id)
    if current_gen == gen:
        try:
            serialized = [
                CloudResourceRelationshipResponse.model_validate(item).model_dump()
                for item in items
            ]
            cache_manager.set(cache_key, {"items": serialized, "total": total}, ttl=CACHE_TTL_LIST)
        except Exception as exc:
            logger.warning(f"Failed to cache resource relationships for key '{cache_key}': {exc}")

    return items, total


def list_resource_connections(
    db: Session,
    current_user_id: int,
    resource_id: uuid.UUID,
    direction: str = "all",
    relationship_type: Optional[str] = None,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> Tuple[List[ResourceConnectionItem], int]:
    """
    Retrieves resources directly connected to a given resource along with edge direction and type.
    Validates direction and verifies tenant RBAC before cache lookup.
    """
    norm_dir = (direction or "all").lower().strip()
    if norm_dir not in VALID_DIRECTIONS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid direction '{direction}'. Must be one of: all, outgoing, incoming",
        )

    resource = _get_authorized_active_resource(db, current_user_id, resource_id)
    norm_rel_type = _normalize_str(relationship_type)

    cache_params = {
        "direction": norm_dir,
        "relationship_type": norm_rel_type,
        "page": page,
        "limit": limit,
    }
    gen = cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id)
    cache_key = cache_manager.build_resource_connections_key(
        workspace_id=resource.workspace_id,
        account_id=resource.cloud_account_id,
        resource_id=resource.id,
        params=cache_params,
        generation=gen,
    )

    if not bypass_cache:
        cached_data = cache_manager.get(cache_key)
        if cached_data and isinstance(cached_data, dict) and "items" in cached_data and "total" in cached_data:
            try:
                cached_items = [
                    ResourceConnectionItem.model_validate(item)
                    for item in cached_data["items"]
                ]
                return cached_items, int(cached_data["total"])
            except Exception as exc:
                logger.warning(f"Malformed resource connections cache for key '{cache_key}': {exc}")

    rel_rows, total = _query_resource_scoped_relationships(
        db=db,
        resource=resource,
        direction=norm_dir,
        relationship_type=norm_rel_type,
        page=page,
        limit=limit,
    )

    connection_items: List[ResourceConnectionItem] = []
    for rel in rel_rows:
        if rel.source_resource_id == resource.id:
            edge_dir = "outgoing"
            peer = rel.target_resource
        else:
            edge_dir = "incoming"
            peer = rel.source_resource

        connection_items.append(
            ResourceConnectionItem(
                direction=edge_dir,
                relationship_id=rel.id,
                relationship_type=rel.relationship_type,
                resource=ConnectedResourceNodeSchema.model_validate(peer),
                created_at=rel.created_at,
                updated_at=rel.updated_at,
            )
        )

    current_gen = cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id)
    if current_gen == gen:
        try:
            serialized = [item.model_dump() for item in connection_items]
            cache_manager.set(cache_key, {"items": serialized, "total": total}, ttl=CACHE_TTL_LIST)
        except Exception as exc:
            logger.warning(f"Failed to cache resource connections for key '{cache_key}': {exc}")

    return connection_items, total
