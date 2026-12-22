"""
CloudPilot — Infrastructure Intelligence Query, Analysis & Caching Service (Phase 3C.2).

Responsibilities:
1. Authenticated, RBAC-enforced access to persisted infrastructure insights and live
   bounded graph intelligence (Topology, Orphans, Connectivity, Exposure, Blast Radius).
2. Strict tenant and cloud account isolation validated BEFORE any Redis lookup.
3. Versioned cache-aside storage with generation-counter race protection and automatic
   PostgreSQL fallback when Redis is unavailable.
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, Type

from fastapi import HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.cache import cache_manager
from app.core.config import CACHE_TTL_LIST
from app.core.logging import get_logger
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    CloudInfrastructureInsight,
    CloudResource,
    InsightCategory,
    InsightSeverity,
    InsightStatus,
)
from app.schemas.cloud_resource import (
    AccountTopologySummaryResponse,
    BlastRadiusResponse,
    ConnectivityDiagnosticsResponse,
    ExposureAnalysisResponse,
    InfrastructureInsightResponse,
    IntelligenceAnalysisRunResponse,
    OrphanAnalysisResponse,
    ResourceTopologyResponse,
    WorkspaceTopologySummaryResponse,
)
from app.services.cloud_account_service import _require_workspace_access, get_cloud_account
from app.services.intelligence import (
    BlastRadiusAnalyzer,
    ConnectivityAnalyzer,
    DEFAULT_BLAST_RADIUS_DEPTH,
    DEFAULT_TOPOLOGY_DEPTH,
    ExposureAnalyzer,
    InfrastructureAnalyzer,
    MAX_TRAVERSAL_DEPTH,
    OrphanAnalyzer,
    TopologyAnalyzer,
    load_account_graph,
)
from app.services.relationship_service import VALID_DIRECTIONS, _get_authorized_active_resource

logger = get_logger("cloudpilot.intelligence_service")

VALID_SEVERITIES = {e.value for e in InsightSeverity}
VALID_CATEGORIES = {e.value for e in InsightCategory}
VALID_INSIGHT_STATUSES = {e.value for e in InsightStatus}


def _normalize_enum_filter(val: Optional[str], valid_set: set, field_name: str) -> Optional[str]:
    if val is None or not val.strip():
        return None
    norm = val.lower().strip()
    if norm not in valid_set:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid {field_name} '{val}'. Must be one of: {', '.join(sorted(valid_set))}",
        )
    return norm


def _cached_model_fetch(
    cache_key: str,
    model_cls: Type[BaseModel],
    get_gen_fn: Callable[[], int],
    initial_gen: int,
    compute_fn: Callable[[], BaseModel],
    bypass_cache: bool,
) -> Any:
    """Shared cache-aside helper preserving PostgreSQL authority and race protection."""
    if not bypass_cache:
        cached = cache_manager.get(cache_key)
        if isinstance(cached, dict):
            try:
                return model_cls.model_validate(cached)
            except Exception as exc:
                logger.warning(f"Malformed intelligence cache payload for '{cache_key}': {exc}")

    result = compute_fn()
    if get_gen_fn() == initial_gen:
        try:
            cache_manager.set(cache_key, result.model_dump(), ttl=CACHE_TTL_LIST)
        except Exception as exc:
            logger.warning(f"Failed to store intelligence cache '{cache_key}': {exc}")
    return result


# ── Insight Query Helpers ────────────────────────────────────────────────────

def _query_insights(
    db: Session,
    workspace_id: uuid.UUID,
    account_id: Optional[uuid.UUID] = None,
    resource_id: Optional[uuid.UUID] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    status_filter: Optional[str] = InsightStatus.ACTIVE.value,
    page: int = 1,
    limit: int = 20,
) -> Tuple[List[CloudInfrastructureInsight], int]:
    """Database-side filtered & paginated query for persisted infrastructure insights."""
    query = (
        db.query(CloudInfrastructureInsight)
        .join(CloudAccount, CloudInfrastructureInsight.cloud_account_id == CloudAccount.id)
        .outerjoin(CloudResource, CloudInfrastructureInsight.resource_id == CloudResource.id)
        .filter(
            CloudInfrastructureInsight.workspace_id == workspace_id,
            CloudAccount.is_active == True,
            (CloudInfrastructureInsight.resource_id.is_(None)) | (CloudResource.is_deleted == False),
        )
    )

    if account_id is not None:
        query = query.filter(CloudInfrastructureInsight.cloud_account_id == account_id)
    if resource_id is not None:
        query = query.filter(CloudInfrastructureInsight.resource_id == resource_id)
    if category:
        query = query.filter(CloudInfrastructureInsight.category == category)
    if severity:
        query = query.filter(CloudInfrastructureInsight.severity == severity)
    if status_filter:
        query = query.filter(CloudInfrastructureInsight.status == status_filter)

    total = query.count()
    offset = (page - 1) * limit
    items = (
        query.order_by(
            CloudInfrastructureInsight.last_detected_at.desc(),
            CloudInfrastructureInsight.id.asc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )
    return items, total


def list_workspace_insights(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    resource_id: Optional[uuid.UUID] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    status_filter: Optional[str] = InsightStatus.ACTIVE.value,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> Tuple[List[Any], int]:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)

    if cloud_account_id is not None:
        account = get_cloud_account(db, current_user_id, cloud_account_id)
        if account.workspace_id != workspace_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Cloud account not found in the specified workspace",
            )

    norm_cat = _normalize_enum_filter(category, VALID_CATEGORIES, "category")
    norm_sev = _normalize_enum_filter(severity, VALID_SEVERITIES, "severity")
    norm_status = _normalize_enum_filter(status_filter, VALID_INSIGHT_STATUSES, "status")

    params = {
        "cloud_account_id": cloud_account_id,
        "resource_id": resource_id,
        "category": norm_cat,
        "severity": norm_sev,
        "status": norm_status,
        "page": page,
        "limit": limit,
    }
    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_intelligence_workspace_key(
        workspace_id=workspace_id,
        subscope="insights",
        params=params,
        ws_generation=ws_gen,
    )

    if not bypass_cache:
        cached = cache_manager.get(cache_key)
        if isinstance(cached, dict) and "items" in cached and "total" in cached:
            try:
                return [
                    InfrastructureInsightResponse.model_validate(i) for i in cached["items"]
                ], int(cached["total"])
            except Exception as exc:
                logger.warning(f"Malformed workspace insights cache '{cache_key}': {exc}")

    items, total = _query_insights(
        db=db,
        workspace_id=workspace_id,
        account_id=cloud_account_id,
        resource_id=resource_id,
        category=norm_cat,
        severity=norm_sev,
        status_filter=norm_status,
        page=page,
        limit=limit,
    )

    if cache_manager.get_workspace_generation(workspace_id) == ws_gen:
        try:
            cache_manager.set(
                cache_key,
                {
                    "items": [InfrastructureInsightResponse.model_validate(i).model_dump() for i in items],
                    "total": total,
                },
                ttl=CACHE_TTL_LIST,
            )
        except Exception as exc:
            logger.warning(f"Failed to cache workspace insights '{cache_key}': {exc}")

    return items, total


def list_account_insights(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    resource_id: Optional[uuid.UUID] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    status_filter: Optional[str] = InsightStatus.ACTIVE.value,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> Tuple[List[Any], int]:
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=False)

    norm_cat = _normalize_enum_filter(category, VALID_CATEGORIES, "category")
    norm_sev = _normalize_enum_filter(severity, VALID_SEVERITIES, "severity")
    norm_status = _normalize_enum_filter(status_filter, VALID_INSIGHT_STATUSES, "status")

    params = {
        "resource_id": resource_id,
        "category": norm_cat,
        "severity": norm_sev,
        "status": norm_status,
        "page": page,
        "limit": limit,
    }
    gen = cache_manager.get_generation(account.workspace_id, account.id)
    cache_key = cache_manager.build_intelligence_account_key(
        workspace_id=account.workspace_id,
        account_id=account.id,
        subscope="insights",
        params=params,
        generation=gen,
    )

    if not bypass_cache:
        cached = cache_manager.get(cache_key)
        if isinstance(cached, dict) and "items" in cached and "total" in cached:
            try:
                return [
                    InfrastructureInsightResponse.model_validate(i) for i in cached["items"]
                ], int(cached["total"])
            except Exception as exc:
                logger.warning(f"Malformed account insights cache '{cache_key}': {exc}")

    items, total = _query_insights(
        db=db,
        workspace_id=account.workspace_id,
        account_id=account.id,
        resource_id=resource_id,
        category=norm_cat,
        severity=norm_sev,
        status_filter=norm_status,
        page=page,
        limit=limit,
    )

    if cache_manager.get_generation(account.workspace_id, account.id) == gen:
        try:
            cache_manager.set(
                cache_key,
                {
                    "items": [InfrastructureInsightResponse.model_validate(i).model_dump() for i in items],
                    "total": total,
                },
                ttl=CACHE_TTL_LIST,
            )
        except Exception as exc:
            logger.warning(f"Failed to cache account insights '{cache_key}': {exc}")

    return items, total


def get_insight_detail(
    db: Session,
    current_user_id: int,
    insight_id: uuid.UUID,
) -> CloudInfrastructureInsight:
    insight = (
        db.query(CloudInfrastructureInsight)
        .join(CloudAccount, CloudInfrastructureInsight.cloud_account_id == CloudAccount.id)
        .filter(
            CloudInfrastructureInsight.id == insight_id,
            CloudAccount.is_active == True,
        )
        .first()
    )
    if not insight:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Infrastructure insight not found",
        )

    _require_workspace_access(db, insight.workspace_id, current_user_id, require_write=False)
    return insight


def list_resource_insights(
    db: Session,
    current_user_id: int,
    resource_id: uuid.UUID,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    status_filter: Optional[str] = InsightStatus.ACTIVE.value,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> Tuple[List[Any], int]:
    resource = _get_authorized_active_resource(db, current_user_id, resource_id)

    norm_cat = _normalize_enum_filter(category, VALID_CATEGORIES, "category")
    norm_sev = _normalize_enum_filter(severity, VALID_SEVERITIES, "severity")
    norm_status = _normalize_enum_filter(status_filter, VALID_INSIGHT_STATUSES, "status")

    params = {
        "category": norm_cat,
        "severity": norm_sev,
        "status": norm_status,
        "page": page,
        "limit": limit,
    }
    gen = cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id)
    cache_key = cache_manager.build_intelligence_resource_key(
        workspace_id=resource.workspace_id,
        account_id=resource.cloud_account_id,
        resource_id=resource.id,
        subscope="insights",
        params=params,
        generation=gen,
    )

    if not bypass_cache:
        cached = cache_manager.get(cache_key)
        if isinstance(cached, dict) and "items" in cached and "total" in cached:
            try:
                return [
                    InfrastructureInsightResponse.model_validate(i) for i in cached["items"]
                ], int(cached["total"])
            except Exception as exc:
                logger.warning(f"Malformed resource insights cache '{cache_key}': {exc}")

    items, total = _query_insights(
        db=db,
        workspace_id=resource.workspace_id,
        account_id=resource.cloud_account_id,
        resource_id=resource.id,
        category=norm_cat,
        severity=norm_sev,
        status_filter=norm_status,
        page=page,
        limit=limit,
    )

    if cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id) == gen:
        try:
            cache_manager.set(
                cache_key,
                {
                    "items": [InfrastructureInsightResponse.model_validate(i).model_dump() for i in items],
                    "total": total,
                },
                ttl=CACHE_TTL_LIST,
            )
        except Exception as exc:
            logger.warning(f"Failed to cache resource insights '{cache_key}': {exc}")

    return items, total


# ── Live Bounded Graph & Diagnostic Queries ──────────────────────────────────

def get_resource_topology(
    db: Session,
    current_user_id: int,
    resource_id: uuid.UUID,
    depth: int = DEFAULT_TOPOLOGY_DEPTH,
    direction: str = "all",
    relationship_type: Optional[str] = None,
    bypass_cache: bool = False,
) -> ResourceTopologyResponse:
    if depth < 1 or depth > MAX_TRAVERSAL_DEPTH:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"depth must be between 1 and {MAX_TRAVERSAL_DEPTH}",
        )
    norm_dir = (direction or "all").lower().strip()
    if norm_dir not in VALID_DIRECTIONS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid direction '{direction}'. Must be one of: all, outgoing, incoming",
        )

    resource = _get_authorized_active_resource(db, current_user_id, resource_id)
    rel_filter = relationship_type.lower().strip() if relationship_type and relationship_type.strip() else None

    gen = cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id)
    cache_key = cache_manager.build_intelligence_resource_key(
        workspace_id=resource.workspace_id,
        account_id=resource.cloud_account_id,
        resource_id=resource.id,
        subscope="topology",
        params={"depth": depth, "direction": norm_dir, "relationship_type": rel_filter},
        generation=gen,
    )

    def _compute():
        graph = load_account_graph(db, resource.cloud_account_id, resource.workspace_id)
        return TopologyAnalyzer.analyze_resource_topology(
            graph=graph,
            root_resource_id=resource.id,
            depth=depth,
            direction=norm_dir,
            relationship_type=rel_filter,
        )

    return _cached_model_fetch(
        cache_key=cache_key,
        model_cls=ResourceTopologyResponse,
        get_gen_fn=lambda: cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id),
        initial_gen=gen,
        compute_fn=_compute,
        bypass_cache=bypass_cache,
    )


def get_account_topology_summary(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    bypass_cache: bool = False,
) -> AccountTopologySummaryResponse:
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=False)

    gen = cache_manager.get_generation(account.workspace_id, account.id)
    cache_key = cache_manager.build_intelligence_account_key(
        workspace_id=account.workspace_id,
        account_id=account.id,
        subscope="topology",
        params={},
        generation=gen,
    )

    return _cached_model_fetch(
        cache_key=cache_key,
        model_cls=AccountTopologySummaryResponse,
        get_gen_fn=lambda: cache_manager.get_generation(account.workspace_id, account.id),
        initial_gen=gen,
        compute_fn=lambda: TopologyAnalyzer.summarize_account_topology(
            load_account_graph(db, account.id, account.workspace_id)
        ),
        bypass_cache=bypass_cache,
    )


def get_workspace_topology_summary(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    bypass_cache: bool = False,
) -> WorkspaceTopologySummaryResponse:
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_intelligence_workspace_key(
        workspace_id=workspace_id,
        subscope="topology",
        params={},
        ws_generation=ws_gen,
    )

    def _compute():
        active_accounts = (
            db.query(CloudAccount)
            .filter(
                CloudAccount.workspace_id == workspace_id,
                CloudAccount.is_active == True,
            )
            .order_by(CloudAccount.created_at.asc())
            .all()
        )
        return TopologyAnalyzer.summarize_workspace_topology(db, workspace_id, active_accounts)

    return _cached_model_fetch(
        cache_key=cache_key,
        model_cls=WorkspaceTopologySummaryResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=_compute,
        bypass_cache=bypass_cache,
    )


def get_account_orphan_analysis(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    bypass_cache: bool = False,
) -> OrphanAnalysisResponse:
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=False)

    gen = cache_manager.get_generation(account.workspace_id, account.id)
    cache_key = cache_manager.build_intelligence_account_key(
        workspace_id=account.workspace_id,
        account_id=account.id,
        subscope="orphans",
        params={},
        generation=gen,
    )

    return _cached_model_fetch(
        cache_key=cache_key,
        model_cls=OrphanAnalysisResponse,
        get_gen_fn=lambda: cache_manager.get_generation(account.workspace_id, account.id),
        initial_gen=gen,
        compute_fn=lambda: OrphanAnalyzer.analyze(
            load_account_graph(db, account.id, account.workspace_id)
        ),
        bypass_cache=bypass_cache,
    )


def get_account_connectivity_diagnostics(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    bypass_cache: bool = False,
) -> ConnectivityDiagnosticsResponse:
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=False)

    gen = cache_manager.get_generation(account.workspace_id, account.id)
    cache_key = cache_manager.build_intelligence_account_key(
        workspace_id=account.workspace_id,
        account_id=account.id,
        subscope="connectivity",
        params={},
        generation=gen,
    )

    return _cached_model_fetch(
        cache_key=cache_key,
        model_cls=ConnectivityDiagnosticsResponse,
        get_gen_fn=lambda: cache_manager.get_generation(account.workspace_id, account.id),
        initial_gen=gen,
        compute_fn=lambda: ConnectivityAnalyzer.analyze(
            load_account_graph(db, account.id, account.workspace_id)
        ),
        bypass_cache=bypass_cache,
    )


def get_account_exposure_analysis(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    bypass_cache: bool = False,
) -> ExposureAnalysisResponse:
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=False)

    gen = cache_manager.get_generation(account.workspace_id, account.id)
    cache_key = cache_manager.build_intelligence_account_key(
        workspace_id=account.workspace_id,
        account_id=account.id,
        subscope="exposure",
        params={},
        generation=gen,
    )

    return _cached_model_fetch(
        cache_key=cache_key,
        model_cls=ExposureAnalysisResponse,
        get_gen_fn=lambda: cache_manager.get_generation(account.workspace_id, account.id),
        initial_gen=gen,
        compute_fn=lambda: ExposureAnalyzer.analyze(
            load_account_graph(db, account.id, account.workspace_id)
        ),
        bypass_cache=bypass_cache,
    )


def get_resource_blast_radius(
    db: Session,
    current_user_id: int,
    resource_id: uuid.UUID,
    max_depth: int = DEFAULT_BLAST_RADIUS_DEPTH,
    relationship_type: Optional[str] = None,
    bypass_cache: bool = False,
) -> BlastRadiusResponse:
    if max_depth < 1 or max_depth > MAX_TRAVERSAL_DEPTH:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"max_depth must be between 1 and {MAX_TRAVERSAL_DEPTH}",
        )

    resource = _get_authorized_active_resource(db, current_user_id, resource_id)
    rel_filter = relationship_type.lower().strip() if relationship_type and relationship_type.strip() else None

    gen = cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id)
    cache_key = cache_manager.build_intelligence_resource_key(
        workspace_id=resource.workspace_id,
        account_id=resource.cloud_account_id,
        resource_id=resource.id,
        subscope="blast_radius",
        params={"max_depth": max_depth, "relationship_type": rel_filter},
        generation=gen,
    )

    def _compute():
        graph = load_account_graph(db, resource.cloud_account_id, resource.workspace_id)
        return BlastRadiusAnalyzer.analyze(
            graph=graph,
            root_resource_id=resource.id,
            max_depth=max_depth,
            relationship_type=rel_filter,
        )

    return _cached_model_fetch(
        cache_key=cache_key,
        model_cls=BlastRadiusResponse,
        get_gen_fn=lambda: cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id),
        initial_gen=gen,
        compute_fn=_compute,
        bypass_cache=bypass_cache,
    )


def run_account_intelligence_analysis(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
) -> IntelligenceAnalysisRunResponse:
    """
    Re-runs deterministic infrastructure intelligence analysis on currently persisted
    PostgreSQL resources & relationships for the account (zero AWS calls).
    Requires Owner or Admin write role.
    """
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=True)

    now_utc = datetime.now(timezone.utc)
    stats = InfrastructureAnalyzer.analyze_account(
        db=db,
        account=account,
        timestamp=now_utc,
    )
    db.commit()

    try:
        cache_manager.invalidate_account_cache(account.workspace_id, account.id)
    except Exception as exc:
        logger.warning(f"Cache invalidation failed after manual intelligence analysis: {exc}")

    return IntelligenceAnalysisRunResponse(
        cloud_account_id=account.id,
        workspace_id=account.workspace_id,
        insights_created=stats["created"],
        insights_updated=stats["updated"],
        insights_resolved=stats["resolved"],
        total_active_insights=stats["total_active"],
        analyzed_at=now_utc,
    )
