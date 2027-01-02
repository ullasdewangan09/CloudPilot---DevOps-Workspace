"""
CloudPilot — Cloud Security Posture Query, Assessment & Caching Service (Phase 3C.3).

Responsibilities:
1. Authenticated, RBAC-enforced access to persisted security findings, rule catalog,
   and workspace/account posture summaries.
2. Strict tenant and cloud account isolation validated in PostgreSQL BEFORE any Redis lookup.
3. Versioned cache-aside storage with generation-counter race protection and seamless
   PostgreSQL fallback when Redis is unavailable.
"""

import uuid
from collections import Counter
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
    CloudResource,
    CloudSecurityFinding,
    InsightSeverity,
    InsightStatus,
    SecurityCategory,
    SecurityClassification,
)
from app.schemas.cloud_resource import (
    AccountSecuritySummaryResponse,
    SecurityAssessmentRunResponse,
    SecurityFindingListResponse,
    SecurityFindingResponse,
    SecurityRuleCatalogResponse,
    WorkspaceSecuritySummaryResponse,
)
from app.services.cloud_account_service import _require_workspace_access, get_cloud_account
from app.services.intelligence.common import load_account_graph
from app.services.relationship_service import _get_authorized_active_resource
from app.services.security import (
    POSTURE_SCORING_METHODOLOGY,
    SECURITY_POSTURE_DISCLAIMER,
    SecurityAnalyzer,
    SecurityRuleRegistry,
    compute_posture_index,
)

logger = get_logger("cloudpilot.security_service")

VALID_SEVERITIES = {e.value for e in InsightSeverity}
VALID_CATEGORIES = {e.value for e in SecurityCategory}
VALID_CLASSIFICATIONS = {e.value for e in SecurityClassification}
VALID_STATUS_FILTERS = {InsightStatus.ACTIVE.value, InsightStatus.RESOLVED.value, "all"}


def _normalize_filter(val: Optional[str], valid_set: set, field_name: str, upper: bool = False) -> Optional[str]:
    if val is None or not val.strip():
        return None
    norm = val.strip().upper() if upper else val.strip().lower()
    if norm not in valid_set:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid {field_name} '{val}'. Must be one of: {', '.join(sorted(valid_set))}",
        )
    return norm


def _cached_fetch(
    cache_key: str,
    model_cls: Type[BaseModel],
    get_gen_fn: Callable[[], int],
    initial_gen: int,
    compute_fn: Callable[[], BaseModel],
    bypass_cache: bool,
) -> Any:
    """Shared cache-aside helper preserving PostgreSQL authority and generation race protection."""
    if not bypass_cache:
        cached = cache_manager.get(cache_key)
        if isinstance(cached, dict):
            try:
                return model_cls.model_validate(cached)
            except Exception as exc:
                logger.warning(f"Malformed security cache payload for '{cache_key}': {exc}")

    result = compute_fn()
    if get_gen_fn() == initial_gen:
        try:
            cache_manager.set(cache_key, result.model_dump(mode="json"), ttl=CACHE_TTL_LIST)
        except Exception as exc:
            logger.warning(f"Failed to populate security cache key '{cache_key}': {exc}")
    return result


# ── Rule Catalog ─────────────────────────────────────────────────────────────

def get_security_rule_catalog() -> SecurityRuleCatalogResponse:
    """Returns metadata for all deterministic security rules evaluated by CloudPilot."""
    rules = [r.to_schema() for r in SecurityRuleRegistry.list_rules()]
    return SecurityRuleCatalogResponse(
        total_rules=len(rules),
        disclaimer=SECURITY_POSTURE_DISCLAIMER,
        rules=rules,
    )


# ── Finding Queries ──────────────────────────────────────────────────────────

def _query_findings_paginated(
    db: Session,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID],
    resource_id: Optional[uuid.UUID],
    rule_id: Optional[str],
    category: Optional[str],
    severity: Optional[str],
    classification: Optional[str],
    status_filter: Optional[str],
    page: int,
    limit: int,
) -> SecurityFindingListResponse:
    query = (
        db.query(CloudSecurityFinding)
        .join(CloudAccount, CloudSecurityFinding.cloud_account_id == CloudAccount.id)
        .outerjoin(CloudResource, CloudSecurityFinding.resource_id == CloudResource.id)
        .filter(
            CloudSecurityFinding.workspace_id == workspace_id,
            CloudAccount.is_active == True,
            (CloudSecurityFinding.resource_id.is_(None)) | (CloudResource.is_deleted == False),
        )
    )
    if cloud_account_id is not None:
        query = query.filter(CloudSecurityFinding.cloud_account_id == cloud_account_id)
    if resource_id is not None:
        query = query.filter(CloudSecurityFinding.resource_id == resource_id)
    if rule_id is not None:
        query = query.filter(CloudSecurityFinding.rule_id == rule_id)
    if category is not None:
        query = query.filter(CloudSecurityFinding.category == category)
    if severity is not None:
        query = query.filter(CloudSecurityFinding.severity == severity)
    if classification is not None:
        query = query.filter(CloudSecurityFinding.classification == classification)
    if status_filter is not None and status_filter != "all":
        query = query.filter(CloudSecurityFinding.status == status_filter)

    total = query.count()
    rows = (
        query.order_by(CloudSecurityFinding.last_detected_at.desc(), CloudSecurityFinding.id.asc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )
    return SecurityFindingListResponse(
        items=[SecurityFindingResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        limit=limit,
    )


def list_workspace_security_findings(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    cloud_account_id: Optional[uuid.UUID] = None,
    resource_id: Optional[uuid.UUID] = None,
    rule_id: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    classification: Optional[str] = None,
    status_filter: Optional[str] = InsightStatus.ACTIVE.value,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> SecurityFindingListResponse:
    """Lists security posture findings within an authorized workspace."""
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)

    norm_rule = _normalize_filter(rule_id, SecurityRuleRegistry.valid_rule_ids(), "rule_id", upper=True)
    norm_cat = _normalize_filter(category, VALID_CATEGORIES, "category")
    norm_sev = _normalize_filter(severity, VALID_SEVERITIES, "severity")
    norm_cls = _normalize_filter(classification, VALID_CLASSIFICATIONS, "classification")
    norm_stat = _normalize_filter(status_filter, VALID_STATUS_FILTERS, "status")

    if cloud_account_id is not None:
        acct = db.query(CloudAccount).filter(
            CloudAccount.id == cloud_account_id,
            CloudAccount.workspace_id == workspace_id,
            CloudAccount.is_active == True,
        ).first()
        if not acct:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Cloud account not found in this workspace.",
            )

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_security_workspace_key(
        workspace_id=workspace_id,
        subscope="findings",
        params={
            "account_id": str(cloud_account_id) if cloud_account_id else None,
            "resource_id": str(resource_id) if resource_id else None,
            "rule_id": norm_rule,
            "category": norm_cat,
            "severity": norm_sev,
            "classification": norm_cls,
            "status": norm_stat,
            "page": page,
            "limit": limit,
        },
        ws_generation=ws_gen,
    )

    return _cached_fetch(
        cache_key=cache_key,
        model_cls=SecurityFindingListResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=lambda: _query_findings_paginated(
            db, workspace_id, cloud_account_id, resource_id,
            norm_rule, norm_cat, norm_sev, norm_cls, norm_stat, page, limit
        ),
        bypass_cache=bypass_cache,
    )


def list_account_security_findings(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    rule_id: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    classification: Optional[str] = None,
    status_filter: Optional[str] = InsightStatus.ACTIVE.value,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> SecurityFindingListResponse:
    """Lists security posture findings scoped strictly to a single authorized cloud account."""
    account = get_cloud_account(db, current_user_id, account_id)

    norm_rule = _normalize_filter(rule_id, SecurityRuleRegistry.valid_rule_ids(), "rule_id", upper=True)
    norm_cat = _normalize_filter(category, VALID_CATEGORIES, "category")
    norm_sev = _normalize_filter(severity, VALID_SEVERITIES, "severity")
    norm_cls = _normalize_filter(classification, VALID_CLASSIFICATIONS, "classification")
    norm_stat = _normalize_filter(status_filter, VALID_STATUS_FILTERS, "status")

    gen = cache_manager.get_generation(account.workspace_id, account.id)
    cache_key = cache_manager.build_security_account_key(
        workspace_id=account.workspace_id,
        account_id=account.id,
        subscope="findings",
        params={
            "rule_id": norm_rule,
            "category": norm_cat,
            "severity": norm_sev,
            "classification": norm_cls,
            "status": norm_stat,
            "page": page,
            "limit": limit,
        },
        generation=gen,
    )

    return _cached_fetch(
        cache_key=cache_key,
        model_cls=SecurityFindingListResponse,
        get_gen_fn=lambda: cache_manager.get_generation(account.workspace_id, account.id),
        initial_gen=gen,
        compute_fn=lambda: _query_findings_paginated(
            db, account.workspace_id, account.id, None,
            norm_rule, norm_cat, norm_sev, norm_cls, norm_stat, page, limit
        ),
        bypass_cache=bypass_cache,
    )


def list_resource_security_findings(
    db: Session,
    current_user_id: int,
    resource_id: uuid.UUID,
    rule_id: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    classification: Optional[str] = None,
    status_filter: Optional[str] = InsightStatus.ACTIVE.value,
    page: int = 1,
    limit: int = 20,
    bypass_cache: bool = False,
) -> SecurityFindingListResponse:
    """Lists security posture findings for an individual active cloud resource."""
    resource = _get_authorized_active_resource(db, current_user_id, resource_id)

    norm_rule = _normalize_filter(rule_id, SecurityRuleRegistry.valid_rule_ids(), "rule_id", upper=True)
    norm_cat = _normalize_filter(category, VALID_CATEGORIES, "category")
    norm_sev = _normalize_filter(severity, VALID_SEVERITIES, "severity")
    norm_cls = _normalize_filter(classification, VALID_CLASSIFICATIONS, "classification")
    norm_stat = _normalize_filter(status_filter, VALID_STATUS_FILTERS, "status")

    gen = cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id)
    cache_key = cache_manager.build_security_resource_key(
        workspace_id=resource.workspace_id,
        account_id=resource.cloud_account_id,
        resource_id=resource.id,
        subscope="findings",
        params={
            "rule_id": norm_rule,
            "category": norm_cat,
            "severity": norm_sev,
            "classification": norm_cls,
            "status": norm_stat,
            "page": page,
            "limit": limit,
        },
        generation=gen,
    )

    return _cached_fetch(
        cache_key=cache_key,
        model_cls=SecurityFindingListResponse,
        get_gen_fn=lambda: cache_manager.get_generation(resource.workspace_id, resource.cloud_account_id),
        initial_gen=gen,
        compute_fn=lambda: _query_findings_paginated(
            db, resource.workspace_id, resource.cloud_account_id, resource.id,
            norm_rule, norm_cat, norm_sev, norm_cls, norm_stat, page, limit
        ),
        bypass_cache=bypass_cache,
    )


def get_security_finding_detail(
    db: Session,
    current_user_id: int,
    finding_id: uuid.UUID,
) -> SecurityFindingResponse:
    """Retrieves a single persisted security finding after verifying workspace membership and active account/resource."""
    finding = (
        db.query(CloudSecurityFinding)
        .join(CloudAccount, CloudSecurityFinding.cloud_account_id == CloudAccount.id)
        .outerjoin(CloudResource, CloudSecurityFinding.resource_id == CloudResource.id)
        .filter(
            CloudSecurityFinding.id == finding_id,
            CloudAccount.is_active == True,
            (CloudSecurityFinding.resource_id.is_(None)) | (CloudResource.is_deleted == False),
        )
        .first()
    )
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security finding not found.",
        )
    _require_workspace_access(db, finding.workspace_id, current_user_id, require_write=False)
    return SecurityFindingResponse.model_validate(finding)


# ── Posture Summaries ────────────────────────────────────────────────────────

def _compute_account_security_summary(
    db: Session,
    account: CloudAccount,
) -> AccountSecuritySummaryResponse:
    graph = load_account_graph(db, account.id, account.workspace_id)
    unsupported_checks = SecurityRuleRegistry.get_unsupported_checks(graph)

    all_findings: List[CloudSecurityFinding] = (
        db.query(CloudSecurityFinding)
        .filter(
            CloudSecurityFinding.cloud_account_id == account.id,
            CloudSecurityFinding.workspace_id == account.workspace_id,
        )
        .all()
    )

    active = [f for f in all_findings if f.status == InsightStatus.ACTIVE.value]
    resolved = [f for f in all_findings if f.status == InsightStatus.RESOLVED.value]

    sev_counts = Counter(f.severity for f in active)
    cat_counts = Counter(f.category for f in active)
    rule_counts = Counter(f.rule_id for f in active)
    cls_counts = Counter(f.classification for f in active)

    last_assessed = max((f.last_detected_at for f in all_findings), default=None)
    total_resources = len(graph.resources)

    return AccountSecuritySummaryResponse(
        cloud_account_id=account.id,
        workspace_id=account.workspace_id,
        total_evaluated_resources=total_resources,
        total_active_findings=len(active),
        total_resolved_findings=len(resolved),
        confirmed_misconfigurations=cls_counts.get(SecurityClassification.CONFIRMED_MISCONFIGURATION.value, 0),
        potential_risks=cls_counts.get(SecurityClassification.POTENTIAL_RISK.value, 0),
        insufficient_data_count=cls_counts.get(SecurityClassification.INSUFFICIENT_DATA.value, 0),
        by_severity=dict(sev_counts),
        by_category=dict(cat_counts),
        by_rule_id=dict(rule_counts),
        posture_index=compute_posture_index(total_resources, active),
        scoring_methodology=POSTURE_SCORING_METHODOLOGY,
        disclaimer=SECURITY_POSTURE_DISCLAIMER,
        unsupported_checks=unsupported_checks,
        last_assessed_at=last_assessed,
    )


def get_account_security_summary(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
    bypass_cache: bool = False,
) -> AccountSecuritySummaryResponse:
    """Returns cached or live PostgreSQL security posture summary for an authorized account."""
    account = get_cloud_account(db, current_user_id, account_id)
    gen = cache_manager.get_generation(account.workspace_id, account.id)
    cache_key = cache_manager.build_security_account_key(
        workspace_id=account.workspace_id,
        account_id=account.id,
        subscope="summary",
        params={},
        generation=gen,
    )
    return _cached_fetch(
        cache_key=cache_key,
        model_cls=AccountSecuritySummaryResponse,
        get_gen_fn=lambda: cache_manager.get_generation(account.workspace_id, account.id),
        initial_gen=gen,
        compute_fn=lambda: _compute_account_security_summary(db, account),
        bypass_cache=bypass_cache,
    )


def _compute_workspace_security_summary(
    db: Session,
    workspace_id: uuid.UUID,
    accounts: List[CloudAccount],
) -> WorkspaceSecuritySummaryResponse:
    acct_summaries: List[AccountSecuritySummaryResponse] = [
        _compute_account_security_summary(db, acct) for acct in accounts
    ]
    sev_total: Counter = Counter()
    cat_total: Counter = Counter()
    all_active_findings: List[CloudSecurityFinding] = (
        db.query(CloudSecurityFinding)
        .join(CloudAccount, CloudSecurityFinding.cloud_account_id == CloudAccount.id)
        .outerjoin(CloudResource, CloudSecurityFinding.resource_id == CloudResource.id)
        .filter(
            CloudSecurityFinding.workspace_id == workspace_id,
            CloudAccount.is_active == True,
            CloudSecurityFinding.status == InsightStatus.ACTIVE.value,
            (CloudSecurityFinding.resource_id.is_(None)) | (CloudResource.is_deleted == False),
        )
        .all()
    )
    for s in acct_summaries:
        sev_total.update(s.by_severity)
        cat_total.update(s.by_category)

    total_res = sum(s.total_evaluated_resources for s in acct_summaries)

    return WorkspaceSecuritySummaryResponse(
        workspace_id=workspace_id,
        total_accounts=len(acct_summaries),
        total_evaluated_resources=total_res,
        total_active_findings=sum(s.total_active_findings for s in acct_summaries),
        total_resolved_findings=sum(s.total_resolved_findings for s in acct_summaries),
        confirmed_misconfigurations=sum(s.confirmed_misconfigurations for s in acct_summaries),
        potential_risks=sum(s.potential_risks for s in acct_summaries),
        insufficient_data_count=sum(s.insufficient_data_count for s in acct_summaries),
        by_severity=dict(sev_total),
        by_category=dict(cat_total),
        posture_index=compute_posture_index(total_res, all_active_findings),
        scoring_methodology=POSTURE_SCORING_METHODOLOGY,
        disclaimer=SECURITY_POSTURE_DISCLAIMER,
        accounts=acct_summaries,
    )


def get_workspace_security_summary(
    db: Session,
    current_user_id: int,
    workspace_id: uuid.UUID,
    bypass_cache: bool = False,
) -> WorkspaceSecuritySummaryResponse:
    """Returns cached or live workspace-wide security posture summary across active cloud accounts."""
    _require_workspace_access(db, workspace_id, current_user_id, require_write=False)

    accounts = (
        db.query(CloudAccount)
        .filter(CloudAccount.workspace_id == workspace_id, CloudAccount.is_active == True)
        .order_by(CloudAccount.name.asc())
        .all()
    )

    ws_gen = cache_manager.get_workspace_generation(workspace_id)
    cache_key = cache_manager.build_security_workspace_key(
        workspace_id=workspace_id,
        subscope="summary",
        params={"accounts": len(accounts)},
        ws_generation=ws_gen,
    )
    return _cached_fetch(
        cache_key=cache_key,
        model_cls=WorkspaceSecuritySummaryResponse,
        get_gen_fn=lambda: cache_manager.get_workspace_generation(workspace_id),
        initial_gen=ws_gen,
        compute_fn=lambda: _compute_workspace_security_summary(db, workspace_id, accounts),
        bypass_cache=bypass_cache,
    )


# ── On-Demand Re-Analysis (Owner / Admin) ──────────────────────────────────

def trigger_account_security_analysis(
    db: Session,
    current_user_id: int,
    account_id: uuid.UUID,
) -> SecurityAssessmentRunResponse:
    """
    Re-evaluates deterministic security rules against persisted PostgreSQL inventory
    and invalidates security caches after commit. Never touches live AWS APIs.
    Requires owner or admin membership.
    """
    account = get_cloud_account(db, current_user_id, account_id)
    _require_workspace_access(db, account.workspace_id, current_user_id, require_write=True)

    now_utc = datetime.now(timezone.utc)
    try:
        stats = SecurityAnalyzer.analyze_account(db=db, account=account, timestamp=now_utc)
        db.commit()
    except Exception:
        db.rollback()
        raise

    cache_manager.invalidate_account_cache(account.workspace_id, account.id)

    return SecurityAssessmentRunResponse(
        cloud_account_id=account.id,
        workspace_id=account.workspace_id,
        findings_created=stats["created"],
        findings_updated=stats["updated"],
        findings_resolved=stats["resolved"],
        total_active_findings=stats["total_active"],
        confirmed_misconfigurations=stats["confirmed_misconfigurations"],
        potential_risks=stats["potential_risks"],
        insufficient_data_count=stats["insufficient_data_count"],
        unsupported_checks=stats["unsupported_checks"],
        assessed_at=now_utc,
    )
