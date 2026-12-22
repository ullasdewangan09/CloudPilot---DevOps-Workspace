"""
CloudPilot — Cloud Security Posture Analyzer & Lifecycle Orchestrator (Phase 3C.3).

Evaluates deterministic security rules against AccountGraphData, manages finding
deduplication & safe partial-failure lifecycle transitions in PostgreSQL, and
provides transparent posture metrics without claiming certification compliance.
"""

import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    CloudSecurityFinding,
    InsightSeverity,
    InsightStatus,
    SecurityClassification,
)
from app.schemas.cloud_resource import UnsupportedSecurityCheckSchema
from app.services.intelligence.common import AccountGraphData, load_account_graph
from app.services.intelligence.exposure_analyzer import ExposureAnalyzer
from app.services.security.rules import SecurityFindingCandidate, SecurityRuleRegistry

logger = get_logger("cloudpilot.security")

SECURITY_POSTURE_DISCLAIMER = (
    "CloudPilot security posture findings evaluate normalized AWS configuration metadata and "
    "discovered infrastructure relationships. They are read-only heuristic checks, not a certified "
    "CSPM/CIS benchmark audit, and the absence of findings does not prove infrastructure is secure."
)

POSTURE_WEIGHTS: Dict[str, int] = {
    InsightSeverity.CRITICAL.value: 15,
    InsightSeverity.HIGH.value: 8,
    InsightSeverity.MEDIUM.value: 3,
    InsightSeverity.LOW.value: 1,
    InsightSeverity.INFORMATIONAL.value: 0,
}

POSTURE_SCORING_METHODOLOGY = (
    "Posture Index = max(0.0, 100.0 - sum(weight[severity] for active confirmed/potential findings)) "
    "where critical=15, high=8, medium=3, low=1, informational=0. Insufficient-data findings and "
    "unsupported checks are excluded from penalties and surfaced separately. Returns null when 0 resources exist."
)


def compute_posture_index(
    total_evaluated_resources: int,
    findings: List[Any],
) -> Optional[float]:
    """
    Computes a transparent, deterministic posture index on [0.0, 100.0].
    Accepts ORM rows or finding candidates exposing `.severity`, `.classification`, and optionally `.status`.
    """
    if total_evaluated_resources <= 0:
        return None

    penalty = 0
    for f in findings:
        status_val = getattr(f, "status", InsightStatus.ACTIVE.value)
        if status_val != InsightStatus.ACTIVE.value:
            continue
        if getattr(f, "classification", None) == SecurityClassification.INSUFFICIENT_DATA.value:
            continue
        sev = getattr(f, "severity", InsightSeverity.INFORMATIONAL.value)
        penalty += POSTURE_WEIGHTS.get(sev, 0)

    return round(max(0.0, 100.0 - float(penalty)), 1)


class SecurityAnalyzer:
    """
    Executes deterministic security posture rules and persists findings safely
    within caller-managed PostgreSQL transactions.
    """

    @staticmethod
    def evaluate_graph(graph: AccountGraphData) -> Tuple[List[SecurityFindingCandidate], List[UnsupportedSecurityCheckSchema]]:
        """
        Runs all registered security rules once against `graph`.
        Computes ExposureAnalyzer once and shares it across NET, DB-003, and CMP-001 rules.
        """
        exposure_report = ExposureAnalyzer.analyze(graph)
        candidates_by_key: Dict[str, SecurityFindingCandidate] = {}

        for rule in SecurityRuleRegistry.list_rules():
            for cand in rule.evaluator(graph, exposure_report):
                candidates_by_key[cand.finding_key] = cand

        unsupported = SecurityRuleRegistry.get_unsupported_checks(graph)
        return list(candidates_by_key.values()), unsupported

    @staticmethod
    def analyze_account(
        db: Session,
        account: CloudAccount,
        timestamp: Optional[datetime] = None,
        failed_scopes: Optional[Set[Tuple[str, str]]] = None,
        extra_completed_sync_types: Optional[Set[str]] = None,
        verify_lease_fn: Optional[Callable[[], None]] = None,
    ) -> Dict[str, Any]:
        """
        Evaluates security posture for `account` inside the caller's DB transaction,
        performing atomic bulk upserts and safe partial-failure resolution.
        """
        now_utc = timestamp or datetime.now(timezone.utc)

        if verify_lease_fn:
            verify_lease_fn()

        graph = load_account_graph(
            db,
            account.id,
            account.workspace_id,
            extra_completed_sync_types=extra_completed_sync_types,
        )
        candidates, unsupported_checks = SecurityAnalyzer.evaluate_graph(graph)
        generated_keys: Set[str] = {c.finding_key for c in candidates}

        existing_findings: List[CloudSecurityFinding] = (
            db.query(CloudSecurityFinding)
            .filter(CloudSecurityFinding.cloud_account_id == account.id)
            .all()
        )
        existing_by_key: Dict[str, CloudSecurityFinding] = {
            f.finding_key: f for f in existing_findings
        }

        created_count = 0
        updated_count = 0
        resolved_count = 0

        if verify_lease_fn:
            verify_lease_fn()

        if candidates:
            records = []
            for c in candidates:
                if c.finding_key in existing_by_key:
                    updated_count += 1
                else:
                    created_count += 1

                records.append({
                    "id": uuid.uuid4(),
                    "cloud_account_id": account.id,
                    "workspace_id": account.workspace_id,
                    "resource_id": c.resource_id,
                    "finding_key": c.finding_key,
                    "rule_id": c.rule_id,
                    "rule_version": c.rule_version,
                    "category": c.category,
                    "classification": c.classification,
                    "severity": c.severity,
                    "status": InsightStatus.ACTIVE.value,
                    "title": c.title[:255],
                    "description": c.description,
                    "evidence": c.evidence,
                    "remediation": c.remediation,
                    "first_detected_at": now_utc,
                    "last_detected_at": now_utc,
                    "resolved_at": None,
                    "created_at": now_utc,
                    "updated_at": now_utc,
                })

            stmt = pg_insert(CloudSecurityFinding.__table__).values(records)
            stmt = stmt.on_conflict_do_update(
                constraint="uq_account_security_finding_key",
                set_={
                    "resource_id": stmt.excluded.resource_id,
                    "rule_id": stmt.excluded.rule_id,
                    "rule_version": stmt.excluded.rule_version,
                    "category": stmt.excluded.category,
                    "classification": stmt.excluded.classification,
                    "severity": stmt.excluded.severity,
                    "status": InsightStatus.ACTIVE.value,
                    "title": stmt.excluded.title,
                    "description": stmt.excluded.description,
                    "evidence": stmt.excluded.evidence,
                    "remediation": stmt.excluded.remediation,
                    "last_detected_at": stmt.excluded.last_detected_at,
                    "resolved_at": None,
                    "updated_at": now_utc,
                },
            )
            db.execute(stmt)

        # Resolve findings that are no longer triggered ONLY when their discovery scope did not fail
        failed_scope_set = failed_scopes or set()
        resolve_ids: List[uuid.UUID] = []
        for f in existing_findings:
            if f.status != InsightStatus.ACTIVE.value:
                continue
            if f.finding_key in generated_keys:
                continue
            if f.resource_id and failed_scope_set:
                res = graph.resource_by_id.get(f.resource_id)
                if res and (res.resource_type, res.region) in failed_scope_set:
                    # Partial failure protection: keep findings for failed discovery scopes
                    continue
            resolve_ids.append(f.id)

        if resolve_ids:
            resolved_count = (
                db.query(CloudSecurityFinding)
                .filter(
                    CloudSecurityFinding.cloud_account_id == account.id,
                    CloudSecurityFinding.id.in_(resolve_ids),
                )
                .update(
                    {
                        "status": InsightStatus.RESOLVED.value,
                        "resolved_at": now_utc,
                        "updated_at": now_utc,
                    },
                    synchronize_session=False,
                )
            )

        db.flush()

        preserved_active = [
            f for f in existing_findings
            if f.status == InsightStatus.ACTIVE.value
            and f.finding_key not in generated_keys
            and f.id not in resolve_ids
        ]
        cls_counts = Counter(c.classification for c in candidates)
        for p in preserved_active:
            cls_counts[p.classification] += 1

        total_active = len(candidates) + len(preserved_active)

        logger.info(
            f"Security posture analysis for account {account.id}: "
            f"{created_count} created, {updated_count} updated, {resolved_count} resolved, {total_active} active.",
            extra={
                "operation": "security_analyze",
                "cloud_account_id": str(account.id),
                "workspace_id": str(account.workspace_id),
                "component": "security",
            },
        )

        return {
            "created": created_count,
            "updated": updated_count,
            "resolved": int(resolved_count or 0),
            "total_active": total_active,
            "confirmed_misconfigurations": cls_counts.get(SecurityClassification.CONFIRMED_MISCONFIGURATION.value, 0),
            "potential_risks": cls_counts.get(SecurityClassification.POTENTIAL_RISK.value, 0),
            "insufficient_data_count": cls_counts.get(SecurityClassification.INSUFFICIENT_DATA.value, 0),
            "unsupported_checks": [u.model_dump(mode="json") for u in unsupported_checks],
        }
