"""
CloudPilot — Deterministic Insight Rule Engine & Persistence Orchestrator (Phase 3C.2).

Converts Topology, Orphan, Connectivity, and Exposure analysis results into deduplicated,
evidence-backed CloudInfrastructureInsight records with deterministic severity rules and
safe partial-failure lifecycle transitions.
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    CloudInfrastructureInsight,
    InsightCategory,
    InsightStatus,
)
from app.services.intelligence.common import AccountGraphData, load_account_graph
from app.services.intelligence.connectivity_analyzer import ConnectivityAnalyzer
from app.services.intelligence.exposure_analyzer import ExposureAnalyzer
from app.services.intelligence.orphan_analyzer import OrphanAnalyzer

logger = get_logger("cloudpilot.intelligence")


class InsightRuleEngine:
    """
    Stateless deterministic rule mapper converting analyzer outputs into
    normalized CloudInfrastructureInsight payload dictionaries.
    """

    @staticmethod
    def generate_candidates(graph: AccountGraphData) -> List[Dict[str, Any]]:
        """
        Evaluates all supported analyzers against `graph` and produces deduplicated
        insight candidate dictionaries keyed by `insight_key`.
        """
        candidates_by_key: Dict[str, Dict[str, Any]] = {}

        # 1. Orphan findings
        orphan_report = OrphanAnalyzer.analyze(graph)
        for f in orphan_report.findings:
            # Skip expected standalone S3 / terminated EC2 noise in persistent alerts
            if f.classification in ("standalone", "unsupported_relationship") and f.severity == "informational":
                continue

            expected = f.expected_relationship or "none"
            key = f"orphan:{f.classification}:{f.resource.id}:{expected}"[:255]
            candidates_by_key[key] = {
                "resource_id": f.resource.id,
                "insight_key": key,
                "category": InsightCategory.ORPHAN.value,
                "severity": f.severity,
                "title": f"{f.classification.replace('_', ' ').title()}: {f.resource.resource_type} '{f.resource.provider_resource_id}'",
                "description": f.reason,
                "evidence": {
                    "classification": f.classification,
                    "resource_type": f.resource.resource_type,
                    "provider_resource_id": f.resource.provider_resource_id,
                    "region": f.resource.region,
                    **f.evidence,
                },
                "recommendation": f.recommendation,
            }

        # 2. Connectivity diagnostic issues
        conn_report = ConnectivityAnalyzer.analyze(graph)
        for c in conn_report.checks:
            if c.status == "associated":
                continue
            key = f"connectivity:{c.check_type}:{c.resource.id}"[:255]
            candidates_by_key[key] = {
                "resource_id": c.resource.id,
                "insight_key": key,
                "category": InsightCategory.CONNECTIVITY.value,
                "severity": c.severity,
                "title": f"Connectivity {c.status.replace('_', ' ')}: {c.resource.provider_resource_id} ({c.check_type})",
                "description": c.description,
                "evidence": {
                    "check_type": c.check_type,
                    "status": c.status,
                    "resource_type": c.resource.resource_type,
                    "provider_resource_id": c.resource.provider_resource_id,
                    **c.evidence,
                },
                "recommendation": c.recommendation,
            }

        # 3. Security Group exposure findings
        exposure_report = ExposureAnalyzer.analyze(graph)
        for e in exposure_report.findings:
            proto = e.rule_evidence.get("ip_protocol", "na")
            fp = e.rule_evidence.get("from_port", "na")
            tp = e.rule_evidence.get("to_port", "na")
            cidrs = "_".join(sorted(e.rule_evidence.get("public_cidrs", []))) or "meta"
            key = f"exposure:{e.finding_type}:{e.security_group.id}:{proto}:{fp}:{tp}:{cidrs}"[:255]
            candidates_by_key[key] = {
                "resource_id": e.security_group.id,
                "insight_key": key,
                "category": InsightCategory.EXPOSURE.value,
                "severity": e.severity,
                "title": e.title[:255],
                "description": f"{e.description} {e.reasoning}",
                "evidence": {
                    "security_group_id": e.security_group.provider_resource_id,
                    "region": e.security_group.region,
                    "associated_resource_ids": [r.provider_resource_id for r in e.associated_resources],
                    **e.rule_evidence,
                },
                "recommendation": e.recommendation,
            }

        return list(candidates_by_key.values())


class InfrastructureAnalyzer:
    """
    Coordinates account-level infrastructure analysis and transactional insight persistence.
    Integrates safely with ResourceSyncEngine._finalize_sync and lease fencing.
    """

    @staticmethod
    def analyze_account(
        db: Session,
        account: CloudAccount,
        timestamp: Optional[datetime] = None,
        failed_scopes: Optional[Set[Tuple[str, str]]] = None,
        extra_completed_sync_types: Optional[Set[str]] = None,
        verify_lease_fn: Optional[Callable[[], None]] = None,
    ) -> Dict[str, int]:
        """
        Runs deterministic intelligence analysis for `account` inside the caller's
        database session/transaction, performing idempotent insight upserts and safe resolution.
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
        candidates = InsightRuleEngine.generate_candidates(graph)
        generated_keys: Set[str] = {c["insight_key"] for c in candidates}

        # Load existing insights for this account to track created vs updated vs resolved
        existing_insights: List[CloudInfrastructureInsight] = (
            db.query(CloudInfrastructureInsight)
            .filter(CloudInfrastructureInsight.cloud_account_id == account.id)
            .all()
        )
        existing_by_key: Dict[str, CloudInfrastructureInsight] = {
            ins.insight_key: ins for ins in existing_insights
        }

        created_count = 0
        updated_count = 0
        resolved_count = 0

        if verify_lease_fn:
            verify_lease_fn()

        if candidates:
            records = []
            for c in candidates:
                if c["insight_key"] in existing_by_key:
                    updated_count += 1
                else:
                    created_count += 1

                records.append({
                    "id": uuid.uuid4(),
                    "cloud_account_id": account.id,
                    "workspace_id": account.workspace_id,
                    "resource_id": c["resource_id"],
                    "insight_key": c["insight_key"],
                    "category": c["category"],
                    "severity": c["severity"],
                    "status": InsightStatus.ACTIVE.value,
                    "title": c["title"],
                    "description": c["description"],
                    "evidence": c["evidence"],
                    "recommendation": c["recommendation"],
                    "first_detected_at": now_utc,
                    "last_detected_at": now_utc,
                    "resolved_at": None,
                    "created_at": now_utc,
                    "updated_at": now_utc,
                })

            stmt = pg_insert(CloudInfrastructureInsight.__table__).values(records)
            stmt = stmt.on_conflict_do_update(
                constraint="uq_account_insight_key",
                set_={
                    "resource_id": stmt.excluded.resource_id,
                    "category": stmt.excluded.category,
                    "severity": stmt.excluded.severity,
                    "status": InsightStatus.ACTIVE.value,
                    "title": stmt.excluded.title,
                    "description": stmt.excluded.description,
                    "evidence": stmt.excluded.evidence,
                    "recommendation": stmt.excluded.recommendation,
                    "last_detected_at": stmt.excluded.last_detected_at,
                    "resolved_at": None,
                    "updated_at": now_utc,
                },
            )
            db.execute(stmt)

        # Transition no-longer-triggered active insights to 'resolved', respecting failed scopes
        failed_scope_set = failed_scopes or set()
        resolve_ids: List[uuid.UUID] = []
        for ins in existing_insights:
            if ins.status != InsightStatus.ACTIVE.value:
                continue
            if ins.insight_key in generated_keys:
                continue
            if ins.resource_id and failed_scope_set:
                res = graph.resource_by_id.get(ins.resource_id)
                if res and (res.resource_type, res.region) in failed_scope_set:
                    # Partial failure guard: do not resolve insights for a failed scope
                    continue
            resolve_ids.append(ins.id)

        if resolve_ids:
            resolved_count = (
                db.query(CloudInfrastructureInsight)
                .filter(
                    CloudInfrastructureInsight.cloud_account_id == account.id,
                    CloudInfrastructureInsight.id.in_(resolve_ids),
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

        total_active = (created_count + sum(
            1 for ins in existing_insights
            if ins.insight_key in generated_keys
            or (ins.status == InsightStatus.ACTIVE.value and ins.id not in resolve_ids)
        ))

        logger.info(
            f"Infrastructure analysis for account {account.id}: "
            f"{created_count} created, {updated_count} updated, {resolved_count} resolved, {total_active} active.",
            extra={
                "operation": "intelligence_analyze",
                "cloud_account_id": str(account.id),
                "workspace_id": str(account.workspace_id),
                "component": "intelligence",
            },
        )

        return {
            "created": created_count,
            "updated": updated_count,
            "resolved": int(resolved_count or 0),
            "total_active": total_active,
        }
