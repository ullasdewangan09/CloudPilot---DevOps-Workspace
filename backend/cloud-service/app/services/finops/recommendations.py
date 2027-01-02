"""
CloudPilot — Evidence-Based FinOps Recommendation Engine (Phase 3C.4).

Generates strictly advisory, non-destructive FinOps recommendations backed by
ingested AWS Cost Explorer billing records, anomaly findings, and budget states.
Never fabricates idle resource labels or unsupported savings estimates.
"""

import uuid
from datetime import date
from decimal import Decimal
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models.cloud_resource import Budget, BudgetStatus, InsightSeverity
from app.schemas.cloud_resource import (
    FinOpsRecommendationListResponse,
    FinOpsRecommendationSchema,
)
from app.services.finops.analytics import CostAnalyticsService
from app.services.finops.anomalies import CostAnomalyDetector
from app.services.finops.budgets import BudgetService

FINOPS_RECOMMENDATION_DISCLAIMER = (
    "Recommendations are advisory only and generated solely from ingested AWS Cost Explorer "
    "service/region data and CloudPilot budgets. CloudPilot never modifies AWS workloads and does "
    "not claim idle resources or resource-level savings without supporting utilization/CUR telemetry."
)

HIGH_SPEND_SERVICE_SHARE_PERCENT = 40.0
HIGH_SPEND_MIN_AMOUNT = Decimal("50.00")


class FinOpsRecommendationEngine:
    """Produces deterministic advisory FinOps recommendations."""

    @staticmethod
    def generate_recommendations(
        db: Session,
        workspace_id: uuid.UUID,
        start_date: date,
        end_date: date,
        cloud_account_id: Optional[uuid.UUID] = None,
        currency: Optional[str] = None,
        page: int = 1,
        limit: int = 20,
        include_inactive: bool = False,
    ) -> FinOpsRecommendationListResponse:
        items: List[FinOpsRecommendationSchema] = []

        # 1. High-spending AWS services (>=40% share & >=$50)
        svc_resp = CostAnalyticsService.get_service_breakdown(
            db, workspace_id, start_date, end_date, cloud_account_id, currency, page=1, limit=50, include_inactive=include_inactive
        )
        for svc in svc_resp.items:
            amt = Decimal(svc.unblended_cost)
            if (svc.share_percent or 0.0) >= HIGH_SPEND_SERVICE_SHARE_PERCENT and amt >= HIGH_SPEND_MIN_AMOUNT:
                items.append(
                    FinOpsRecommendationSchema(
                        recommendation_id=f"FIN-001:{workspace_id}:{svc.service}:{svc.currency}",
                        rule_id="FIN-001",
                        title=f"Concentrated spending on '{svc.service}' ({svc.share_percent}% of total)",
                        category="cost_concentration",
                        severity=InsightSeverity.MEDIUM.value,
                        cloud_account_id=cloud_account_id,
                        service=svc.service,
                        currency=svc.currency,
                        observed_spend=svc.unblended_cost,
                        description=(
                            f"'{svc.service}' accounts for {svc.share_percent}% ({svc.unblended_cost} {svc.currency}) "
                            f"of observed unblended spending between {start_date.isoformat()} and {end_date.isoformat()}."
                        ),
                        evidence={
                            "service": svc.service,
                            "share_percent": svc.share_percent,
                            "unblended_cost": svc.unblended_cost,
                            "record_count": svc.record_count,
                        },
                        advisory_action=(
                            f"Review '{svc.service}' usage patterns, Reserved Instance / Savings Plans coverage, "
                            "and storage/instance lifecycle policies in AWS Cost Explorer."
                        ),
                        estimated_savings_note="No fabricated savings estimate: requires AWS utilization or commitment analysis.",
                    )
                )

        # 2. Cost spike anomalies
        anom_resp = CostAnomalyDetector.detect_anomalies(
            db, workspace_id, start_date, end_date, cloud_account_id, None, currency, page=1, limit=25, include_inactive=include_inactive
        )
        for a in anom_resp.items:
            items.append(
                FinOpsRecommendationSchema(
                    recommendation_id=f"FIN-002:{a.cloud_account_id}:{a.service}:{a.detection_date.isoformat()}",
                    rule_id="FIN-002",
                    title=f"Investigate daily spending spike in '{a.service}' on {a.detection_date.isoformat()}",
                    category="spending_anomaly",
                    severity=a.severity,
                    cloud_account_id=a.cloud_account_id,
                    service=a.service,
                    currency=a.currency,
                    observed_spend=a.actual_cost,
                    description=a.explanation,
                    evidence=a.evidence,
                    advisory_action=(
                        f"Inspect AWS Cost Explorer daily usage types for '{a.service}' around "
                        f"{a.detection_date.isoformat()} to verify whether increased spend reflects planned scaling or misconfiguration."
                    ),
                    estimated_savings_note=(
                        f"Observed excess above rolling baseline: {a.deviation_amount} {a.currency}/day if non-recurring."
                    ),
                )
            )

        # 3. Budgets in warning / critical / exceeded state
        b_query = db.query(Budget).filter(
            Budget.workspace_id == workspace_id,
            Budget.enabled == True,
        )
        if cloud_account_id is not None:
            b_query = b_query.filter(Budget.cloud_account_id == cloud_account_id)
        for b in b_query.all():
            eval_res = BudgetService.evaluate_budget(db, b, as_of_date=end_date)
            if eval_res.status in (BudgetStatus.WARNING.value, BudgetStatus.CRITICAL.value, BudgetStatus.EXCEEDED.value):
                sev_map = {
                    BudgetStatus.WARNING.value: InsightSeverity.MEDIUM.value,
                    BudgetStatus.CRITICAL.value: InsightSeverity.HIGH.value,
                    BudgetStatus.EXCEEDED.value: InsightSeverity.CRITICAL.value,
                }
                items.append(
                    FinOpsRecommendationSchema(
                        recommendation_id=f"FIN-003:{b.id}:{eval_res.evaluation_month}",
                        rule_id="FIN-003",
                        title=f"Budget '{b.budget_name}' is {eval_res.status} ({eval_res.usage_percent}% used)",
                        category="budget_monitoring",
                        severity=sev_map[eval_res.status],
                        cloud_account_id=b.cloud_account_id,
                        service=None,
                        currency=b.currency,
                        observed_spend=eval_res.actual_spend,
                        description=(
                            f"Monthly budget '{b.budget_name}' ({eval_res.amount} {b.currency}) has reached "
                            f"{eval_res.actual_spend} {b.currency} ({eval_res.usage_percent}%) for {eval_res.evaluation_month}."
                        ),
                        evidence={
                            "budget_id": str(b.id),
                            "status": eval_res.status,
                            "usage_percent": eval_res.usage_percent,
                            "projected_spend": eval_res.projected_spend,
                        },
                        advisory_action=(
                            "Review top-spending services and unexpected daily cost increases for the current billing month."
                        ),
                        estimated_savings_note="Budget threshold alert; savings depend on workload owner review.",
                    )
                )

        # Transparent disclosure of unsupported checks lacking telemetry
        unsupported_checks: List[Dict[str, Any]] = [
            {
                "check": "idle_ec2_or_rds_detection",
                "reason": "CloudPilot does not ingest Amazon CloudWatch CPU/network utilization metrics yet.",
                "required_telemetry": ["cloudwatch:GetMetricStatistics"],
            },
            {
                "check": "per_resource_cost_attribution",
                "reason": "AWS Cost Explorer GetCostAndUsage grouped by SERVICE/REGION provides service-level totals without individual resource IDs.",
                "required_telemetry": ["AWS Cost & Usage Report (CUR) or resource-level hourly Cost Explorer"],
            },
        ]

        total = len(items)
        sliced = items[(page - 1) * limit : page * limit]

        return FinOpsRecommendationListResponse(
            items=sliced,
            total=total,
            page=page,
            limit=limit,
            unsupported_checks=unsupported_checks,
            disclaimer=FINOPS_RECOMMENDATION_DISCLAIMER,
        )
