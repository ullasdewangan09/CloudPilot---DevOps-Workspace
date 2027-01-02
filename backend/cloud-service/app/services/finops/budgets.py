"""
CloudPilot — CloudPilot Internal Budget Monitoring Engine (Phase 3C.4).

Evaluates monthly workspace-wide and account-scoped budgets against ingested
`cloud_cost_records`, strictly respecting currency matching, threshold semantics
(normal, warning, critical, exceeded, disabled, currency_mismatch), and
defensible linear run-rate projection gating.
"""

import calendar
from datetime import date, datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from typing import List, Optional

from sqlalchemy.orm import Session

from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    Budget,
    BudgetStatus,
    CloudCostRecord,
    CostGranularity,
)
from app.schemas.cloud_resource import BudgetEvaluationResponse

BUDGET_THRESHOLD_METHODOLOGY = (
    "CloudPilot internal monthly budget evaluation compares month-to-date unblended spending in the "
    "matching currency against budget thresholds: <threshold_percent=normal, >=threshold_percent=warning, "
    ">=critical_threshold_percent=critical, >=100%=exceeded. Not synced with native AWS Budgets."
)

MIN_DAYS_FOR_PROJECTION = 3


def _fmt(val: Decimal) -> str:
    return str(val.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP))


class BudgetService:
    """Evaluates CloudPilot budgets deterministically against PostgreSQL billing data."""

    @staticmethod
    def evaluate_budget(
        db: Session,
        budget: Budget,
        as_of_date: Optional[date] = None,
    ) -> BudgetEvaluationResponse:
        eval_date = as_of_date or datetime.now(timezone.utc).date()
        month_start = date(eval_date.year, eval_date.month, 1)
        days_in_month = calendar.monthrange(eval_date.year, eval_date.month)[1]
        elapsed_days = (eval_date - month_start).days + 1
        eval_month_str = eval_date.strftime("%Y-%m")

        # Query all daily cost records in the evaluation month for active accounts in scope
        q = (
            db.query(CloudCostRecord)
            .join(CloudAccount, CloudCostRecord.cloud_account_id == CloudAccount.id)
            .filter(
                CloudAccount.is_active == True,
                CloudCostRecord.workspace_id == budget.workspace_id,
                CloudCostRecord.granularity == CostGranularity.DAILY.value,
                CloudCostRecord.usage_date >= month_start,
                CloudCostRecord.usage_date <= eval_date,
            )
        )
        if budget.cloud_account_id is not None:
            q = q.filter(CloudCostRecord.cloud_account_id == budget.cloud_account_id)

        rows: List[CloudCostRecord] = q.all()
        matching_rows = [r for r in rows if r.currency.upper() == budget.currency.upper()]
        other_currencies = sorted({r.currency.upper() for r in rows if r.currency.upper() != budget.currency.upper()})

        actual_spend = sum((Decimal(r.unblended_cost) for r in matching_rows), Decimal("0.000000"))
        observed_days = len({r.usage_date for r in matching_rows})

        projected_spend: Optional[str] = None
        projection_note = "Insufficient daily cost history (requires >=3 days with matching-currency spend)."

        if not budget.enabled:
            b_status = BudgetStatus.DISABLED.value
            usage_pct = round(float((actual_spend / Decimal(budget.amount)) * Decimal("100")), 2) if Decimal(budget.amount) > 0 else 0.0
            projection_note = "Budget monitoring is disabled."
        elif not matching_rows and other_currencies:
            b_status = BudgetStatus.CURRENCY_MISMATCH.value
            usage_pct = None
            projection_note = (
                f"Budget currency '{budget.currency}' does not match observed billing currency "
                f"({', '.join(other_currencies)})."
            )
        else:
            amount_dec = Decimal(budget.amount)
            usage_pct = round(float((actual_spend / amount_dec) * Decimal("100")), 2) if amount_dec > 0 else 0.0

            if usage_pct >= 100.0:
                b_status = BudgetStatus.EXCEEDED.value
            elif Decimal(str(usage_pct)) >= Decimal(str(budget.critical_threshold_percent)):
                b_status = BudgetStatus.CRITICAL.value
            elif Decimal(str(usage_pct)) >= Decimal(str(budget.threshold_percent)):
                b_status = BudgetStatus.WARNING.value
            else:
                b_status = BudgetStatus.NORMAL.value

            if observed_days >= MIN_DAYS_FOR_PROJECTION and elapsed_days >= MIN_DAYS_FOR_PROJECTION and actual_spend > Decimal("0"):
                proj_dec = (actual_spend / Decimal(elapsed_days)) * Decimal(days_in_month)
                projected_spend = _fmt(proj_dec)
                projection_note = (
                    f"Linear daily run-rate projection across {days_in_month} days based on "
                    f"{elapsed_days} elapsed day(s) ({observed_days} day(s) with cost records)."
                )

        return BudgetEvaluationResponse(
            id=budget.id,
            workspace_id=budget.workspace_id,
            cloud_account_id=budget.cloud_account_id,
            budget_name=budget.budget_name,
            amount=_fmt(Decimal(budget.amount)),
            currency=budget.currency,
            period=budget.period,
            threshold_percent=float(budget.threshold_percent),
            critical_threshold_percent=float(budget.critical_threshold_percent),
            enabled=bool(budget.enabled),
            evaluation_month=eval_month_str,
            actual_spend=_fmt(actual_spend),
            usage_percent=usage_pct,
            status=b_status,
            projected_spend=projected_spend,
            projection_note=projection_note,
            threshold_methodology=BUDGET_THRESHOLD_METHODOLOGY,
            created_at=budget.created_at,
            updated_at=budget.updated_at,
        )
