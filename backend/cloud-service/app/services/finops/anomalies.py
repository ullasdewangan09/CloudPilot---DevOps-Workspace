"""
CloudPilot — Deterministic Cost Anomaly Detection Service (Phase 3C.4).

Uses rolling historical daily spending per (cloud_account_id, service, currency)
with strict minimum-history and noise-floor safeguards so normal billing variance
or missing dates are never misclassified as financial anomalies.
"""

import math
import uuid
from collections import defaultdict
from datetime import date, timedelta
from decimal import Decimal, ROUND_HALF_UP
from typing import Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import CloudCostRecord, CostGranularity, InsightSeverity
from app.schemas.cloud_resource import CostAnomalyListResponse, CostAnomalySchema

MIN_HISTORY_DAYS = 7
BASELINE_WINDOW_DAYS = 30
MULTIPLIER_THRESHOLD = Decimal("1.50")  # >= 50% increase over baseline mean
MIN_ABSOLUTE_DELTA = Decimal("5.00")    # suppresses sub-$5 micro-noise
MIN_ZERO_BASELINE_DELTA = Decimal("10.00")
STD_DEV_FACTOR = Decimal("2.0")

ANOMALY_METHODOLOGY = (
    f"Deterministic rolling-window detector requiring >= {MIN_HISTORY_DAYS} prior observed daily "
    f"buckets within {BASELINE_WINDOW_DAYS} days per (account, service, currency). Missing dates are "
    "excluded rather than treated as $0.00. Triggers when actual >= 1.5x baseline mean AND deviation "
    f">= max(${MIN_ABSOLUTE_DELTA}, 2.0 * std_dev) (or >= ${MIN_ZERO_BASELINE_DELTA} on $0.00 baseline)."
)


def _fmt(val: Decimal) -> str:
    return str(val.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP))


class CostAnomalyDetector:
    """Stateless deterministic billing anomaly evaluator."""

    @staticmethod
    def detect_anomalies(
        db: Session,
        workspace_id: uuid.UUID,
        start_date: date,
        end_date: date,
        cloud_account_id: Optional[uuid.UUID] = None,
        service: Optional[str] = None,
        currency: Optional[str] = None,
        page: int = 1,
        limit: int = 20,
        include_inactive: bool = False,
    ) -> CostAnomalyListResponse:
        history_start = start_date - timedelta(days=BASELINE_WINDOW_DAYS)

        q = db.query(CloudCostRecord)
        if not include_inactive:
            q = q.join(CloudAccount, CloudCostRecord.cloud_account_id == CloudAccount.id).filter(
                CloudAccount.is_active == True
            )
        q = q.filter(
            CloudCostRecord.workspace_id == workspace_id,
            CloudCostRecord.granularity == CostGranularity.DAILY.value,
            CloudCostRecord.usage_date >= history_start,
            CloudCostRecord.usage_date <= end_date,
        )
        if cloud_account_id is not None:
            q = q.filter(CloudCostRecord.cloud_account_id == cloud_account_id)
        if service:
            q = q.filter(CloudCostRecord.service == service.strip())
        if currency:
            q = q.filter(CloudCostRecord.currency == currency.strip().upper())

        rows: List[CloudCostRecord] = q.all()

        # Sum across regions per (account, service, currency, usage_date)
        series_map: Dict[Tuple[uuid.UUID, str, str], Dict[date, Decimal]] = defaultdict(
            lambda: defaultdict(lambda: Decimal("0"))
        )
        for r in rows:
            series_map[(r.cloud_account_id, r.service, r.currency)][r.usage_date] += Decimal(r.unblended_cost)

        anomalies: List[CostAnomalySchema] = []

        for (acct_id, svc_name, cur), date_costs in series_map.items():
            target_dates = sorted(d for d in date_costs.keys() if start_date <= d <= end_date)
            for target_date in target_dates:
                win_start = target_date - timedelta(days=BASELINE_WINDOW_DAYS)
                win_end = target_date - timedelta(days=1)
                history_vals = [
                    amt for h_date, amt in date_costs.items()
                    if win_start <= h_date <= win_end
                ]
                if len(history_vals) < MIN_HISTORY_DAYS:
                    continue

                n = len(history_vals)
                mean_dec = sum(history_vals, Decimal("0")) / Decimal(n)
                variance = sum((float(x - mean_dec) ** 2 for x in history_vals), 0.0) / float(n)
                std_dec = Decimal(str(math.sqrt(variance))).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)

                actual_dec = date_costs[target_date]
                delta_dec = actual_dec - mean_dec

                if mean_dec == Decimal("0"):
                    threshold_delta = max(MIN_ZERO_BASELINE_DELTA, STD_DEV_FACTOR * std_dec)
                    if delta_dec < threshold_delta:
                        continue
                    dev_pct: Optional[float] = None
                else:
                    min_required_delta = max(MIN_ABSOLUTE_DELTA, STD_DEV_FACTOR * std_dec)
                    if actual_dec < (mean_dec * MULTIPLIER_THRESHOLD) or delta_dec < min_required_delta:
                        continue
                    dev_pct = round(float((delta_dec / mean_dec) * Decimal("100")), 2)

                if (mean_dec > Decimal("0") and actual_dec >= mean_dec * Decimal("3") and delta_dec >= Decimal("50")) or delta_dec >= Decimal("100"):
                    sev = InsightSeverity.CRITICAL.value
                elif (mean_dec > Decimal("0") and actual_dec >= mean_dec * Decimal("2")) or delta_dec >= Decimal("25"):
                    sev = InsightSeverity.HIGH.value
                else:
                    sev = InsightSeverity.MEDIUM.value

                pct_text = f" ({dev_pct}% above baseline)" if dev_pct is not None else " (from $0.00 baseline)"
                anomalies.append(
                    CostAnomalySchema(
                        detection_date=target_date,
                        cloud_account_id=acct_id,
                        service=svc_name,
                        currency=cur,
                        actual_cost=_fmt(actual_dec),
                        baseline_cost=_fmt(mean_dec),
                        baseline_std_dev=_fmt(std_dec),
                        deviation_amount=_fmt(delta_dec),
                        deviation_percent=dev_pct,
                        severity=sev,
                        evidence={
                            "history_days_used": n,
                            "window_start": win_start.isoformat(),
                            "window_end": win_end.isoformat(),
                            "multiplier_threshold": str(MULTIPLIER_THRESHOLD),
                            "std_dev_factor": str(STD_DEV_FACTOR),
                        },
                        explanation=(
                            f"Daily spend for '{svc_name}' on {target_date.isoformat()} reached "
                            f"{_fmt(actual_dec)} {cur} vs rolling {n}-day baseline mean of "
                            f"{_fmt(mean_dec)} {cur}{pct_text}."
                        ),
                    )
                )

        anomalies.sort(
            key=lambda a: (a.detection_date, Decimal(a.deviation_amount)),
            reverse=True,
        )
        total = len(anomalies)
        sliced = anomalies[(page - 1) * limit : page * limit]

        return CostAnomalyListResponse(
            items=sliced,
            total=total,
            page=page,
            limit=limit,
            methodology=ANOMALY_METHODOLOGY,
            min_history_days=MIN_HISTORY_DAYS,
        )
