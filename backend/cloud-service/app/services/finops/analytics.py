"""
CloudPilot — Cloud Cost Analytics & Trend Aggregation Service (Phase 3C.4).

Computes period summaries, daily/monthly series, service & regional breakdowns,
and period-over-period trends directly from PostgreSQL `cloud_cost_records` using
exact Decimal arithmetic and currency isolation (never mixing multi-currency sums).
"""

import uuid
from collections import defaultdict
from datetime import date, timedelta
from decimal import Decimal, ROUND_HALF_UP
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import CloudCostRecord, CostGranularity
from app.schemas.cloud_resource import (
    CostSummaryResponse,
    CostTrendPeriodSchema,
    CostTrendsResponse,
    CurrencyTotalSchema,
    DailyCostListResponse,
    DailyCostPointSchema,
    MonthlyCostListResponse,
    MonthlyCostPointSchema,
    ServiceCostBreakdownSchema,
    ServiceCostListResponse,
)

COST_DISCLAIMER = (
    "Cost analytics reflect ingested AWS Cost Explorer billing records for the selected period "
    "and currency. Missing dates indicate uningested or unavailable AWS billing buckets, not $0.00 spend. "
    "Costs are attributed strictly to billing dimensions returned by AWS (Service and Region)."
)


def _dec_str(val: Optional[Decimal]) -> str:
    if val is None:
        return "0.000000"
    return str(Decimal(val).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP))


def _opt_dec_str(val: Optional[Decimal]) -> Optional[str]:
    if val is None:
        return None
    return str(Decimal(val).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP))


def _filtered_cost_query(
    db: Session,
    workspace_id: uuid.UUID,
    start_date: date,
    end_date: date,
    cloud_account_id: Optional[uuid.UUID] = None,
    service: Optional[str] = None,
    currency: Optional[str] = None,
    granularity: str = CostGranularity.DAILY.value,
    include_inactive: bool = False,
):
    q = db.query(CloudCostRecord)
    if not include_inactive:
        q = q.join(CloudAccount, CloudCostRecord.cloud_account_id == CloudAccount.id).filter(
            CloudAccount.is_active == True
        )
    q = q.filter(
        CloudCostRecord.workspace_id == workspace_id,
        CloudCostRecord.granularity == granularity,
        CloudCostRecord.usage_date >= start_date,
        CloudCostRecord.usage_date <= end_date,
    )
    if cloud_account_id is not None:
        q = q.filter(CloudCostRecord.cloud_account_id == cloud_account_id)
    if service:
        q = q.filter(CloudCostRecord.service == service.strip())
    if currency:
        q = q.filter(CloudCostRecord.currency == currency.strip().upper())
    return q


class CostAnalyticsService:
    """Pure SQL/Decimal analytics over ingested `cloud_cost_records`."""

    @staticmethod
    def get_cost_summary(
        db: Session,
        workspace_id: uuid.UUID,
        start_date: date,
        end_date: date,
        cloud_account_id: Optional[uuid.UUID] = None,
        currency: Optional[str] = None,
        granularity: str = CostGranularity.DAILY.value,
        include_inactive: bool = False,
    ) -> CostSummaryResponse:
        rows: List[CloudCostRecord] = _filtered_cost_query(
            db, workspace_id, start_date, end_date, cloud_account_id, None, currency, granularity, include_inactive=include_inactive
        ).all()

        if not rows:
            return CostSummaryResponse(
                workspace_id=workspace_id,
                cloud_account_id=cloud_account_id,
                start_date=start_date,
                end_date=end_date,
                granularity=granularity,
                has_data=False,
                currency_totals=[],
                top_services=[],
                by_region=[],
                data_completeness_note="No billing records exist in PostgreSQL for this period and scope.",
                disclaimer=COST_DISCLAIMER,
            )

        by_cur: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"unblended": Decimal("0"), "amortized": Decimal("0"), "has_am": False, "count": 0})
        by_svc: Dict[Tuple[str, str], Decimal] = defaultdict(lambda: Decimal("0"))
        by_reg: Dict[Tuple[str, str], Decimal] = defaultdict(lambda: Decimal("0"))
        distinct_dates = set()
        estimated_dates = set()

        for r in rows:
            c = r.currency
            by_cur[c]["unblended"] += Decimal(r.unblended_cost)
            if r.amortized_cost is not None:
                by_cur[c]["amortized"] += Decimal(r.amortized_cost)
                by_cur[c]["has_am"] = True
            by_cur[c]["count"] += 1
            by_svc[(r.service, c)] += Decimal(r.unblended_cost)
            by_reg[(r.region, c)] += Decimal(r.unblended_cost)
            distinct_dates.add(r.usage_date)
            if r.estimated:
                estimated_dates.add(r.usage_date)

        currency_totals = [
            CurrencyTotalSchema(
                currency=cur,
                unblended_cost=_dec_str(vals["unblended"]),
                amortized_cost=_opt_dec_str(vals["amortized"]) if vals["has_am"] else None,
                record_count=vals["count"],
            )
            for cur, vals in sorted(by_cur.items())
        ]

        top_services = [
            {"service": svc, "currency": cur, "unblended_cost": _dec_str(amt)}
            for (svc, cur), amt in sorted(by_svc.items(), key=lambda x: (-x[1], x[0][0]))[:10]
        ]
        by_region = [
            {"region": reg, "currency": cur, "unblended_cost": _dec_str(amt)}
            for (reg, cur), amt in sorted(by_reg.items(), key=lambda x: (-x[1], x[0][0]))
        ]

        expected_days = (end_date - start_date).days + 1 if granularity == CostGranularity.DAILY.value else None
        if expected_days is not None:
            note = (
                f"Observed {len(distinct_dates)} of {expected_days} day(s) in range "
                f"({len(estimated_dates)} marked AWS Estimated)."
            )
        else:
            note = f"Observed {len(distinct_dates)} monthly period bucket(s)."

        return CostSummaryResponse(
            workspace_id=workspace_id,
            cloud_account_id=cloud_account_id,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
            has_data=True,
            currency_totals=currency_totals,
            top_services=top_services,
            by_region=by_region,
            data_completeness_note=note,
            disclaimer=COST_DISCLAIMER,
        )

    @staticmethod
    def get_daily_costs(
        db: Session,
        workspace_id: uuid.UUID,
        start_date: date,
        end_date: date,
        cloud_account_id: Optional[uuid.UUID] = None,
        service: Optional[str] = None,
        currency: Optional[str] = None,
        page: int = 1,
        limit: int = 50,
        include_inactive: bool = False,
    ) -> DailyCostListResponse:
        rows: List[CloudCostRecord] = _filtered_cost_query(
            db, workspace_id, start_date, end_date, cloud_account_id, service, currency, CostGranularity.DAILY.value, include_inactive=include_inactive
        ).all()

        grouped: Dict[Tuple[date, str], Dict[str, Any]] = defaultdict(
            lambda: {"unblended": Decimal("0"), "amortized": Decimal("0"), "has_am": False, "est": False, "services": set()}
        )
        for r in rows:
            key = (r.usage_date, r.currency)
            grouped[key]["unblended"] += Decimal(r.unblended_cost)
            if r.amortized_cost is not None:
                grouped[key]["amortized"] += Decimal(r.amortized_cost)
                grouped[key]["has_am"] = True
            grouped[key]["est"] = grouped[key]["est"] or bool(r.estimated)
            grouped[key]["services"].add(r.service)

        ordered = sorted(grouped.items(), key=lambda x: (x[0][0], x[0][1]))
        total = len(ordered)
        sliced = ordered[(page - 1) * limit : page * limit]

        items = [
            DailyCostPointSchema(
                usage_date=d,
                currency=cur,
                unblended_cost=_dec_str(vals["unblended"]),
                amortized_cost=_opt_dec_str(vals["amortized"]) if vals["has_am"] else None,
                estimated=vals["est"],
                service_count=len(vals["services"]),
            )
            for (d, cur), vals in sliced
        ]

        return DailyCostListResponse(
            items=items,
            total=total,
            page=page,
            limit=limit,
            start_date=start_date,
            end_date=end_date,
        )

    @staticmethod
    def get_monthly_costs(
        db: Session,
        workspace_id: uuid.UUID,
        start_date: date,
        end_date: date,
        cloud_account_id: Optional[uuid.UUID] = None,
        service: Optional[str] = None,
        currency: Optional[str] = None,
        page: int = 1,
        limit: int = 24,
        include_inactive: bool = False,
    ) -> MonthlyCostListResponse:
        # Aggregate from DAILY rows cleanly (falls back to MONTHLY records if no DAILY rows exist)
        rows: List[CloudCostRecord] = _filtered_cost_query(
            db, workspace_id, start_date, end_date, cloud_account_id, service, currency, CostGranularity.DAILY.value, include_inactive=include_inactive
        ).all()
        if not rows:
            rows = _filtered_cost_query(
                db, workspace_id, start_date, end_date, cloud_account_id, service, currency, CostGranularity.MONTHLY.value, include_inactive=include_inactive
            ).all()

        grouped: Dict[Tuple[str, str], Dict[str, Any]] = defaultdict(
            lambda: {"unblended": Decimal("0"), "amortized": Decimal("0"), "has_am": False, "dates": set()}
        )
        for r in rows:
            month_str = r.usage_date.strftime("%Y-%m")
            key = (month_str, r.currency)
            grouped[key]["unblended"] += Decimal(r.unblended_cost)
            if r.amortized_cost is not None:
                grouped[key]["amortized"] += Decimal(r.amortized_cost)
                grouped[key]["has_am"] = True
            grouped[key]["dates"].add(r.usage_date)

        ordered = sorted(grouped.items(), key=lambda x: (x[0][0], x[0][1]))
        total = len(ordered)
        sliced = ordered[(page - 1) * limit : page * limit]

        items = [
            MonthlyCostPointSchema(
                month=m,
                currency=cur,
                unblended_cost=_dec_str(vals["unblended"]),
                amortized_cost=_opt_dec_str(vals["amortized"]) if vals["has_am"] else None,
                days_with_data=len(vals["dates"]),
            )
            for (m, cur), vals in sliced
        ]

        return MonthlyCostListResponse(
            items=items,
            total=total,
            page=page,
            limit=limit,
            start_date=start_date,
            end_date=end_date,
        )

    @staticmethod
    def get_service_breakdown(
        db: Session,
        workspace_id: uuid.UUID,
        start_date: date,
        end_date: date,
        cloud_account_id: Optional[uuid.UUID] = None,
        currency: Optional[str] = None,
        page: int = 1,
        limit: int = 20,
        include_inactive: bool = False,
    ) -> ServiceCostListResponse:
        rows: List[CloudCostRecord] = _filtered_cost_query(
            db, workspace_id, start_date, end_date, cloud_account_id, None, currency, CostGranularity.DAILY.value, include_inactive=include_inactive
        ).all()

        totals_by_cur: Dict[str, Decimal] = defaultdict(lambda: Decimal("0"))
        grouped: Dict[Tuple[str, str], Dict[str, Any]] = defaultdict(
            lambda: {"unblended": Decimal("0"), "amortized": Decimal("0"), "has_am": False, "count": 0}
        )
        for r in rows:
            totals_by_cur[r.currency] += Decimal(r.unblended_cost)
            key = (r.service, r.currency)
            grouped[key]["unblended"] += Decimal(r.unblended_cost)
            if r.amortized_cost is not None:
                grouped[key]["amortized"] += Decimal(r.amortized_cost)
                grouped[key]["has_am"] = True
            grouped[key]["count"] += 1

        ordered = sorted(grouped.items(), key=lambda x: (-x[1]["unblended"], x[0][0]))
        total = len(ordered)
        sliced = ordered[(page - 1) * limit : page * limit]

        items = []
        for (svc, cur), vals in sliced:
            cur_tot = totals_by_cur[cur]
            share = round(float((vals["unblended"] / cur_tot) * Decimal("100")), 2) if cur_tot > Decimal("0") else None
            items.append(
                ServiceCostBreakdownSchema(
                    service=svc,
                    currency=cur,
                    unblended_cost=_dec_str(vals["unblended"]),
                    amortized_cost=_opt_dec_str(vals["amortized"]) if vals["has_am"] else None,
                    share_percent=share,
                    record_count=vals["count"],
                )
            )

        return ServiceCostListResponse(
            items=items,
            total=total,
            page=page,
            limit=limit,
            start_date=start_date,
            end_date=end_date,
        )

    @staticmethod
    def get_cost_trends(
        db: Session,
        workspace_id: uuid.UUID,
        start_date: date,
        end_date: date,
        cloud_account_id: Optional[uuid.UUID] = None,
        currency: Optional[str] = None,
        include_inactive: bool = False,
    ) -> CostTrendsResponse:
        span_days = (end_date - start_date).days + 1
        prev_end = start_date - timedelta(days=1)
        prev_start = prev_end - timedelta(days=span_days - 1)

        cur_rows = _filtered_cost_query(
            db, workspace_id, start_date, end_date, cloud_account_id, None, currency, CostGranularity.DAILY.value, include_inactive=include_inactive
        ).all()
        prev_rows = _filtered_cost_query(
            db, workspace_id, prev_start, prev_end, cloud_account_id, None, currency, CostGranularity.DAILY.value, include_inactive=include_inactive
        ).all()

        cur_by_cur: Dict[str, Decimal] = defaultdict(lambda: Decimal("0"))
        for r in cur_rows:
            cur_by_cur[r.currency] += Decimal(r.unblended_cost)

        prev_by_cur: Dict[str, Decimal] = defaultdict(lambda: Decimal("0"))
        prev_has_cur = set()
        for r in prev_rows:
            prev_by_cur[r.currency] += Decimal(r.unblended_cost)
            prev_has_cur.add(r.currency)

        all_currencies = sorted(set(cur_by_cur.keys()) | prev_has_cur)
        trends: List[CostTrendPeriodSchema] = []

        for cur in all_currencies:
            c_amt = cur_by_cur.get(cur, Decimal("0"))
            has_prev = cur in prev_has_cur
            if not has_prev:
                trends.append(
                    CostTrendPeriodSchema(
                        start_date=start_date,
                        end_date=end_date,
                        currency=cur,
                        current_cost=_dec_str(c_amt),
                        previous_cost=None,
                        delta_amount=None,
                        percentage_change=None,
                        trend_status="no_baseline",
                    )
                )
                continue

            p_amt = prev_by_cur[cur]
            delta = c_amt - p_amt
            if p_amt == Decimal("0"):
                pct = None
                t_status = "zero_baseline"
            else:
                pct = round(float((delta / p_amt) * Decimal("100")), 2)
                if delta > Decimal("0"):
                    t_status = "increased"
                elif delta < Decimal("0"):
                    t_status = "decreased"
                else:
                    t_status = "unchanged"

            trends.append(
                CostTrendPeriodSchema(
                    start_date=start_date,
                    end_date=end_date,
                    currency=cur,
                    current_cost=_dec_str(c_amt),
                    previous_cost=_dec_str(p_amt),
                    delta_amount=_dec_str(delta),
                    percentage_change=pct,
                    trend_status=t_status,
                )
            )

        daily_resp = CostAnalyticsService.get_daily_costs(
            db, workspace_id, start_date, end_date, cloud_account_id, None, currency, page=1, limit=366, include_inactive=include_inactive
        )

        return CostTrendsResponse(
            workspace_id=workspace_id,
            cloud_account_id=cloud_account_id,
            current_start=start_date,
            current_end=end_date,
            previous_start=prev_start,
            previous_end=prev_end,
            trends_by_currency=trends,
            daily_series=daily_resp.items,
        )
