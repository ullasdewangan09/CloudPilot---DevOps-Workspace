"""
AWS Cost Explorer Ingestion Client — Phase 3C.4 Architecture.

Fetches historical daily/monthly AWS billing data strictly from AWS Cost Explorer
(`ce:GetCostAndUsage`) using ephemeral cross-account STS AssumeRole credentials via
AWSSessionManager.

Guarantees:
- Zero stored AWS keys; temporary credentials exist only in memory.
- Exact Decimal parsing (no IEEE 754 float drift) preserving AWS currency units.
- Explicit Cost Explorer `End` exclusive date handling and missing-date tracking
  (never converts missing billing buckets into fabricated $0.00 entries).
- Safe categorization of AccessDenied, Throttling/LimitExceeded, DataUnavailable,
  and network errors without exposing credentials or secrets.
"""

from dataclasses import dataclass, field
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Dict, List, Optional, Set

from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ReadTimeoutError,
)

from app.core.logging import get_logger
from app.providers.aws.session import (
    AWSAuthError,
    AWSConnectionError,
    AWSDiscoveryError,
    AWSSessionManager,
    AWSThrottlingError,
    AWSValidationError,
    handle_aws_client_error,
)

logger = get_logger("cloudpilot.cost_explorer")

COST_PRECISION = Decimal("0.000001")
MAX_COST_LOOKBACK_DAYS = 366


def _to_decimal(val: Any) -> Decimal:
    try:
        return Decimal(str(val)).quantize(COST_PRECISION, rounding=ROUND_HALF_UP)
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise AWSDiscoveryError(
            f"Malformed monetary amount returned by AWS Cost Explorer: {val!r}",
            code="MALFORMED_COST_VALUE",
            service="ce",
            region="us-east-1",
        ) from exc


def _month_starts_in_range(start_date: date, end_date: date) -> List[date]:
    months: List[date] = []
    cur = date(start_date.year, start_date.month, 1)
    while cur < end_date:
        if cur >= start_date or date(cur.year, cur.month, 1) >= date(start_date.year, start_date.month, 1):
            months.append(cur)
        if cur.month == 12:
            cur = date(cur.year + 1, 1, 1)
        else:
            cur = date(cur.year, cur.month + 1, 1)
    return months


@dataclass
class CostIngestionResult:
    start_date: date
    end_date: date
    granularity: str
    records: List[Dict[str, Any]] = field(default_factory=list)
    missing_dates: List[str] = field(default_factory=list)
    currencies: Set[str] = field(default_factory=set)
    pages_fetched: int = 0
    buckets_received: int = 0


class CostExplorerIngestionClient:
    """
    Sourced billing adapter calling AWS Cost Explorer `get_cost_and_usage`.
    Cost Explorer operates globally from `us-east-1` in commercial AWS partitions.
    """

    CE_REGION = "us-east-1"
    VALID_GRANULARITIES = {"DAILY", "MONTHLY"}

    def __init__(self, session_manager: AWSSessionManager):
        self.session_manager = session_manager
        self._client = None

    @property
    def client(self):
        """Lazy client instantiation with automatic AssumeRole token refresh."""
        if self._client is None or self.session_manager.is_expired():
            self._client = self.session_manager.get_client("ce", region_name=self.CE_REGION)
        return self._client

    @classmethod
    def validate_query_params(
        cls,
        start_date: date,
        end_date: date,
        granularity: str = "DAILY",
    ) -> str:
        norm_gran = (granularity or "DAILY").upper().strip()
        if norm_gran not in cls.VALID_GRANULARITIES:
            raise AWSValidationError(
                f"Unsupported Cost Explorer granularity '{granularity}'. Must be DAILY or MONTHLY.",
                code="INVALID_GRANULARITY",
            )
        if not isinstance(start_date, date) or not isinstance(end_date, date):
            raise AWSValidationError("start_date and end_date must be valid dates.", code="INVALID_DATE_RANGE")
        if start_date >= end_date:
            raise AWSValidationError(
                "start_date must be strictly earlier than end_date (Cost Explorer end_date is exclusive).",
                code="INVALID_DATE_RANGE",
            )
        if (end_date - start_date).days > MAX_COST_LOOKBACK_DAYS:
            raise AWSValidationError(
                f"Cost query span exceeds maximum allowed {MAX_COST_LOOKBACK_DAYS} days.",
                code="DATE_RANGE_TOO_LARGE",
            )
        return norm_gran

    def fetch_cost_and_usage(
        self,
        start_date: date,
        end_date: date,
        granularity: str = "DAILY",
    ) -> CostIngestionResult:
        """
        Queries AWS Cost Explorer `get_cost_and_usage` across [start_date, end_date)
        grouped by SERVICE and REGION with NextPageToken pagination.
        """
        norm_gran = self.validate_query_params(start_date, end_date, granularity)
        ingestion = CostIngestionResult(
            start_date=start_date,
            end_date=end_date,
            granularity=norm_gran,
        )

        returned_dates: Set[date] = set()
        next_token: Optional[str] = None

        while True:
            request_kwargs: Dict[str, Any] = {
                "TimePeriod": {
                    "Start": start_date.isoformat(),
                    "End": end_date.isoformat(),
                },
                "Granularity": norm_gran,
                "Metrics": ["UnblendedCost", "AmortizedCost"],
                "GroupBy": [
                    {"Type": "DIMENSION", "Key": "SERVICE"},
                    {"Type": "DIMENSION", "Key": "REGION"},
                ],
            }
            if next_token:
                request_kwargs["NextPageToken"] = next_token

            try:
                response = self.client.get_cost_and_usage(**request_kwargs)
            except ClientError as exc:
                self._map_ce_client_error(exc)
            except (EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError) as exc:
                raise AWSConnectionError("Network timeout or unreachable endpoint contacting AWS Cost Explorer.") from exc
            except BotoCoreError as exc:
                raise AWSDiscoveryError(
                    f"AWS SDK error querying Cost Explorer: {str(exc)}",
                    code="BOTOCORE_COST_ERROR",
                    service="ce",
                    region=self.CE_REGION,
                ) from exc

            if not isinstance(response, dict) or "ResultsByTime" not in response:
                raise AWSDiscoveryError(
                    "Invalid Cost Explorer API response payload: missing ResultsByTime.",
                    code="INVALID_COST_RESPONSE",
                    service="ce",
                    region=self.CE_REGION,
                )

            ingestion.pages_fetched += 1
            results_by_time = response.get("ResultsByTime") or []

            for bucket in results_by_time:
                ingestion.buckets_received += 1
                tp = bucket.get("TimePeriod") or {}
                b_start_str = tp.get("Start")
                b_end_str = tp.get("End")
                if not b_start_str or not b_end_str:
                    raise AWSDiscoveryError(
                        "Cost Explorer time bucket missing Start/End boundaries.",
                        code="INVALID_TIME_BUCKET",
                        service="ce",
                        region=self.CE_REGION,
                    )

                b_start = date.fromisoformat(str(b_start_str))
                b_end = date.fromisoformat(str(b_end_str))
                returned_dates.add(b_start)
                estimated = bool(bucket.get("Estimated", False))

                groups = bucket.get("Groups") or []
                if groups:
                    for grp in groups:
                        keys = grp.get("Keys") or []
                        service_name = (keys[0] if len(keys) >= 1 and keys[0] else "Unattributed").strip()
                        raw_region = (keys[1] if len(keys) >= 2 and keys[1] else "").strip()
                        region_name = (
                            "unattributed"
                            if not raw_region or raw_region.lower() in ("noregion", "none")
                            else raw_region
                        )

                        metrics = grp.get("Metrics") or {}
                        unblended = metrics.get("UnblendedCost") or {}
                        amortized = metrics.get("AmortizedCost")
                        currency = str(unblended.get("Unit") or (amortized or {}).get("Unit") or "USD").upper()
                        unblended_val = _to_decimal(unblended.get("Amount", "0")) if unblended else Decimal("0.000000")
                        amortized_val = _to_decimal(amortized["Amount"]) if isinstance(amortized, dict) and "Amount" in amortized else None

                        ingestion.currencies.add(currency)
                        ingestion.records.append({
                            "billing_period_start": b_start,
                            "billing_period_end": b_end,
                            "usage_date": b_start,
                            "granularity": norm_gran,
                            "service": service_name[:255],
                            "region": region_name[:64],
                            "usage_type": "ALL",
                            "currency": currency[:10],
                            "unblended_cost": unblended_val,
                            "amortized_cost": amortized_val,
                            "estimated": estimated,
                            "source": "aws_cost_explorer",
                        })
                else:
                    # Explicit AWS zero/ungrouped Total bucket returned for a valid time window
                    total_metrics = bucket.get("Total") or {}
                    if isinstance(total_metrics, dict) and "UnblendedCost" in total_metrics:
                        unblended = total_metrics["UnblendedCost"] or {}
                        amortized = total_metrics.get("AmortizedCost")
                        currency = str(unblended.get("Unit") or (amortized or {}).get("Unit") or "USD").upper()
                        unblended_val = _to_decimal(unblended.get("Amount", "0"))
                        amortized_val = _to_decimal(amortized["Amount"]) if isinstance(amortized, dict) and "Amount" in amortized else None
                        ingestion.currencies.add(currency)
                        ingestion.records.append({
                            "billing_period_start": b_start,
                            "billing_period_end": b_end,
                            "usage_date": b_start,
                            "granularity": norm_gran,
                            "service": "Unattributed",
                            "region": "unattributed",
                            "usage_type": "ALL",
                            "currency": currency[:10],
                            "unblended_cost": unblended_val,
                            "amortized_cost": amortized_val,
                            "estimated": estimated,
                            "source": "aws_cost_explorer",
                        })

            next_token = response.get("NextPageToken")
            if not next_token:
                break

        # Detect missing dates (gaps NOT returned by Cost Explorer) without synthesizing $0.00
        if norm_gran == "DAILY":
            expected: List[date] = []
            cur = start_date
            while cur < end_date:
                expected.append(cur)
                cur += timedelta(days=1)
        else:
            expected = _month_starts_in_range(start_date, end_date)

        ingestion.missing_dates = [d.isoformat() for d in expected if d not in returned_dates]
        return ingestion

    def _map_ce_client_error(self, exc: ClientError) -> None:
        error_info = exc.response.get("Error", {}) if hasattr(exc, "response") else {}
        error_code = error_info.get("Code", "UnknownError")
        error_msg = error_info.get("Message", "Cost Explorer API error.")

        if error_code in ("LimitExceededException", "Throttling", "ThrottlingException", "RequestLimitExceeded"):
            raise AWSThrottlingError(
                f"AWS Cost Explorer rate limit exceeded ({error_code}).",
                code=error_code,
            ) from exc
        if error_code in ("DataUnavailableException", "BillExpirationException"):
            raise AWSDiscoveryError(
                f"AWS Cost Explorer historical data unavailable ({error_code}): {error_msg}",
                code="COST_DATA_UNAVAILABLE",
                service="ce",
                region=self.CE_REGION,
            ) from exc
        if error_code in ("ValidationException", "InvalidNextTokenException"):
            raise AWSValidationError(
                f"AWS Cost Explorer rejected query parameters ({error_code}): {error_msg}",
                code=error_code,
            ) from exc
        if error_code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            raise AWSAuthError(
                "Access denied for AWS ce:GetCostAndUsage. Verify Cost Explorer opt-in and IAM permissions.",
                code=error_code,
            ) from exc

        handle_aws_client_error(exc, "ce", "get_cost_and_usage", self.CE_REGION)
