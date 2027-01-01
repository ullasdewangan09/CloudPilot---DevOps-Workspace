"""
CloudPilot — Phase 3C.4 Automated Test Suite
Cloud Cost Intelligence & FinOps Engine Tests.

Covers:
1. AWS Cost Explorer Ingestion (pagination, zero-cost vs missing dates, currency, date validation, AccessDenied, throttling, network errors)
2. Cost Persistence & Reliability (idempotency, duplicate prevention, partial/failed job states, worker claim/retry/orphan recovery, lease loss rollback, non-blocking alongside resource sync)
3. Cost Analytics (daily/monthly sums, service/region breakdown, multi-currency safety, trends with zero/missing baselines)
4. Budgets (normal, warning, critical, exceeded, currency_mismatch, disabled, linear run-rate projection, CRUD & thresholds)
5. Anomaly Detection (normal variance, spike detection, insufficient history <7d, missing dates, zero baseline)
6. Recommendations (high-spend service, anomaly, budget risk, unsupported utilization/CUR disclosure)
7. REST APIs, RBAC, Tenant/Account Isolation, Pagination/Filters, Secret Protection & Redis Cache / Offline Fallback
"""

import uuid
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.core.cache import cache_manager
from app.core.security import encrypt_credential
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    Budget,
    BudgetStatus,
    CloudCostRecord,
    CloudSyncJob,
    CostGranularity,
    CostSyncJob,
    SyncStatus,
    SyncType,
)
from app.providers.aws.cost_explorer import CostExplorerIngestionClient
from app.providers.aws.session import (
    AWSAuthError,
    AWSConnectionError,
    AWSDiscoveryError,
    AWSSessionManager,
    AWSThrottlingError,
    AWSValidationError,
)
from app.services.finops import (
    BudgetService,
    CostAnalyticsService,
    CostAnomalyDetector,
    CostIngestionEngine,
    CostSyncJobQueue,
    FinOpsRecommendationEngine,
    sanitize_cost_error,
)
from app.services.resource_sync import ConcurrentSyncError, LeaseLostError, ResourceSyncEngine
from app.workers.sync_worker import CloudSyncWorker
from tests.test_redis_cache import FakeRedis, fake_redis  # noqa: F401


# ── Fixtures & Helpers ───────────────────────────────────────────────────────

@pytest.fixture
def finops_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="FinOps AWS Account",
        account_id="123456789012",
        default_region="us-east-1",
        role_arn=encrypt_credential("arn:aws:iam::123456789012:role/CloudPilotFinOpsRole"),
        external_id=encrypt_credential("super-secret-finops-ext-id"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


@pytest.fixture
def second_finops_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Second FinOps Account",
        account_id="888877776666",
        default_region="us-west-2",
        role_arn=encrypt_credential("arn:aws:iam::888877776666:role/SecondFinOpsRole"),
        external_id=encrypt_credential("second-secret-finops-ext-id"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


@pytest.fixture
def mock_sts():
    with patch.object(AWSSessionManager, "assume_role") as mock_assume:
        mock_assume.return_value = {
            "account_id": "123456789012",
            "assumed_role_arn": "arn:aws:iam::123456789012:role/CloudPilotFinOpsRole",
            "user_id": "AROAEXAMPLE:CloudPilot",
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "status": "active",
        }
        yield mock_assume


def _seed_daily_cost(
    db,
    account: CloudAccount,
    usage_date: date,
    service: str,
    unblended: str,
    region: str = "us-east-1",
    currency: str = "USD",
    amortized: str = None,
    estimated: bool = False,
):
    row = CloudCostRecord(
        cloud_account_id=account.id,
        workspace_id=account.workspace_id,
        billing_period_start=usage_date,
        billing_period_end=usage_date + timedelta(days=1),
        usage_date=usage_date,
        granularity=CostGranularity.DAILY.value,
        service=service,
        region=region,
        usage_type="ALL",
        currency=currency,
        unblended_cost=Decimal(unblended),
        amortized_cost=Decimal(amortized) if amortized is not None else Decimal(unblended),
        estimated=estimated,
        source="aws_cost_explorer",
    )
    db.add(row)
    db.flush()
    return row


# ==============================================================================
# 1. AWS COST EXPLORER INGESTION TESTS
# ==============================================================================

def test_cost_explorer_pagination_zero_cost_missing_dates_and_currency():
    """Verify multi-page Cost Explorer parsing, EUR currency, NoRegion->unattributed, $0 buckets, and missing_dates."""
    mock_sm = MagicMock(spec=AWSSessionManager)
    mock_sm.is_expired.return_value = False
    mock_ce = MagicMock()
    mock_sm.get_client.return_value = mock_ce

    # Date range: Dec 1..Dec 4 (exclusive end Dec 5 -> expects 1,2,3,4; Dec 3 omitted -> missing!)
    page1 = {
        "ResultsByTime": [
            {
                "TimePeriod": {"Start": "2026-12-01", "End": "2026-12-02"},
                "Estimated": False,
                "Groups": [
                    {
                        "Keys": ["Amazon EC2", "us-east-1"],
                        "Metrics": {
                            "UnblendedCost": {"Amount": "12.345678", "Unit": "EUR"},
                            "AmortizedCost": {"Amount": "10.000000", "Unit": "EUR"},
                        },
                    },
                    {
                        "Keys": ["AWS Support", "NoRegion"],
                        "Metrics": {
                            "UnblendedCost": {"Amount": "5.00", "Unit": "EUR"},
                        },
                    },
                ],
            },
            {
                # Valid $0.00 bucket returned explicitly by Cost Explorer
                "TimePeriod": {"Start": "2026-12-02", "End": "2026-12-03"},
                "Estimated": False,
                "Groups": [],
                "Total": {
                    "UnblendedCost": {"Amount": "0", "Unit": "EUR"},
                },
            },
        ],
        "NextPageToken": "page-2-token",
    }
    page2 = {
        "ResultsByTime": [
            {
                "TimePeriod": {"Start": "2026-12-04", "End": "2026-12-05"},
                "Estimated": True,
                "Groups": [
                    {
                        "Keys": ["Amazon S3", ""],
                        "Metrics": {
                            "UnblendedCost": {"Amount": "2.50", "Unit": "EUR"},
                        },
                    }
                ],
            }
        ]
    }
    mock_ce.get_cost_and_usage.side_effect = [page1, page2]

    client = CostExplorerIngestionClient(mock_sm)
    res = client.fetch_cost_and_usage(date(2026, 12, 1), date(2026, 12, 5), "DAILY")

    mock_sm.get_client.assert_called_with("ce", region_name="us-east-1")
    assert res.pages_fetched == 2
    assert res.buckets_received == 3
    assert res.currencies == {"EUR"}
    assert res.missing_dates == ["2026-12-03"]  # Missing date tracked honestly, NOT fabricated as $0!
    assert len(res.records) == 4
    assert res.records[0]["unblended_cost"] == Decimal("12.345678")
    assert res.records[1]["region"] == "unattributed"
    assert res.records[2]["unblended_cost"] == Decimal("0.000000")
    assert res.records[3]["estimated"] is True


def test_cost_explorer_validation_and_api_errors():
    """Verify date validation plus AccessDenied, LimitExceeded, DataUnavailable, and network mapping."""
    mock_sm = MagicMock(spec=AWSSessionManager)
    mock_sm.is_expired.return_value = False
    mock_ce = MagicMock()
    mock_sm.get_client.return_value = mock_ce
    client = CostExplorerIngestionClient(mock_sm)

    # Invalid dates
    with pytest.raises(AWSValidationError):
        client.fetch_cost_and_usage(date(2026, 12, 10), date(2026, 12, 10))
    with pytest.raises(AWSValidationError):
        client.fetch_cost_and_usage(date(2025, 1, 1), date(2026, 6, 1))

    # AccessDeniedException -> AWSAuthError
    mock_ce.get_cost_and_usage.side_effect = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "Not authorized"}}, "GetCostAndUsage"
    )
    with pytest.raises(AWSAuthError):
        client.fetch_cost_and_usage(date(2026, 12, 1), date(2026, 12, 2))

    # LimitExceededException -> AWSThrottlingError
    mock_ce.get_cost_and_usage.side_effect = ClientError(
        {"Error": {"Code": "LimitExceededException", "Message": "Too fast"}}, "GetCostAndUsage"
    )
    with pytest.raises(AWSThrottlingError):
        client.fetch_cost_and_usage(date(2026, 12, 1), date(2026, 12, 2))

    # DataUnavailableException -> AWSDiscoveryError
    mock_ce.get_cost_and_usage.side_effect = ClientError(
        {"Error": {"Code": "DataUnavailableException", "Message": "No history"}}, "GetCostAndUsage"
    )
    with pytest.raises(AWSDiscoveryError):
        client.fetch_cost_and_usage(date(2026, 12, 1), date(2026, 12, 2))

    # EndpointConnectionError -> AWSConnectionError
    mock_ce.get_cost_and_usage.side_effect = EndpointConnectionError(endpoint_url="https://ce.us-east-1.amazonaws.com")
    with pytest.raises(AWSConnectionError):
        client.fetch_cost_and_usage(date(2026, 12, 1), date(2026, 12, 2))


# ==============================================================================
# 2. PERSISTENCE, IDEMPOTENCY & DURABLE WORKER RELIABILITY
# ==============================================================================

def test_cost_persistence_idempotency_unique_constraint_and_partial_status(
    db, finops_account, second_finops_account, mock_sts
):
    """Verify idempotent upsert, DB unique constraint, account isolation, and partial missing_dates status."""
    engine = CostIngestionEngine(db)
    job = engine.create_cost_sync_job(
        finops_account.id, finops_account.workspace_id, date(2026, 12, 1), date(2026, 12, 3)
    )

    resp_partial = {
        "ResultsByTime": [
            {
                "TimePeriod": {"Start": "2026-12-01", "End": "2026-12-02"},
                "Estimated": False,
                "Groups": [
                    {
                        "Keys": ["Amazon EC2", "us-east-1"],
                        "Metrics": {"UnblendedCost": {"Amount": "15.00", "Unit": "USD"}},
                    }
                ],
            }
        ]
    }
    mock_ce = MagicMock()
    mock_ce.get_cost_and_usage.return_value = resp_partial

    with patch.object(AWSSessionManager, "get_client", return_value=mock_ce):
        done_job = engine.execute_cost_sync(job.id)

    assert done_job.status == SyncStatus.PARTIAL_FAILURE.value
    assert done_job.missing_dates == ["2026-12-02"]
    assert done_job.records_ingested == 1

    # Re-ingest updated amount for same date/service/region -> updates cleanly without duplicate row
    resp_full = {
        "ResultsByTime": [
            {
                "TimePeriod": {"Start": "2026-12-01", "End": "2026-12-02"},
                "Estimated": False,
                "Groups": [
                    {
                        "Keys": ["Amazon EC2", "us-east-1"],
                        "Metrics": {"UnblendedCost": {"Amount": "20.50", "Unit": "USD"}},
                    }
                ],
            },
            {
                "TimePeriod": {"Start": "2026-12-02", "End": "2026-12-03"},
                "Estimated": False,
                "Groups": [
                    {
                        "Keys": ["Amazon EC2", "us-east-1"],
                        "Metrics": {"UnblendedCost": {"Amount": "5.25", "Unit": "USD"}},
                    }
                ],
            },
        ]
    }
    mock_ce.get_cost_and_usage.return_value = resp_full
    job2 = engine.create_cost_sync_job(
        finops_account.id, finops_account.workspace_id, date(2026, 12, 1), date(2026, 12, 3)
    )
    with patch.object(AWSSessionManager, "get_client", return_value=mock_ce):
        done_job2 = engine.execute_cost_sync(job2.id)

    assert done_job2.status == SyncStatus.COMPLETED.value
    recs = db.query(CloudCostRecord).filter(CloudCostRecord.cloud_account_id == finops_account.id).all()
    assert len(recs) == 2
    dec1 = next(r for r in recs if r.usage_date == date(2026, 12, 1))
    assert dec1.unblended_cost == Decimal("20.500000")

    # Verify DB unique constraint blocks duplicate insert
    dup = CloudCostRecord(
        cloud_account_id=finops_account.id,
        workspace_id=finops_account.workspace_id,
        billing_period_start=date(2026, 12, 1),
        billing_period_end=date(2026, 12, 2),
        usage_date=date(2026, 12, 1),
        granularity="DAILY",
        service="Amazon EC2",
        region="us-east-1",
        usage_type="ALL",
        currency="USD",
        unblended_cost=Decimal("1.00"),
    )
    db.add(dup)
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()

    # Second account stays completely isolated
    assert db.query(CloudCostRecord).filter(CloudCostRecord.cloud_account_id == second_finops_account.id).count() == 0


def test_worker_cost_queue_retry_orphan_recovery_lease_loss_and_non_blocking(
    db, finops_account, mock_sts
):
    """
    Verify:
    - CostSyncJob executes cleanly alongside a RUNNING resource CloudSyncJob (non-blocking)
    - Throttling schedules retry with exponential backoff, then completes on retry
    - Abandoned cost job with expired heartbeat is recovered cleanly
    - LeaseLoss rolls back cost records without finalizing job
    - Error sanitizer strips secrets/tokens
    """
    assert "[REDACTED_ACCESS_KEY]" in sanitize_cost_error(RuntimeError("AKIAIOSFODNN7EXAMPLE failed"))
    assert "ExternalId=[REDACTED]" in sanitize_cost_error(RuntimeError("ExternalId=secret-123 failed"))

    # Create a RUNNING resource CloudSyncJob on the SAME account -> must NOT block CostSyncJob claiming!
    res_job = ResourceSyncEngine(db).create_sync_job(
        finops_account.id, finops_account.workspace_id, sync_type=SyncType.EC2
    )
    res_job.status = SyncStatus.RUNNING.value
    db.commit()

    cost_engine = CostIngestionEngine(db)
    c_job = cost_engine.create_cost_sync_job(
        finops_account.id, finops_account.workspace_id, date(2026, 12, 1), date(2026, 12, 2)
    )

    claimed = CostSyncJobQueue.claim_next_job(db, "finops-worker-1")
    assert claimed is not None
    assert claimed.id == c_job.id

    # Attempt 1: Throttling -> schedule_retry
    throttled_ce = MagicMock()
    throttled_ce.get_cost_and_usage.side_effect = ClientError(
        {"Error": {"Code": "LimitExceededException", "Message": "Rate limit"}}, "GetCostAndUsage"
    )
    with patch.object(AWSSessionManager, "get_client", return_value=throttled_ce):
        try:
            fenced = CostIngestionEngine(db, worker_id="finops-worker-1", lease_token=claimed.lease_token)
            fenced.execute_cost_sync(claimed.id, raise_on_recoverable=True)
        except Exception as exc:
            CostSyncJobQueue.schedule_retry(
                db, claimed.id, str(exc), worker_id="finops-worker-1", lease_token=claimed.lease_token
            )

    db.refresh(c_job)
    assert c_job.status == SyncStatus.PENDING.value
    assert c_job.retry_count == 1

    # Simulate orphan recovery when worker claims and stalls
    c_job.next_retry_at = datetime.now(timezone.utc)
    db.commit()
    claimed2 = CostSyncJobQueue.claim_next_job(db, "finops-worker-crashed")
    assert claimed2 is not None
    claimed2.heartbeat_at = datetime.now(timezone.utc) - timedelta(seconds=600)
    db.commit()

    recovered = CostSyncJobQueue.recover_abandoned_jobs(db, lease_seconds=60)
    assert recovered == 1
    db.refresh(claimed2)
    assert claimed2.status == SyncStatus.PENDING.value
    assert claimed2.retry_count == 2

    # Lease-loss rollback verification
    claimed2.next_retry_at = datetime.now(timezone.utc)
    db.commit()
    claimed3 = CostSyncJobQueue.claim_next_job(db, "finops-worker-stale")
    stale_ce = MagicMock()
    stale_ce.get_cost_and_usage.return_value = {
        "ResultsByTime": [
            {
                "TimePeriod": {"Start": "2026-12-01", "End": "2026-12-02"},
                "Groups": [{"Keys": ["Amazon S3", "us-east-1"], "Metrics": {"UnblendedCost": {"Amount": "9.00", "Unit": "USD"}}}],
            }
        ]
    }
    stale_engine = CostIngestionEngine(db, worker_id="finops-worker-stale", lease_token=claimed3.lease_token)
    with patch.object(AWSSessionManager, "get_client", return_value=stale_ce), \
         patch.object(stale_engine, "_verify_lease_ownership", side_effect=[None, LeaseLostError("Stolen")]):
        with pytest.raises(LeaseLostError):
            stale_engine.execute_cost_sync(claimed3.id)

    assert db.query(CloudCostRecord).filter(CloudCostRecord.cloud_account_id == finops_account.id).count() == 0

    # Finally run CloudSyncWorker.run_once_cost() to completion
    db.execute(
        text("UPDATE cost_sync_jobs SET status = 'pending', lease_token = NULL, worker_id = NULL, heartbeat_at = NULL WHERE id = :jid"),
        {"jid": claimed3.id},
    )
    db.commit()
    worker = CloudSyncWorker(worker_id="finops-worker-ok", session_factory=lambda: db)
    with patch.object(AWSSessionManager, "get_client", return_value=stale_ce), \
         patch.object(db, "close"):
        finished = worker.run_once_cost()
    assert finished is not None
    assert finished.status == SyncStatus.COMPLETED.value
    assert db.query(CloudCostRecord).filter(CloudCostRecord.cloud_account_id == finops_account.id).count() == 1


# ==============================================================================
# 3. ANALYTICS, BUDGETS, ANOMALIES & RECOMMENDATIONS TESTS
# ==============================================================================

def test_analytics_daily_monthly_services_and_trends(db, finops_account):
    """Verify multi-currency aggregation, service/region breakdown, and zero/missing baselines in trends."""
    # Previous period Dec 1..2: $0.00 explicitly recorded for USD
    _seed_daily_cost(db, finops_account, date(2026, 12, 1), "Amazon EC2", "0.00")
    # Current period Dec 8..9: USD + EUR
    _seed_daily_cost(db, finops_account, date(2026, 12, 8), "Amazon EC2", "40.00", region="us-east-1")
    _seed_daily_cost(db, finops_account, date(2026, 12, 8), "Amazon RDS", "10.00", region="us-west-2")
    _seed_daily_cost(db, finops_account, date(2026, 12, 9), "Amazon EC2", "50.00", region="unattributed")
    _seed_daily_cost(db, finops_account, date(2026, 12, 9), "Amazon S3", "20.00", region="eu-west-1", currency="EUR")
    db.commit()

    summary = CostAnalyticsService.get_cost_summary(
        db, finops_account.workspace_id, date(2026, 12, 8), date(2026, 12, 9)
    )
    assert summary.has_data is True
    cur_map = {c.currency: c.unblended_cost for c in summary.currency_totals}
    assert cur_map["USD"] == "100.000000"
    assert cur_map["EUR"] == "20.000000"

    services = CostAnalyticsService.get_service_breakdown(
        db, finops_account.workspace_id, date(2026, 12, 8), date(2026, 12, 9), currency="USD"
    )
    assert services.items[0].service == "Amazon EC2"
    assert services.items[0].share_percent == 90.0

    # Trends: Dec 8..9 (prev_start = Dec 6..7 -> no baseline) vs Dec 2..3 (prev_start = Nov 30..Dec 1 -> zero baseline!)
    trends_no_base = CostAnalyticsService.get_cost_trends(
        db, finops_account.workspace_id, date(2026, 12, 8), date(2026, 12, 9), currency="USD"
    )
    assert trends_no_base.trends_by_currency[0].trend_status == "no_baseline"
    assert trends_no_base.trends_by_currency[0].percentage_change is None

    _seed_daily_cost(db, finops_account, date(2026, 12, 2), "Amazon EC2", "25.00")
    db.commit()
    trends_zero_base = CostAnalyticsService.get_cost_trends(
        db, finops_account.workspace_id, date(2026, 12, 2), date(2026, 12, 3), currency="USD"
    )
    assert trends_zero_base.trends_by_currency[0].trend_status == "zero_baseline"
    assert trends_zero_base.trends_by_currency[0].percentage_change is None


def test_budgets_statuses_currency_mismatch_disabled_and_projection(db, finops_account):
    """Verify normal, warning, critical, exceeded, currency_mismatch, disabled, and run-rate projection."""
    # Seed 4 days in Dec 2026 totaling $85.00 USD
    for day_num, amt in [(1, "20.00"), (2, "20.00"), (3, "20.00"), (4, "25.00")]:
        _seed_daily_cost(db, finops_account, date(2026, 12, day_num), "Amazon EC2", amt)
    db.commit()

    def _mk_budget(name, amt, currency="USD", enabled=True):
        b = Budget(
            workspace_id=finops_account.workspace_id,
            cloud_account_id=finops_account.id,
            budget_name=name,
            amount=Decimal(amt),
            currency=currency,
            period="monthly",
            threshold_percent=Decimal("80.00"),
            critical_threshold_percent=Decimal("95.00"),
            enabled=enabled,
        )
        db.add(b)
        db.flush()
        return b

    b_norm = BudgetService.evaluate_budget(db, _mk_budget("Normal", "200.00"), as_of_date=date(2026, 12, 4))
    assert b_norm.status == BudgetStatus.NORMAL.value
    assert b_norm.projected_spend is not None  # >= 3 days observed!

    b_warn = BudgetService.evaluate_budget(db, _mk_budget("Warning", "100.00"), as_of_date=date(2026, 12, 4))
    assert b_warn.status == BudgetStatus.WARNING.value  # 85% >= 80%

    b_crit = BudgetService.evaluate_budget(db, _mk_budget("Critical", "88.00"), as_of_date=date(2026, 12, 4))
    assert b_crit.status == BudgetStatus.CRITICAL.value  # 96.59% >= 95%

    b_exc = BudgetService.evaluate_budget(db, _mk_budget("Exceeded", "80.00"), as_of_date=date(2026, 12, 4))
    assert b_exc.status == BudgetStatus.EXCEEDED.value  # 106.25% >= 100%

    b_cur = BudgetService.evaluate_budget(db, _mk_budget("Euro", "100.00", currency="EUR"), as_of_date=date(2026, 12, 4))
    assert b_cur.status == BudgetStatus.CURRENCY_MISMATCH.value
    assert b_cur.projected_spend is None

    b_dis = BudgetService.evaluate_budget(db, _mk_budget("Disabled", "100.00", enabled=False), as_of_date=date(2026, 12, 4))
    assert b_dis.status == BudgetStatus.DISABLED.value


def test_anomalies_and_recommendations_edge_cases(db, finops_account):
    """Verify rolling anomaly detector (normal, spike, <7d history, missing dates, $0 baseline) and advisory recs."""
    # Seed 8 historical days (Dec 1..8, omitting Dec 4 to verify missing date safety) at ~$10/day
    for d_num, amt in [(1, "10.00"), (2, "10.50"), (3, "9.50"), (5, "10.00"), (6, "10.20"), (7, "9.80"), (8, "10.00")]:
        _seed_daily_cost(db, finops_account, date(2026, 12, d_num), "Amazon EC2", amt)

    # Normal day Dec 9 ($11.00) -> NO anomaly
    _seed_daily_cost(db, finops_account, date(2026, 12, 9), "Amazon EC2", "11.00")
    # Spike day Dec 10 ($65.00 vs ~$10 baseline) -> CRITICAL/HIGH anomaly!
    _seed_daily_cost(db, finops_account, date(2026, 12, 10), "Amazon EC2", "65.00")

    # Zero-baseline service for 7 days ($0.00) then $25.00 spike on Dec 10
    for d_num in range(1, 8):
        _seed_daily_cost(db, finops_account, date(2026, 12, d_num), "AWS Lambda", "0.00")
    _seed_daily_cost(db, finops_account, date(2026, 12, 10), "AWS Lambda", "25.00")

    # Insufficient history service (only 3 days before spike) -> must NOT trigger anomaly
    for d_num in (7, 8, 9):
        _seed_daily_cost(db, finops_account, date(2026, 12, d_num), "Amazon S3", "1.00")
    _seed_daily_cost(db, finops_account, date(2026, 12, 10), "Amazon S3", "50.00")
    db.commit()

    anom_resp = CostAnomalyDetector.detect_anomalies(
        db, finops_account.workspace_id, date(2026, 12, 9), date(2026, 12, 10)
    )
    assert anom_resp.total == 2  # EC2 + Lambda on Dec 10; Dec 9 normal & S3 insufficient history excluded!
    svcs = {a.service: a for a in anom_resp.items}
    assert "Amazon EC2" in svcs
    assert svcs["Amazon EC2"].severity == "critical"
    assert svcs["AWS Lambda"].deviation_percent is None

    recs = FinOpsRecommendationEngine.generate_recommendations(
        db, finops_account.workspace_id, date(2026, 12, 1), date(2026, 12, 10)
    )
    rule_ids = {r.rule_id for r in recs.items}
    assert "FIN-001" in rule_ids  # EC2 > 40% share & >= $50
    assert "FIN-002" in rule_ids  # Anomalies surfaced
    assert len(recs.unsupported_checks) == 2  # Discloses missing CloudWatch & CUR cleanly


# ==============================================================================
# 4. APIs, RBAC, TENANT ISOLATION & REDIS CACHE FALLBACK
# ==============================================================================

def test_finops_apis_rbac_isolation_budget_crud_and_redis_cache(
    client, db, test_user, other_user, finops_account, second_finops_account, mock_sts, fake_redis
):
    """Verify all Phase 3C.4 REST endpoints, RBAC enforcement, cross-workspace isolation, 409 sync guard, and Redis fallback."""
    _seed_daily_cost(db, finops_account, date(2026, 12, 1), "Amazon EC2", "35.00")
    db.commit()

    # 1. Unauthenticated -> 401
    assert client.get(f"/api/v1/cloud/costs/summary?workspace_id={finops_account.workspace_id}").status_code == 401
    assert client.post(f"/api/v1/cloud/accounts/{finops_account.id}/costs/sync").status_code == 401

    # 2. Non-member -> 403 across all endpoints
    for url in (
        f"/api/v1/cloud/costs/summary?workspace_id={finops_account.workspace_id}",
        f"/api/v1/cloud/costs/daily?workspace_id={finops_account.workspace_id}",
        f"/api/v1/cloud/costs/monthly?workspace_id={finops_account.workspace_id}",
        f"/api/v1/cloud/costs/services?workspace_id={finops_account.workspace_id}",
        f"/api/v1/cloud/costs/trends?workspace_id={finops_account.workspace_id}",
        f"/api/v1/cloud/costs/anomalies?workspace_id={finops_account.workspace_id}",
        f"/api/v1/cloud/costs/recommendations?workspace_id={finops_account.workspace_id}",
        f"/api/v1/cloud/budgets?workspace_id={finops_account.workspace_id}",
        f"/api/v1/cloud/accounts/{finops_account.id}/costs/sync/jobs",
    ):
        assert client.get(url, headers=other_user["headers"]).status_code == 403

    # 3. Grant viewer role -> GET endpoints succeed (200), write operations blocked (403)
    db.execute(
        text("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (:ws, :uid, 'viewer')"),
        {"ws": finops_account.workspace_id, "uid": other_user["id"]},
    )
    db.commit()

    assert client.post(
        f"/api/v1/cloud/accounts/{finops_account.id}/costs/sync",
        headers=other_user["headers"],
        json={"start_date": "2026-12-01", "end_date": "2026-12-10"},
    ).status_code == 403
    assert client.post(
        "/api/v1/cloud/budgets",
        headers=other_user["headers"],
        json={"workspace_id": str(finops_account.workspace_id), "budget_name": "Blocked", "amount": "100"},
    ).status_code == 403

    for url in (
        f"/api/v1/cloud/costs/summary?workspace_id={finops_account.workspace_id}&start_date=2026-12-01&end_date=2026-12-10",
        f"/api/v1/cloud/costs/daily?workspace_id={finops_account.workspace_id}&start_date=2026-12-01&end_date=2026-12-10",
        f"/api/v1/cloud/costs/monthly?workspace_id={finops_account.workspace_id}&start_date=2026-12-01&end_date=2026-12-10",
        f"/api/v1/cloud/costs/services?workspace_id={finops_account.workspace_id}&start_date=2026-12-01&end_date=2026-12-10",
        f"/api/v1/cloud/costs/trends?workspace_id={finops_account.workspace_id}&start_date=2026-12-01&end_date=2026-12-10",
        f"/api/v1/cloud/costs/anomalies?workspace_id={finops_account.workspace_id}&start_date=2026-12-01&end_date=2026-12-10",
        f"/api/v1/cloud/costs/recommendations?workspace_id={finops_account.workspace_id}&start_date=2026-12-01&end_date=2026-12-10",
        f"/api/v1/cloud/budgets?workspace_id={finops_account.workspace_id}",
        f"/api/v1/cloud/accounts/{finops_account.id}/costs/sync/jobs",
    ):
        r = client.get(url, headers=other_user["headers"])
        assert r.status_code == 200, f"Unexpected {r.status_code} for {url}: {r.text}"
        assert "super-secret-finops-ext-id" not in r.text

    # 4. Owner Budget CRUD + Cache Hit/Miss/Bypass + Invalidation + Redis Offline Fallback
    fake_redis.data.clear()
    sum_url = f"/api/v1/cloud/costs/summary?workspace_id={finops_account.workspace_id}&start_date=2026-12-01&end_date=2026-12-10"
    assert client.get(sum_url, headers=test_user["headers"]).status_code == 200
    assert len(fake_redis.data) == 1
    assert client.get(f"{sum_url}&bypass_cache=true", headers=test_user["headers"]).status_code == 200

    b_create = client.post(
        "/api/v1/cloud/budgets",
        headers=test_user["headers"],
        json={
            "workspace_id": str(finops_account.workspace_id),
            "cloud_account_id": str(finops_account.id),
            "budget_name": "Monthly AWS Cap",
            "amount": "100.00",
            "currency": "USD",
            "threshold_percent": "80",
            "critical_threshold_percent": "95",
        },
    )
    assert b_create.status_code == 201
    budget_id = b_create.json()["id"]

    # Viewer cannot PATCH or DELETE budget -> 403
    assert client.patch(
        f"/api/v1/cloud/budgets/{budget_id}",
        headers=other_user["headers"],
        json={"amount": "200.00"},
    ).status_code == 403
    assert client.delete(f"/api/v1/cloud/budgets/{budget_id}", headers=other_user["headers"]).status_code == 403

    b_patch = client.patch(
        f"/api/v1/cloud/budgets/{budget_id}",
        headers=test_user["headers"],
        json={"amount": "50.00", "enabled": True},
    )
    assert b_patch.status_code == 200
    assert b_patch.json()["amount"] == "50.000000"
    assert client.get(f"/api/v1/cloud/budgets/{budget_id}", headers=other_user["headers"]).status_code == 200
    assert client.delete(f"/api/v1/cloud/budgets/{budget_id}", headers=test_user["headers"]).status_code == 204
    assert client.get(f"/api/v1/cloud/budgets/{budget_id}", headers=test_user["headers"]).status_code == 404

    # 5. Owner enqueues durable cost sync -> 202 Accepted; active RUNNING job -> 409 Conflict
    enqueue = client.post(
        f"/api/v1/cloud/accounts/{finops_account.id}/costs/sync",
        headers=test_user["headers"],
        json={"start_date": "2026-12-01", "end_date": "2026-12-05", "granularity": "DAILY"},
    )
    assert enqueue.status_code == 202
    cjob_id = enqueue.json()["job_id"]
    assert enqueue.json()["status"] == "pending"
    assert client.get(
        f"/api/v1/cloud/accounts/{finops_account.id}/costs/sync/jobs/{cjob_id}",
        headers=other_user["headers"],
    ).status_code == 200

    # Mark job RUNNING and confirm 409 overlap guard
    db.execute(text("UPDATE cost_sync_jobs SET status = 'running' WHERE id = :jid"), {"jid": cjob_id})
    db.commit()
    assert client.post(
        f"/api/v1/cloud/accounts/{finops_account.id}/costs/sync",
        headers=test_user["headers"],
        json={"start_date": "2026-12-01", "end_date": "2026-12-05"},
    ).status_code == 409

    # 6. Cross-workspace account probing -> 404; invalid currency -> 422
    ws_b = uuid.uuid4()
    db.execute(
        text("INSERT INTO workspaces (id, owner_id, name, environment, is_active) VALUES (:id, :uid, 'FinOpsProbe', 'dev', TRUE)"),
        {"id": ws_b, "uid": other_user["id"]},
    )
    db.execute(
        text("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (:ws, :uid, 'owner')"),
        {"ws": ws_b, "uid": other_user["id"]},
    )
    db.commit()
    assert client.get(
        f"/api/v1/cloud/costs/summary?workspace_id={ws_b}&cloud_account_id={finops_account.id}",
        headers=other_user["headers"],
    ).status_code == 404
    assert client.get(
        f"/api/v1/cloud/costs/summary?workspace_id={finops_account.workspace_id}&currency=US1",
        headers=test_user["headers"],
    ).status_code == 422

    # 7. Redis offline fallback -> seamless 200 from PostgreSQL
    cache_manager._client = None
    cache_manager._is_connected = False
    offline_sum = client.get(sum_url, headers=test_user["headers"])
    assert offline_sum.status_code == 200
    assert offline_sum.json()["has_data"] is True
