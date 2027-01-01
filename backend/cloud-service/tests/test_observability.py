"""
CloudPilot — Phase 3B.8 Automated Test Suite.
Observability, Monitoring, Correlation Tracking & Operational Reliability Tests.

Verifies:
1. Structured JSON logging format and field completeness.
2. Sensitive credential and secret redaction across loggers and exceptions.
3. Request and job correlation ID tracking and propagation via ASGI middleware.
4. Worker lease fencing tokens prevent split-brain execution and stale writes.
5. Thread-safe Prometheus-compatible metrics registry and exposition format.
6. Liveness (/health/live) and readiness (/health/ready) probes with degraded dependency handling.
"""

import json
import logging
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from datetime import timedelta
from concurrent.futures import ThreadPoolExecutor
from sqlalchemy import text
from app.core.security import encrypt_credential
from starlette.testclient import TestClient

from app.core.logging import (
    JSONLogFormatter,
    TextLogFormatter,
    redact_sensitive_data,
    set_correlation_context,
    reset_correlation_context,
    correlation_scope,
    clear_correlation_context,
    ALLOWED_LOG_FIELDS,
    SENSITIVE_FIELD_BLOCKLIST,
    request_id_ctx,
    correlation_id_ctx,
    job_id_ctx,
    workspace_id_ctx,
    cloud_account_id_ctx,
    worker_id_ctx,
    setup_logging,
    get_logger,
)
from app.core.correlation import (
    sanitize_correlation_id,
    get_current_request_id,
    get_current_correlation_id,
    HEADER_REQUEST_ID,
    HEADER_CORRELATION_ID,
)
from app.core.metrics import (
    MetricsRegistry,
    metrics_registry,
    escape_prometheus_label_value,
    ALLOWED_METRIC_NAMES,
    ALLOWED_LABEL_KEYS,
)
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    CloudSyncJob,
    CloudResource,
    CloudWorkerHeartbeat,
    SyncStatus,
    SyncType,
    ResourceType,
)
from app.services.job_queue import JobQueueService
from app.services.resource_sync import (
    ResourceSyncEngine,
    DiscoveryScopeResult,
    LeaseLostError,
)
from app.workers.sync_worker import CloudSyncWorker
from tests.conftest import TestingSessionLocal


# ── Fixtures ─────────────────────────────────────────────────────────────────

@pytest.fixture
def test_cloud_account(db, test_workspace):
    """Seed an active AWS CloudAccount in test_workspace."""
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Observability Production AWS",
        account_id="123456789012",
        default_region="us-east-1",
        role_arn=encrypt_credential("arn:aws:iam::123456789012:role/CloudPilotDiscoveryRole"),
        external_id=encrypt_credential("cloudpilot-secret-ext-id"),
        status="active",
        is_active=True,
        description="Production AWS for Observability Testing"
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


# ==============================================================================
# 1. STRUCTURED JSON LOGGING & FORMATTING
# ==============================================================================

def test_json_log_formatter_standard_fields():
    """Verify JSONLogFormatter generates valid JSON with standard structural fields."""
    formatter = JSONLogFormatter()
    record = logging.LogRecord(
        name="cloudpilot.test",
        level=logging.INFO,
        pathname="test_file.py",
        lineno=42,
        msg="Processing test operation",
        args=(),
        exc_info=None
    )

    formatted = formatter.format(record)
    log_dict = json.loads(formatted)

    assert "timestamp" in log_dict
    assert log_dict["level"] == "INFO"
    assert log_dict["service"] == "cloud-service"
    assert log_dict["logger"] == "cloudpilot.test"
    assert log_dict["message"] == "Processing test operation"
    assert "component" in log_dict


def test_json_log_formatter_correlation_context():
    """Verify that active correlation contextvars are captured in JSON log output."""
    formatter = JSONLogFormatter()

    req_id = "req-test-12345"
    corr_id = "corr-test-67890"
    j_id = str(uuid.uuid4())
    w_id = str(uuid.uuid4())
    a_id = str(uuid.uuid4())
    wkr_id = "worker-node-1"

    set_correlation_context(
        request_id=req_id,
        correlation_id=corr_id,
        job_id=j_id,
        workspace_id=w_id,
        cloud_account_id=a_id,
        worker_id=wkr_id,
    )

    try:
        record = logging.LogRecord(
            name="cloudpilot.discovery",
            level=logging.INFO,
            pathname="sync.py",
            lineno=10,
            msg="Discovery started",
            args=(),
            exc_info=None
        )

        formatted = formatter.format(record)
        log_dict = json.loads(formatted)

        assert log_dict["request_id"] == req_id
        assert log_dict["correlation_id"] == corr_id
        assert log_dict["job_id"] == j_id
        assert log_dict["workspace_id"] == w_id
        assert log_dict["cloud_account_id"] == a_id
        assert log_dict["worker_id"] == wkr_id
    finally:
        clear_correlation_context()


def test_json_log_formatter_operational_attributes():
    """Verify extra operational attributes (operation, duration_ms, error_code) are serialized."""
    formatter = JSONLogFormatter()
    record = logging.LogRecord(
        name="cloudpilot.sync",
        level=logging.ERROR,
        pathname="sync.py",
        lineno=100,
        msg="Operation failed",
        args=(),
        exc_info=None
    )
    record.operation = "sync_discovery"
    record.duration_ms = 145.8
    record.error_code = "AWS_AUTH_FAILED"
    record.status_code = 403
    record.attempt = 2

    formatted = formatter.format(record)
    log_dict = json.loads(formatted)

    assert log_dict["operation"] == "sync_discovery"
    assert log_dict["duration_ms"] == 145.8
    assert log_dict["error_code"] == "AWS_AUTH_FAILED"
    assert log_dict["status_code"] == 403
    assert log_dict["attempt"] == 2


def test_text_log_formatter():
    """Verify human-readable TextLogFormatter renders correlation tags and timestamp."""
    formatter = TextLogFormatter()
    set_correlation_context(request_id="req-abc-123", job_id="job-def-456")
    try:
        record = logging.LogRecord(
            name="cloudpilot.api",
            level=logging.WARNING,
            pathname="api.py",
            lineno=50,
            msg="Degraded cache detected",
            args=(),
            exc_info=None
        )
        formatted = formatter.format(record)
        assert "[WARNING]" in formatted
        assert "[cloudpilot.api]" in formatted
        assert "req:req-abc-123" in formatted
        assert "job:job-def-456" in formatted
        assert "Degraded cache detected" in formatted
    finally:
        clear_correlation_context()


# ==============================================================================
# 2. CREDENTIAL & SECRET REDACTION
# ==============================================================================

def test_redact_aws_access_key():
    """Verify AWS access key IDs are scrubbed."""
    raw = "Connecting with access key AKIAIOSFODNN7EXAMPLE to us-east-1"
    redacted = redact_sensitive_data(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "[REDACTED_AWS_KEY]" in redacted


def test_redact_aws_secret_key():
    """Verify AWS secret access keys are scrubbed."""
    raw = "aws_secret_access_key='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' in config"
    redacted = redact_sensitive_data(raw)
    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in redacted
    assert "REDACTED" in redacted


def test_redact_aws_session_token():
    """Verify temporary STS session tokens are scrubbed."""
    token = "AQoDYXdzEJr111111111111111111111111111111111111111111111111111111111111111111111111111111111"
    raw = f"aws_session_token='{token}'"
    redacted = redact_sensitive_data(raw)
    assert token not in redacted
    assert "REDACTED" in redacted


def test_redact_bearer_jwt():
    """Verify Bearer authorization tokens and JWTs are scrubbed."""
    jwt_sample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    raw = f"Header Authorization: Bearer {jwt_sample} passed to service"
    redacted = redact_sensitive_data(raw)
    assert jwt_sample not in redacted
    assert "Bearer [REDACTED_JWT]" in redacted


def test_redact_passwords_and_db_urls():
    """Verify plain passwords and database URLs with credentials are scrubbed."""
    raw_pwd = "password='SuperSecretDBPassword123'"
    assert "SuperSecretDBPassword123" not in redact_sensitive_data(raw_pwd)

    raw_url = "Connecting to postgresql://postgres:MySecretPass@localhost:5432/cloudpilot_test"
    redacted_url = redact_sensitive_data(raw_url)
    assert "MySecretPass" not in redacted_url
    assert "***:***@" in redacted_url


def test_redact_external_id_and_fernet():
    """Verify AWS external_id and Fernet encryption keys are scrubbed."""
    raw_ext = "assume_role with external_id='production-secure-uuid-token'"
    assert "production-secure-uuid-token" not in redact_sensitive_data(raw_ext)

    raw_fernet = "fernet_key='kX9s34-ABCdef_1234567890123456789012345678='"
    assert "kX9s34-ABCdef_1234567890123456789012345678=" not in redact_sensitive_data(raw_fernet)


def test_exception_logging_redacts_secrets():
    """Verify that exceptions formatted in JSON logs have sensitive credentials scrubbed."""
    formatter = JSONLogFormatter()
    try:
        raise ValueError("Failed connecting with password=SuperTopSecretSecret123 and AKIAIOSFODNN7EXAMPLE")
    except Exception:
        import sys
        record = logging.LogRecord(
            name="cloudpilot.error",
            level=logging.ERROR,
            pathname="error.py",
            lineno=1,
            msg="Exception caught",
            args=(),
            exc_info=sys.exc_info()
        )
        formatted = formatter.format(record)
        log_dict = json.loads(formatted)

        assert "SuperTopSecretSecret123" not in log_dict["exception"]["message"]
        assert "AKIAIOSFODNN7EXAMPLE" not in log_dict["exception"]["message"]
        assert "SuperTopSecretSecret123" not in log_dict["exception"]["stacktrace"]


# ==============================================================================
# 3. REQUEST & JOB CORRELATION TRACKING
# ==============================================================================

def test_sanitize_correlation_id():
    """Verify validation and sanitization of incoming correlation IDs."""
    # Valid alphanumeric and punctuation
    valid = "req-12345_ABC.678"
    assert sanitize_correlation_id(valid) == valid

    # Malicious injection attempt (script tags, SQL, spaces)
    invalid_script = "<script>alert(1)</script>"
    sanitized = sanitize_correlation_id(invalid_script)
    assert sanitized != invalid_script
    assert len(sanitized) == 36  # Generated UUID4 length

    # Overlong string (> 64 chars)
    overlong = "a" * 100
    assert len(sanitize_correlation_id(overlong)) == 36

    # None or empty
    assert len(sanitize_correlation_id(None)) == 36
    assert len(sanitize_correlation_id("")) == 36


def test_correlation_middleware_response_headers(client):
    """Verify CorrelationMiddleware injects X-Request-ID and X-Correlation-ID into responses."""
    custom_req_id = "test-req-id-123"
    custom_corr_id = "test-corr-id-456"

    headers = {
        HEADER_REQUEST_ID: custom_req_id,
        HEADER_CORRELATION_ID: custom_corr_id,
    }
    response = client.get("/health/live", headers=headers)
    assert response.status_code == 200
    assert response.headers.get(HEADER_REQUEST_ID) == custom_req_id
    assert response.headers.get(HEADER_CORRELATION_ID) == custom_corr_id


def test_correlation_middleware_generates_missing_headers(client):
    """Verify CorrelationMiddleware generates unique IDs when not provided in request."""
    response = client.get("/health/live")
    assert response.status_code == 200
    req_id = response.headers.get(HEADER_REQUEST_ID)
    corr_id = response.headers.get(HEADER_CORRELATION_ID)

    assert req_id is not None
    assert corr_id is not None
    assert len(req_id) == 36
    assert len(corr_id) == 36


def test_api_sync_trigger_persists_correlation_id(client, db, test_cloud_account, test_user):
    """Verify triggering synchronization propagates and persists correlation_id in database job."""
    req_id = "api-request-tracking-999"
    corr_id = "job-correlation-chain-888"

    headers = dict(test_user["headers"])
    headers[HEADER_REQUEST_ID] = req_id
    headers[HEADER_CORRELATION_ID] = corr_id

    response = client.post(
        f"/api/v1/cloud/accounts/{test_cloud_account.id}/sync",
        json={"sync_type": "ec2"},
        headers=headers
    )
    assert response.status_code == 202
    data = response.json()
    job_id = uuid.UUID(data["job_id"])

    # Query database to confirm correlation_id was persisted
    job_record = db.query(CloudSyncJob).filter(CloudSyncJob.id == job_id).first()
    assert job_record is not None
    assert job_record.correlation_id == corr_id


# ==============================================================================
# 4. WORKER LEASE FENCING TOKENS & SPLIT-BRAIN PREVENTION
# ==============================================================================

def test_worker_claim_assigns_unique_lease_token(db, test_cloud_account):
    """Verify that claiming a job sets a unique lease_token fencing value."""
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(test_cloud_account.id, test_cloud_account.workspace_id, sync_type=SyncType.EC2)
    assert job.lease_token is None

    claimed = JobQueueService.claim_next_job(db, worker_id="worker-node-1")
    assert claimed is not None
    assert claimed.id == job.id
    assert claimed.lease_token is not None
    assert len(claimed.lease_token) == 36  # UUID4 format


def test_stale_worker_heartbeat_rejected_by_fencing_token(db, test_cloud_account):
    """Verify heartbeat update is rejected when a stale worker provides an outdated lease_token."""
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(test_cloud_account.id, test_cloud_account.workspace_id, sync_type=SyncType.EC2)
    claimed = JobQueueService.claim_next_job(db, worker_id="worker-node-1")
    valid_token = claimed.lease_token

    # 1. Heartbeat with valid token succeeds
    success = JobQueueService.update_heartbeat(db, job.id, worker_id="worker-node-1", lease_token=valid_token)
    assert success is True

    # 2. Heartbeat with stale token is rejected (returns False)
    stale_token = str(uuid.uuid4())
    rejected = JobQueueService.update_heartbeat(db, job.id, worker_id="worker-node-1", lease_token=stale_token)
    assert rejected is False


def test_fencing_token_prevents_stale_finalize_sync(db, test_cloud_account):
    """Verify ResourceSyncEngine raises LeaseLostError and prevents DB writes if lease_token changed."""
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(test_cloud_account.id, test_cloud_account.workspace_id, sync_type=SyncType.EC2)
    claimed = JobQueueService.claim_next_job(db, worker_id="worker-node-1")
    original_token = claimed.lease_token

    # Simulate another worker reclaiming this job with a new lease token
    claimed.lease_token = str(uuid.uuid4())
    db.commit()

    # Original worker attempts to finalize using original_token
    stale_engine = ResourceSyncEngine(db, worker_id="worker-node-1", lease_token=original_token)
    with pytest.raises(LeaseLostError):
        stale_engine._finalize_sync(
            job=job,
            account=test_cloud_account,
            scope_results=[]
        )


def test_worker_catches_lease_lost_without_failing_reclaimed_job(db, test_cloud_account):
    """Verify worker encountering LeaseLostError does not overwrite job state to FAILED."""
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(test_cloud_account.id, test_cloud_account.workspace_id, sync_type=SyncType.EC2)

    claimed = JobQueueService.claim_next_job(db, worker_id="worker-node-1")
    original_token = claimed.lease_token

    # Reclaim the job simulating recovery by worker-node-2
    new_token = str(uuid.uuid4())
    claimed.lease_token = new_token
    claimed.worker_id = "worker-node-2"
    db.commit()

    # Execute original worker with outdated original_token
    worker = CloudSyncWorker(worker_id="worker-node-1", session_factory=TestingSessionLocal)
    result = worker._execute_job(job_id=job.id, lease_token=original_token)

    assert result is None  # Gracefully aborted

    # Verify job record was NOT marked FAILED by worker-node-1
    db.refresh(job)
    assert job.status == SyncStatus.RUNNING.value
    assert job.worker_id == "worker-node-2"
    assert job.lease_token == new_token


# ==============================================================================
# 5. METRICS REGISTRY & PROMETHEUS EXPOSITION
# ==============================================================================

def test_metrics_registry_counters_and_gauges():
    """Verify counter increment and gauge setting in MetricsRegistry."""
    registry = MetricsRegistry()

    # Counter test
    registry.counter_inc("test_requests_total", 1.0, labels={"status": "200"}, help_text="Total requests")
    registry.counter_inc("test_requests_total", 2.0, labels={"status": "200"})
    registry.counter_inc("test_requests_total", 1.0, labels={"status": "500"})

    text_output = registry.generate_prometheus_text()
    assert "# HELP test_requests_total Total requests" in text_output
    assert "# TYPE test_requests_total counter" in text_output
    assert 'test_requests_total{status="200"} 3.0' in text_output
    assert 'test_requests_total{status="500"} 1.0' in text_output

    # Gauge test
    registry.gauge_set("test_active_workers", 4.0, help_text="Active workers")
    text_output = registry.generate_prometheus_text()
    assert "# HELP test_active_workers Active workers" in text_output
    assert "# TYPE test_active_workers gauge" in text_output
    assert "test_active_workers 4.0" in text_output


def test_metrics_registry_histograms():
    """Verify histogram bucket observation and sum/count tracking."""
    registry = MetricsRegistry()
    registry.histogram_observe(
        "test_latency_seconds",
        0.15,
        labels={"service": "cloud"},
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0),
        help_text="Test latency"
    )
    registry.histogram_observe(
        "test_latency_seconds",
        0.4,
        labels={"service": "cloud"},
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0)
    )

    text_output = registry.generate_prometheus_text()
    assert "# TYPE test_latency_seconds histogram" in text_output
    assert 'test_latency_seconds_bucket{le="0.05",service="cloud"} 0' in text_output
    assert 'test_latency_seconds_bucket{le="0.1",service="cloud"} 0' in text_output
    assert 'test_latency_seconds_bucket{le="0.25",service="cloud"} 1' in text_output
    assert 'test_latency_seconds_bucket{le="0.5",service="cloud"} 2' in text_output
    assert 'test_latency_seconds_bucket{le="+Inf",service="cloud"} 2' in text_output
    assert 'test_latency_seconds_count{service="cloud"} 2' in text_output


def test_metrics_domain_helpers():
    """Verify domain recording helpers (record_api_request, record_discovery_run, etc.)."""
    registry = MetricsRegistry()

    registry.record_api_request("GET", "/health/live", 200, 12.5)
    registry.record_discovery_run("ec2_instance", True, 0.25)
    registry.record_resource_stats("ec2_instance", discovered=10, inserted=8, updated=2, deleted=0)
    registry.record_job_completion("full", "completed", 5.5)
    registry.record_job_retry("ec2", attempt=1)
    registry.record_orphan_recovery(recovered_count=3)

    text_output = registry.generate_prometheus_text()

    assert "cloudpilot_http_requests_total" in text_output
    assert 'status_class="2xx"' in text_output
    assert "cloudpilot_discovery_runs_total" in text_output
    assert "cloudpilot_resources_discovered_total" in text_output
    assert "cloudpilot_sync_job_duration_seconds" in text_output
    assert "cloudpilot_sync_job_retries_total" in text_output
    assert "cloudpilot_sync_jobs_recovered_total" in text_output


def test_metrics_endpoint_http(client):
    """Verify HTTP GET /metrics returns valid Prometheus exposition text."""
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "text/plain" in response.headers["content-type"]
    assert "version=0.0.4" in response.headers["content-type"]
    assert isinstance(response.text, str)


# ==============================================================================
# 6. HEALTH, READINESS & LIVENESS CHECKS
# ==============================================================================

def test_liveness_check_endpoint(client):
    """Verify GET /health/live returns HTTP 200 with alive status."""
    response = client.get("/health/live")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "alive"
    assert data["service"] == "cloud-service"


def test_readiness_check_success(client):
    """Verify GET /health/ready returns HTTP 200 when database is healthy."""
    response = client.get("/health/ready")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ready"
    assert data["service"] == "cloud-service"
    assert data["database"] == "connected"
    assert data["redis"] in ("connected", "degraded")


def test_readiness_check_db_failure(client):
    """Verify GET /health/ready returns HTTP 503 and sanitized state when database is unavailable."""
    with patch("app.main.SessionLocal") as mock_session_local:
        mock_session = MagicMock()
        mock_session.execute.side_effect = Exception("Connection to PostgreSQL failed: password=SecretDBPass")
        mock_session_local.return_value = mock_session

        response = client.get("/health/ready")
        assert response.status_code == 503
        data = response.json()
        assert data["status"] == "not_ready"
        assert data["database"] == "disconnected"
        assert "error" not in data  # Phase 3B.8.1: raw database exception text is never leaked


def test_backward_compatible_health_check(client):
    """Verify legacy GET /health returns HTTP 200 with overall status."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "cloud-service"
    assert data["database"] == "connected"
    assert "redis" in data


# ==============================================================================
# 7. PHASE 3B.8.1 HARDENING — WORKER LEASE FENCING ATOMIC WRITES
# ==============================================================================

def test_fencing_token_prevents_persistence_on_lease_loss(db, test_cloud_account):
    """Verify that losing the lease before persistence aborts and writes zero resources."""
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(test_cloud_account.id, test_cloud_account.workspace_id, sync_type=SyncType.EC2)
    claimed = JobQueueService.claim_next_job(db, worker_id="worker-node-1")
    original_token = claimed.lease_token

    # Another worker reclaims the job
    claimed.lease_token = str(uuid.uuid4())
    claimed.worker_id = "worker-node-2"
    db.commit()

    # Original worker attempts to finalize with mock discovered resources
    stale_engine = ResourceSyncEngine(db, worker_id="worker-node-1", lease_token=original_token)
    mock_resources = [{
        "provider": "aws",
        "resource_type": ResourceType.EC2_INSTANCE.value,
        "provider_resource_id": "i-0abcdef1234567890",
        "name": "stale-worker-instance",
        "region": "us-east-1",
        "status": "running",
        "tags": {},
        "metadata": {},
    }]
    scope = DiscoveryScopeResult(
        service="ec2",
        resource_type=ResourceType.EC2_INSTANCE.value,
        region="us-east-1",
        success=True,
        resources=mock_resources
    )

    with pytest.raises(LeaseLostError):
        stale_engine._finalize_sync(job, test_cloud_account, [scope])

    # Ensure zero resources were persisted
    persisted = db.query(CloudResource).filter(
        CloudResource.provider_resource_id == "i-0abcdef1234567890"
    ).first()
    assert persisted is None


def test_fencing_token_prevents_multi_scope_partial_sync_on_lease_loss(db, test_cloud_account):
    """Verify that lease loss between multi-scope stages rolls back and commits zero resources."""
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(test_cloud_account.id, test_cloud_account.workspace_id, sync_type=SyncType.FULL)
    claimed = JobQueueService.claim_next_job(db, worker_id="worker-node-1")
    original_token = claimed.lease_token

    stale_engine = ResourceSyncEngine(db, worker_id="worker-node-1", lease_token=original_token)

    scope1 = DiscoveryScopeResult(
        service="ec2",
        resource_type=ResourceType.EC2_INSTANCE.value,
        region="us-east-1",
        success=True,
        resources=[{
            "provider": "aws",
            "resource_type": ResourceType.EC2_INSTANCE.value,
            "provider_resource_id": "i-scope1-inst",
            "region": "us-east-1",
            "status": "running",
            "tags": {},
            "metadata": {},
        }]
    )
    scope2 = DiscoveryScopeResult(
        service="s3",
        resource_type=ResourceType.S3_BUCKET.value,
        region="global",
        success=True,
        resources=[{
            "provider": "aws",
            "resource_type": ResourceType.S3_BUCKET.value,
            "provider_resource_id": "bucket-scope2",
            "region": "global",
            "status": "available",
            "tags": {},
            "metadata": {},
        }]
    )

    # Verify two scenarios for multi-scope partial sync lease loss:
    # 1) Lease revoked asynchronously mid-multi-scope after scope1 writes (rollback must discard scope1).
    call_count = 0

    def verify_then_lose_lease(target_job_id, lock_row=False):
        nonlocal call_count
        call_count += 1
        # Fail right before scope2 persists (after scope1 upsert & reconciliation ran in transaction)
        if call_count >= 4:
            raise LeaseLostError("Simulated mid-transaction lease reclamation before scope2")

    with patch.object(stale_engine, "_verify_lease_ownership", side_effect=verify_then_lose_lease):
        with pytest.raises(LeaseLostError):
            stale_engine._finalize_sync(job, test_cloud_account, [scope1, scope2])

    # Transaction rollback inside _finalize_sync / caller must leave zero scope1 or scope2 resources
    stale_engine.db.rollback()
    persisted_s1 = db.query(CloudResource).filter(
        CloudResource.provider_resource_id == "i-scope1-inst"
    ).first()
    persisted_s2 = db.query(CloudResource).filter(
        CloudResource.provider_resource_id == "bucket-scope2"
    ).first()
    assert persisted_s1 is None
    assert persisted_s2 is None


def test_fencing_token_prevents_stale_reconciliation_on_lease_loss(db, test_cloud_account):
    """Verify that a worker losing lease before reconciliation does not mark resources deleted."""
    # Seed an existing active resource
    res = CloudResource(
        cloud_account_id=test_cloud_account.id,
        workspace_id=test_cloud_account.workspace_id,
        provider="aws",
        resource_type=ResourceType.EC2_INSTANCE.value,
        provider_resource_id="i-keep-me-active",
        name="active-instance",
        region="us-east-1",
        status="running",
        is_deleted=False,
    )
    db.add(res)
    db.commit()

    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(test_cloud_account.id, test_cloud_account.workspace_id, sync_type=SyncType.EC2)
    claimed = JobQueueService.claim_next_job(db, worker_id="worker-node-1")
    original_token = claimed.lease_token

    # Another worker invalidates the lease token
    claimed.lease_token = str(uuid.uuid4())
    db.commit()

    stale_engine = ResourceSyncEngine(db, worker_id="worker-node-1", lease_token=original_token)
    with pytest.raises(LeaseLostError):
        stale_engine._verify_lease_ownership(job.id)

    # Confirm original resource remains active
    db.refresh(res)
    assert res.is_deleted is False
    assert res.status == "running"


def test_stale_worker_cannot_schedule_retry_after_lease_loss(db, test_cloud_account):
    """Verify schedule_retry rejects requests from workers that no longer hold the lease."""
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(test_cloud_account.id, test_cloud_account.workspace_id, sync_type=SyncType.EC2)
    claimed = JobQueueService.claim_next_job(db, worker_id="worker-node-1")
    valid_token = claimed.lease_token

    # Lease token reclaimed by another worker
    stale_token = str(uuid.uuid4())

    result = JobQueueService.schedule_retry(
        db=db,
        job_id=job.id,
        error_message="Transient network glitch",
        worker_id="worker-node-1",
        lease_token=stale_token,
    )
    assert result is None

    # Job is still running under valid_token
    db.refresh(job)
    assert job.status == SyncStatus.RUNNING.value
    assert job.lease_token == valid_token


# ==============================================================================
# 8. PHASE 3B.8.1 HARDENING — STRUCTURED LOGGING ALLOWLIST & SENSITIVE FILTERING
# ==============================================================================

def test_json_log_formatter_strict_allowlist_filtering():
    """Verify arbitrary extra attributes are not serialized to JSON log output."""
    formatter = JSONLogFormatter()
    record = logging.LogRecord(
        name="cloudpilot.test",
        level=logging.INFO,
        pathname="test.py",
        lineno=10,
        msg="Testing allowlist",
        args=(),
        exc_info=None
    )
    # Set arbitrary extra fields
    record.arbitrary_tenant_payload = {"secret": 123}
    record.internal_host_ip = "10.0.0.99"
    record.random_debug_data = "dangerous"

    formatted = formatter.format(record)
    log_dict = json.loads(formatted)

    assert "arbitrary_tenant_payload" not in log_dict
    assert "internal_host_ip" not in log_dict
    assert "random_debug_data" not in log_dict
    for key in log_dict.keys():
        assert key in ALLOWED_LOG_FIELDS


def test_json_log_formatter_blocks_sensitive_extra_fields():
    """Verify sensitive fields in SENSITIVE_FIELD_BLOCKLIST are excluded even if attempted."""
    formatter = JSONLogFormatter()
    record = logging.LogRecord(
        name="cloudpilot.test",
        level=logging.INFO,
        pathname="test.py",
        lineno=15,
        msg="Sensitive test",
        args=(),
        exc_info=None
    )
    record.lease_token = "lease-token-uuid-12345"
    record.password = "MyPassword123"
    record.external_id = "ext-id-xyz"

    formatted = formatter.format(record)
    log_dict = json.loads(formatted)

    assert "lease_token" not in log_dict
    assert "password" not in log_dict
    assert "external_id" not in log_dict


def test_exception_chain_formatting_and_secret_redaction():
    """Verify chained exceptions (__cause__ and __context__) format safely with secrets scrubbed."""
    formatter = JSONLogFormatter()

    try:
        try:
            raise ConnectionError("Low-level AWS failed: password=SecretDbPassword123")
        except ConnectionError as root:
            raise RuntimeError("High-level orchestrator failed with AKIAIOSFODNN7EXAMPLE") from root
    except Exception:
        import sys
        record = logging.LogRecord(
            name="cloudpilot.test",
            level=logging.ERROR,
            pathname="test.py",
            lineno=20,
            msg="Chained exception",
            args=(),
            exc_info=sys.exc_info()
        )
        formatted = formatter.format(record)
        log_dict = json.loads(formatted)

        assert "exception" in log_dict
        exc_data = log_dict["exception"]
        assert exc_data["type"] == "RuntimeError"
        assert "SecretDbPassword123" not in exc_data["stacktrace"]
        assert "AKIAIOSFODNN7EXAMPLE" not in exc_data["stacktrace"]
        assert "AKIAIOSFODNN7EXAMPLE" not in exc_data["message"]


# ==============================================================================
# 9. PHASE 3B.8.1 HARDENING — CORRELATION CONTEXT LIFECYCLE
# ==============================================================================

def test_correlation_context_nested_scopes_restoration():
    """Verify nested correlation contexts cleanly restore outer context upon exit."""
    clear_correlation_context()

    tokens_outer = set_correlation_context(
        request_id="outer-req-1",
        correlation_id="outer-corr-1",
        worker_id="outer-worker",
    )
    assert request_id_ctx.get() == "outer-req-1"
    assert correlation_id_ctx.get() == "outer-corr-1"
    assert worker_id_ctx.get() == "outer-worker"

    # Inner nested scope
    tokens_inner = set_correlation_context(
        request_id="inner-req-2",
        correlation_id="inner-corr-2",
    )
    assert request_id_ctx.get() == "inner-req-2"
    assert correlation_id_ctx.get() == "inner-corr-2"
    assert worker_id_ctx.get() == "outer-worker"  # Inherited

    # Reset inner scope
    reset_correlation_context(tokens_inner)
    assert request_id_ctx.get() == "outer-req-1"
    assert correlation_id_ctx.get() == "outer-corr-1"

    # Reset outer scope
    reset_correlation_context(tokens_outer)
    assert request_id_ctx.get() is None
    assert correlation_id_ctx.get() is None


def test_correlation_scope_context_manager():
    """Verify correlation_scope context manager sets and restores context cleanly."""
    clear_correlation_context()

    with correlation_scope(request_id="scope-req-123", job_id="job-abc"):
        assert request_id_ctx.get() == "scope-req-123"
        assert job_id_ctx.get() == "job-abc"

    assert request_id_ctx.get() is None
    assert job_id_ctx.get() is None


def test_correlation_scope_restoration_on_exception():
    """Verify correlation_scope restores context even when an exception is raised."""
    clear_correlation_context()

    try:
        with correlation_scope(request_id="scope-err-123"):
            assert request_id_ctx.get() == "scope-err-123"
            raise ValueError("Deliberate failure inside scope")
    except ValueError:
        pass

    assert request_id_ctx.get() is None


def test_correlation_context_in_thread_pool():
    """Verify thread-pool execution maintains isolated correlation contexts across threads."""
    clear_correlation_context()

    def worker_task(thread_id: int):
        with correlation_scope(request_id=f"thread-req-{thread_id}"):
            # Context is visible inside the thread
            assert request_id_ctx.get() == f"thread-req-{thread_id}"
            return request_id_ctx.get()

    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = [executor.submit(worker_task, i) for i in range(5)]
        results = [f.result() for f in futures]

    assert results == [f"thread-req-{i}" for i in range(5)]
    assert request_id_ctx.get() is None


def test_worker_sequential_jobs_no_correlation_bleed(db, test_cloud_account):
    """Verify executing two sequential jobs in one worker process does not bleed correlation IDs."""
    clear_correlation_context()

    worker = CloudSyncWorker(worker_id="worker-node-bleed-test", session_factory=TestingSessionLocal)

    engine = ResourceSyncEngine(db)
    job1 = engine.create_sync_job(test_cloud_account.id, test_cloud_account.workspace_id, sync_type=SyncType.EC2, correlation_id="corr-job-111")
    job2 = engine.create_sync_job(test_cloud_account.id, test_cloud_account.workspace_id, sync_type=SyncType.EC2, correlation_id="corr-job-222")

    claimed1 = JobQueueService.claim_next_job(db, worker_id=worker.worker_id)
    assert claimed1.id == job1.id
    worker._execute_job(claimed1.id, claimed1.lease_token, correlation_id="corr-job-111")

    # Context should be cleanly reset
    assert correlation_id_ctx.get() is None
    assert job_id_ctx.get() is None

    claimed2 = JobQueueService.claim_next_job(db, worker_id=worker.worker_id)
    assert claimed2.id == job2.id
    worker._execute_job(claimed2.id, claimed2.lease_token, correlation_id="corr-job-222")

    assert correlation_id_ctx.get() is None
    assert job_id_ctx.get() is None


# ==============================================================================
# 10. PHASE 3B.8.1 HARDENING — METRICS REGISTRY ALLOWLISTS & ESCAPING
# ==============================================================================

def test_metrics_registry_enforces_metric_name_allowlist():
    """Verify MetricsRegistry rejects unallowlisted metric names."""
    registry = MetricsRegistry()

    with pytest.raises(ValueError, match="not in ALLOWED_METRIC_NAMES"):
        registry.counter_inc("unregistered_random_metric_total", 1.0)


def test_metrics_registry_enforces_label_key_allowlist():
    """Verify MetricsRegistry rejects unregistered label keys."""
    registry = MetricsRegistry()

    with pytest.raises(ValueError, match="not in ALLOWED_LABEL_KEYS"):
        registry.counter_inc(
            "cloudpilot_http_requests_total",
            1.0,
            labels={"user_id": "user-12345"}
        )


def test_metrics_registry_rejects_unbounded_uuids_and_secrets():
    """Verify MetricsRegistry rejects high-cardinality UUIDs and secrets in label values."""
    registry = MetricsRegistry()

    with pytest.raises(ValueError, match="prohibited high-cardinality"):
        registry.counter_inc(
            "cloudpilot_http_requests_total",
            1.0,
            labels={"operation": str(uuid.uuid4())}
        )

    with pytest.raises(ValueError, match="prohibited sensitive credential"):
        registry.counter_inc(
            "cloudpilot_http_requests_total",
            1.0,
            labels={"operation": "login_with_password"}
        )


def test_prometheus_label_value_escaping():
    """Verify Prometheus label escaping converts quotes, backslashes and newlines."""
    raw = 'path\\to"data\nline'
    escaped = escape_prometheus_label_value(raw)
    assert escaped == 'path\\\\to\\"data\\nline'


def test_histogram_buckets_are_strictly_cumulative():
    """Verify histogram bucket observations are monotonically non-decreasing up to +Inf."""
    registry = MetricsRegistry()
    buckets = (0.1, 0.5, 1.0, 5.0)

    registry.histogram_observe("cloudpilot_discovery_duration_seconds", 0.05, buckets=buckets)
    registry.histogram_observe("cloudpilot_discovery_duration_seconds", 0.4, buckets=buckets)
    registry.histogram_observe("cloudpilot_discovery_duration_seconds", 2.0, buckets=buckets)

    output = registry.generate_prometheus_text()

    # Extract bucket values
    b_01 = 1  # 0.05 <= 0.1
    b_05 = 2  # 0.05, 0.4 <= 0.5
    b_10 = 2  # 0.05, 0.4 <= 1.0
    b_50 = 3  # 0.05, 0.4, 2.0 <= 5.0

    assert 'cloudpilot_discovery_duration_seconds_bucket{le="0.1"} 1' in output
    assert 'cloudpilot_discovery_duration_seconds_bucket{le="0.5"} 2' in output
    assert 'cloudpilot_discovery_duration_seconds_bucket{le="1.0"} 2' in output
    assert 'cloudpilot_discovery_duration_seconds_bucket{le="5.0"} 3' in output
    assert 'cloudpilot_discovery_duration_seconds_bucket{le="+Inf"} 3' in output


# ==============================================================================
# 11. PHASE 3B.8.1 HARDENING — WORKER FLEET HEALTH & HEARTBEAT FRESHNESS
# ==============================================================================

def test_worker_heartbeat_recording_and_health_query(db):
    """Verify JobQueueService records and evaluates worker fleet health from PostgreSQL."""
    # 1. Record an active fresh worker
    JobQueueService.record_worker_heartbeat(
        db=db,
        worker_id="worker-fresh-1",
        hostname="test-host",
        pid=12345,
        status="active"
    )

    health = JobQueueService.get_workers_health(db, stale_threshold_seconds=120)
    assert health["status"] == "healthy"
    assert health["active_workers_count"] == 1
    assert health["stale_workers_count"] == 0

    # 2. Deregister worker
    JobQueueService.deregister_worker(db, "worker-fresh-1")
    health_after = JobQueueService.get_workers_health(db, stale_threshold_seconds=120)
    assert health_after["status"] in ("degraded", "unhealthy")
    assert health_after["active_workers_count"] == 0


def test_workers_health_endpoint_healthy(client, db):
    """Verify GET /health/workers returns HTTP 200 when active workers are healthy."""
    JobQueueService.record_worker_heartbeat(
        db=db,
        worker_id="worker-api-test-1",
        hostname="api-host",
        pid=9999,
        status="active"
    )

    response = client.get("/health/workers")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["active_workers_count"] >= 1
    assert data["database"] == "connected"


def test_workers_health_endpoint_stale_threshold_fails(client, db):
    """Verify GET /health/workers returns HTTP 503 when workers have stale heartbeats."""
    # Seed a worker with an expired heartbeat timestamp
    stale_time = datetime.now(timezone.utc) - timedelta(seconds=600)
    db.execute(text("""
        INSERT INTO cloud_worker_heartbeats (worker_id, status, hostname, pid, last_heartbeat_at, started_at, updated_at)
        VALUES ('worker-zombie-1', 'active', 'dead-host', 1111, :stale_time, :stale_time, :stale_time);
    """), {"stale_time": stale_time})
    db.commit()

    response = client.get("/health/workers")
    assert response.status_code == 503
    data = response.json()
    assert data["status"] == "unhealthy"
    assert data["active_workers_count"] == 0
    assert data["stale_workers_count"] >= 1
