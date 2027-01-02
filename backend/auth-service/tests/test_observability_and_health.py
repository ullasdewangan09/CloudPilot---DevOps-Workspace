"""
Auth Service Observability, Correlation & Health Probes Tests (Phase 3D.2D).
"""

from io import StringIO
import json
import logging
import uuid

from app.core.logging import (
    ALLOWED_LOG_FIELDS,
    JSONLogFormatter,
    correlation_scope,
    redact_sensitive_data,
)


def test_json_logging_allowlist_and_secret_redaction():
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JSONLogFormatter())

    test_logger = logging.getLogger("cloudpilot.auth.test_security")
    test_logger.handlers = [handler]
    test_logger.setLevel(logging.INFO)
    test_logger.propagate = False

    with correlation_scope(request_id="req-auth-1", correlation_id="corr-auth-1"):
        test_logger.info(
            "User auth failed with Bearer aaa.bbb.ccc postgresql://postgres:TopSecret99@db:5432/CloudPilot",
            extra={
                "operation": "login",
                "status_code": 401,
                "password": "leaked_password",
                "jwt": "secret.jwt.token",
                "client_secret": "oauth_secret_xyz",
                "arbitrary_extra_field": "should_be_stripped",
            },
        )

    payload = json.loads(stream.getvalue().strip())
    assert payload["service"] == "auth-service"
    assert payload["request_id"] == "req-auth-1"
    assert payload["correlation_id"] == "corr-auth-1"
    assert payload["operation"] == "login"
    assert payload["status_code"] == 401
    assert set(payload.keys()).issubset(ALLOWED_LOG_FIELDS)
    assert "password" not in payload
    assert "jwt" not in payload
    assert "client_secret" not in payload
    assert "arbitrary_extra_field" not in payload
    assert "TopSecret99" not in payload["message"]
    assert "aaa.bbb.ccc" not in payload["message"]
    assert "[REDACTED_JWT]" in payload["message"]


def test_redact_nested_exception_traceback():
    try:
        raise RuntimeError("redis://:SuperRedisPass@redis:6379/0 access_token=tok_secret_123")
    except RuntimeError as exc:
        redacted = redact_sensitive_data(str(exc))
        assert "SuperRedisPass" not in redacted
        assert "tok_secret_123" not in redacted


def test_correlation_middleware_headers_and_sanitization(client):
    res = client.get(
        "/health/live",
        headers={
            "X-Request-ID": "trace-auth-42",
            "X-Correlation-ID": "corr-auth-99",
        },
    )
    assert res.status_code == 200
    assert res.headers["X-Request-ID"] == "trace-auth-42"
    assert res.headers["X-Correlation-ID"] == "corr-auth-99"
    assert res.json() == {"status": "alive", "service": "auth-service"}

    # Malicious / overly long header must be replaced with a clean UUID
    bad_res = client.get(
        "/health/live",
        headers={"X-Request-ID": "invalid header with spaces & $ymbols"},
    )
    assert bad_res.status_code == 200
    assert bad_res.headers["X-Request-ID"] != "invalid header with spaces & $ymbols"
    uuid.UUID(bad_res.headers["X-Request-ID"])


def test_health_ready_and_failure_masking(client, monkeypatch):
    ok = client.get("/health/ready")
    assert ok.status_code == 200
    assert ok.json() == {
        "status": "ready",
        "service": "auth-service",
        "database": "connected",
    }

    ok_legacy = client.get("/health")
    assert ok_legacy.status_code == 200
    assert ok_legacy.json()["database"] == "connected"

    class BrokenSession:
        def execute(self, *_args, **_kwargs):
            raise RuntimeError("FATAL: password authentication failed for user postgres")

        def close(self):
            pass

    monkeypatch.setattr("app.main.SessionLocal", lambda: BrokenSession())

    degraded = client.get("/health/ready")
    assert degraded.status_code == 503
    body = degraded.json()
    assert body == {
        "status": "not_ready",
        "service": "auth-service",
        "database": "disconnected",
    }
    assert "authentication failed" not in str(body)

    # Liveness probe must stay alive independently of DB connectivity
    live = client.get("/health/live")
    assert live.status_code == 200
    assert live.json() == {"status": "alive", "service": "auth-service"}
