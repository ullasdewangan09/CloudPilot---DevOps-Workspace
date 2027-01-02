"""
Deployment Infrastructure, Reverse Proxy, Container Hardening & Worker Healthcheck Tests (Phase 3D.2D).
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.core.cache import RedisCacheManager
from app.models.cloud_resource import CloudWorkerHeartbeat
from app.workers.healthcheck import evaluate_local_worker_health


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_worker_healthcheck_detects_fresh_stale_stopped_and_db_outage(db, monkeypatch):
    host = "worker-host-alpha"
    now = datetime.now(timezone.utc)

    # 1. No heartbeat registered -> unhealthy
    healthy, details = evaluate_local_worker_health(db, hostname=host, stale_threshold_seconds=120)
    assert healthy is False
    assert details["reason"] == "no_fresh_worker_heartbeat"

    # 2. Stale heartbeat -> unhealthy
    db.add(
        CloudWorkerHeartbeat(
            worker_id="w-stale",
            status="idle",
            hostname=host,
            pid=101,
            last_heartbeat_at=now - timedelta(seconds=300),
            started_at=now - timedelta(seconds=600),
            updated_at=now - timedelta(seconds=300),
        )
    )
    db.commit()
    healthy, details = evaluate_local_worker_health(db, hostname=host, stale_threshold_seconds=120)
    assert healthy is False
    assert details["reason"] == "no_fresh_worker_heartbeat"

    # 3. Stopped worker with recent timestamp -> unhealthy
    db.add(
        CloudWorkerHeartbeat(
            worker_id="w-stopped",
            status="stopped",
            hostname=host,
            pid=102,
            last_heartbeat_at=now,
            started_at=now - timedelta(seconds=60),
            updated_at=now,
        )
    )
    db.commit()
    healthy, _ = evaluate_local_worker_health(db, hostname=host, stale_threshold_seconds=120)
    assert healthy is False

    # 4. Fresh active/busy heartbeat -> healthy
    db.add(
        CloudWorkerHeartbeat(
            worker_id="w-busy",
            status="busy",
            hostname=host,
            pid=103,
            last_heartbeat_at=now - timedelta(seconds=5),
            started_at=now - timedelta(seconds=60),
            updated_at=now,
        )
    )
    db.commit()
    healthy, details = evaluate_local_worker_health(db, hostname=host, stale_threshold_seconds=120)
    assert healthy is True
    assert details["status"] == "healthy"
    assert details["fresh_workers"] == 1

    # 5. Database failure -> unhealthy cleanly
    class BrokenDB:
        def execute(self, *_args, **_kwargs):
            raise RuntimeError("db down")

    healthy, details = evaluate_local_worker_health(BrokenDB(), hostname=host)  # type: ignore[arg-type]
    assert healthy is False
    assert details["database"] == "disconnected"


def test_nginx_gateway_security_routing_and_rate_limits():
    nginx_conf = (REPO_ROOT / "backend" / "api-gateway" / "nginx.conf").read_text(encoding="utf-8")
    assert "listen 8080;" in nginx_conf
    assert "server_tokens off;" in nginx_conf
    assert "client_max_body_size 2m;" in nginx_conf
    assert "zone=auth_rate:" in nginx_conf
    assert "zone=api_rate:" in nginx_conf
    assert "location ^~ /api/v1/auth/" in nginx_conf
    assert "location ^~ /api/v1/workspaces" in nginx_conf
    assert "location ^~ /api/v1/cloud/" in nginx_conf
    assert "proxy_set_header X-Request-ID" in nginx_conf
    assert "proxy_set_header X-Correlation-ID" in nginx_conf
    assert "proxy_set_header X-Forwarded-For" in nginx_conf
    assert "http://auth_backend" in nginx_conf
    assert "http://cloud_backend" in nginx_conf
    # Internal metrics endpoint must not be routed publicly via gateway
    assert "proxy_pass http://cloud_backend/metrics" not in nginx_conf


def test_dockerfiles_enforce_non_root_and_compose_hardening():
    for rel_path in (
        "backend/auth-service/Dockerfile",
        "backend/cloud-service/Dockerfile",
        "backend/migrations/Dockerfile",
    ):
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert "USER appuser" in text, f"{rel_path} must run as non-root appuser"
        assert "WORKDIR " in text

    gw_docker = (REPO_ROOT / "backend" / "api-gateway" / "Dockerfile").read_text(encoding="utf-8")
    assert "nginx-unprivileged" in gw_docker

    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "POSTGRES_PASSWORD:?POSTGRES_PASSWORD must be set" in compose
    assert "REDIS_PASSWORD:?REDIS_PASSWORD must be set" in compose
    assert "--requirepass" in compose
    assert "--appendonly no" in compose
    assert "cloudpilot-internal:" in compose
    assert "db-migrate:" in compose
    assert "condition: service_completed_successfully" in compose
    assert "app.workers.healthcheck" in compose
    # Auth and Cloud APIs stay internal; gateway owns external port
    assert '"8000:8000"' not in compose
    assert '"8001:8001"' not in compose
    assert '"6379:6379"' not in compose

    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert ".env" in dockerignore
    assert ".git" in dockerignore


def test_redis_masked_url_redacts_password(monkeypatch):
    monkeypatch.setattr("app.core.cache.REDIS_URL", "redis://:VerySecretRedisPass@redis:6379/0")
    mgr = RedisCacheManager()
    masked = mgr.get_masked_url()
    assert "VerySecretRedisPass" not in masked
    assert masked == "redis://***:***@redis:6379/0"
