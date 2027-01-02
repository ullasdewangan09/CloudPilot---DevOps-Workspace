# CloudPilot Deployment & Production Hardening Guide

## 1. Infrastructure Topology

When deployed via Docker Compose (`docker-compose.yml`), CloudPilot exposes a **single unprivileged reverse proxy entrypoint** (`api-gateway`) while keeping internal services isolated on the `cloudpilot-internal` bridge network:

```
Client / Browser
       │
       ▼  http://localhost:8080  (GATEWAY_PORT)
┌──────────────────────────────────────────────────────────┐
│  api-gateway (nginxinc/nginx-unprivileged:1.27-alpine)  │
│  - Rate limiting (auth: 10r/s, API: 30r/s)              │
│  - Payload size cap (2m), sanitized JSON errors          │
│  - X-Request-ID / X-Correlation-ID / X-Forwarded-*       │
└───────────────┬──────────────────────────┬───────────────┘
                │                          │
      /api/v1/auth/*              /api/v1/cloud/*
      /api/v1/workspaces*                  │
                ▼                          ▼
     ┌───────────────────┐      ┌───────────────────┐
     │   auth-service    │      │   cloud-service   │
     │   (non-root:8000) │      │   (non-root:8001) │
     └────────┬──────────┘      └────────┬──────────┘
              │                          │      ▲
              ▼                          ▼      │ health / heartbeats
     ┌───────────────────────────────────┴──────┴───┐
     │  postgres:16-alpine (volume: cloudpilot_pg)  │◄── db-migrate (Alembic one-shot)
     │  redis:7-alpine (requirepass + LRU cache)    │◄── cloud-sync-worker (non-root)
     └──────────────────────────────────────────────┘
```

### Internal-Only Guarantees
- `auth-service` (`8000`), `cloud-service` (`8001`), `postgres` (`5432`), and `redis` (`6379`) do **not** bind host ports by default.
- `/metrics` on `cloud-service` is **not** routed through `api-gateway` and remains accessible only to internal monitoring scrapers inside the Docker network.

---

## 2. Reverse Proxy Decision (`api-gateway`)

CloudPilot uses **Nginx (`nginxinc/nginx-unprivileged:1.27-alpine`)** in `backend/api-gateway/` rather than a custom FastAPI HTTP proxy:
- Avoids duplicating JWT/RBAC authentication already enforced in `auth-service` and `cloud-service`.
- Provides native C-level rate limiting (`auth_rate` / `api_rate`), `client_max_body_size 2m`, connection keepalive pooling, non-root execution (UID `101`), and sanitized JSON `413`/`429`/`503` responses.
- Forwards `Origin` cleanly so upstream `CORSMiddleware` enforces explicit `CORS_ORIGINS`.

---

## 3. PostgreSQL & Redis Architecture

### PostgreSQL
- `docker-compose.yml` provisions `postgres:16-alpine` with persistent named volume `cloudpilot_pg_data` and `pg_isready` health check.
- `POSTGRES_PASSWORD` is mandatory (`${POSTGRES_PASSWORD:?POSTGRES_PASSWORD must be set}`).
- **Using an External PostgreSQL / RDS Database:** Export `DATABASE_URL=postgresql://<user>:<pass>@<host>:5432/<db>` before running `docker compose up` (no host DB files are modified).
- **Backup & Restore:**
  ```bash
  # Create consistent compressed backup from Compose Postgres:
  docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB" > cloudpilot_backup.dump

  # Restore cleanly after provisioning target database:
  docker compose exec -T postgres pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists < cloudpilot_backup.dump
  ```

### Redis Security & Persistence Rationale
- Protected by mandatory `--requirepass "$REDIS_PASSWORD"` (`REDIS_PASSWORD:?`) on internal-only networking.
- **No AOF Persistence Justification:** Redis is started with `--appendonly no --save "" --maxmemory 256mb --maxmemory-policy allkeys-lru`. All authoritative state (resources, sync jobs, cost records, worker heartbeats, security findings) resides in PostgreSQL. If Redis restarts or evicts entries, `cloud-service` degrades transparently to PostgreSQL and recomputes fresh generation-versioned cache entries without stale data risk or unnecessary disk AOF overhead.

---

## 4. Environment Configuration: Local Dev vs Production

| Setting | Local Development | Production / Staging |
| :--- | :--- | :--- |
| `ENVIRONMENT` | `development` | `production` |
| `ENABLE_MOCK_OAUTH` | `false` (`true` only for sandbox testing) | `false` (rejected automatically outside `development`) |
| `JWT_SECRET` | `>= 32` random bytes | KMS / Secret Manager provisioned |
| `FERNET_KEY` | Valid 32-byte Fernet key | KMS / Secret Manager provisioned |
| `POSTGRES_PASSWORD` | Strong local secret | Dedicated RDS/Postgres secret |
| `REDIS_PASSWORD` | Strong local secret | Dedicated Redis AUTH + TLS secret |
| `CORS_ORIGINS` | `http://localhost:3000,http://localhost:8080` | Exact HTTPS frontend origins only |
| `COOKIE_SECURE` | `false` | `true` (TLS termination at edge/LB) |
| `LOG_FORMAT` | `json` or `text` | `json` |

---

## 5. Dependency Management & Upgrades

- Runtime dependencies for Auth Service (`backend/auth-service/requirements.txt`), Cloud Service (`backend/cloud-service/requirements.txt`), and Migrations (`backend/migrations/requirements.txt`) are pinned to exact verified versions (`SQLAlchemy==2.0.51`, `alembic==1.20.1`, `cryptography==50.0.0`, etc.).
- **Upgrade Procedure:**
  1. Update pins across `requirements.txt` files together so shared packages (`SQLAlchemy`, `alembic`, `psycopg2-binary`, `cryptography`, `redis`, `python-jose`) stay aligned.
  2. Run `pip check` and `pip-audit` (only `PYSEC-2026-4298` and `PYSEC-2026-1325` from `python-jose`/`ecdsa` lack upstream fixes and are unused under symmetric `HS256`; migrating to `PyJWT` is tracked for a dedicated phase).
  3. Re-run `python -m alembic check` and full Auth + Cloud test suites before rebuilding images.

---

## 6. Health Checks & Startup Ordering

1. `postgres` & `redis` pass healthchecks.
2. `db-migrate` runs `python -m alembic upgrade head` once as a non-root container and exits `0`.
3. `auth-service` (`GET /health/ready`), `cloud-service` (`GET /health/ready`), and `cloud-sync-worker` (`python -m app.workers.healthcheck` checking DB connectivity + fresh PostgreSQL `cloud_worker_heartbeats`) start **only after** `db-migrate` completes (`service_completed_successfully`).
4. `api-gateway` starts **only after** both `auth-service` and `cloud-service` report healthy.

---

## 7. Production Deployment Checklist

- [ ] Provision TLS 1.2+/HTTPS termination in front of `api-gateway` (ALB / CloudFront / Traefik / edge Nginx) with `X-Forwarded-Proto: https`.
- [ ] Export unique `JWT_SECRET`, `FERNET_KEY`, `POSTGRES_PASSWORD`, and `REDIS_PASSWORD` from a secret manager (never `.env` committed to Git).
- [ ] Set `ENVIRONMENT=production`, `ENABLE_MOCK_OAUTH=false`, `COOKIE_SECURE=true`, and exact HTTPS `CORS_ORIGINS`.
- [ ] Run `python scripts/db_migrate.py status` / `adopt` before deploying onto an existing database, or verify `db-migrate` succeeds cleanly.
- [ ] Validate real AWS IAM Role `AssumeRole` + `ExternalId` end-to-end against a staging AWS account before customer onboarding.
- [ ] Configure log aggregation (`stdout` JSON) and Prometheus scraping (remembering `/metrics` in Cloud Service is process-local per replica).
