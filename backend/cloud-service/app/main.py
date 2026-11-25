import os
from fastapi import FastAPI, Response, status
from fastapi.responses import RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.core.config import METRICS_ENABLED
from app.core.database import init_db, SessionLocal
from app.core.cache import cache_manager
from app.core.logging import setup_logging, get_logger
from app.core.correlation import CorrelationMiddleware
from app.core.metrics import metrics_registry
from app.api.cloud_accounts import router as cloud_accounts_router

# Initialize structured logging and database tables
setup_logging()
logger = get_logger("cloudpilot.main")

try:
    init_db()
except Exception as exc:
    logger.warning(f"Database schema initialization warning: {exc}")

app = FastAPI(
    title="CloudPilot Cloud Service",
    version="1.0.0",
    description="Cloud Account Management microservice for CloudPilot DevOps Platform"
)

# Correlation Tracking Middleware (processes requests and injects X-Request-ID / X-Correlation-ID)
app.add_middleware(CorrelationMiddleware)

# Configure CORS Middleware with explicit origins for secure credential handling
cors_origins_env = os.getenv(
    "CORS_ORIGINS",
    "http://localhost:3000,http://localhost:8000,http://localhost:8001,http://127.0.0.1:3000,http://127.0.0.1:8000,http://127.0.0.1:8001"
)
allowed_origins = [origin.strip() for origin in cors_origins_env.split(",") if origin.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    logger.info("Starting CloudPilot Cloud Service...")
    cache_manager.connect()


@app.on_event("shutdown")
def on_shutdown():
    logger.info("Stopping CloudPilot Cloud Service...")
    cache_manager.close()


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/docs")


@app.get("/health/live", tags=["Health"])
def liveness_check():
    """
    Liveness probe verifying that the application process is running and responsive.
    Always returns HTTP 200.
    """
    return {
        "status": "alive",
        "service": "cloud-service"
    }


@app.get("/health/ready", tags=["Health"])
def readiness_check(response: Response):
    """
    Readiness probe verifying operational dependencies (PostgreSQL, Redis).
    Returns HTTP 503 if PostgreSQL is unavailable.
    Reports Redis as connected or degraded (cache-aside fallback).
    """
    db_status = "connected"
    db_error = None
    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
        finally:
            db.close()
    except Exception as exc:
        db_status = "disconnected"
        db_error = str(exc)

    redis_healthy = cache_manager.ping()
    redis_status = "connected" if redis_healthy else "degraded"

    if db_status != "connected":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {
            "status": "not_ready",
            "service": "cloud-service",
            "database": db_status,
            "redis": redis_status,
            "error": db_error
        }

    return {
        "status": "ready",
        "service": "cloud-service",
        "database": db_status,
        "redis": redis_status
    }


@app.get("/health", tags=["Health"])
def health_check():
    """Backward-compatible overall health check."""
    db_healthy = True
    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
        finally:
            db.close()
    except Exception:
        db_healthy = False

    return {
        "status": "healthy" if db_healthy else "unhealthy",
        "service": "cloud-service",
        "version": "1.0.0",
        "database": "connected" if db_healthy else "disconnected",
        "redis": "connected" if cache_manager.ping() else "unavailable"
    }


@app.get("/metrics", include_in_schema=False)
def metrics_endpoint():
    """Exposes application and worker metrics in standard Prometheus text format."""
    if not METRICS_ENABLED:
        return Response(content="# Metrics disabled\n", media_type="text/plain; version=0.0.4")
    content = metrics_registry.generate_prometheus_text()
    return Response(content=content, media_type="text/plain; version=0.0.4")


app.include_router(
    cloud_accounts_router,
    prefix="/api/v1/cloud/accounts",
    tags=["Cloud Accounts"]
)
