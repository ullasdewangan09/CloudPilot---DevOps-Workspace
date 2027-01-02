"""
Durable container health check for CloudSyncWorker (Phase 3D.2D).

A worker container is healthy ONLY when:
1. PostgreSQL is reachable (`SELECT 1`), AND
2. At least one active/idle/busy heartbeat record for this worker host has updated
   within `WORKER_STALE_THRESHOLD_SECONDS`.
"""

from __future__ import annotations

import socket
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import WORKER_STALE_THRESHOLD_SECONDS
from app.core.database import SessionLocal
from app.models.cloud_resource import CloudWorkerHeartbeat


def evaluate_local_worker_health(
    db: Session,
    hostname: Optional[str] = None,
    stale_threshold_seconds: Optional[int] = None,
) -> Tuple[bool, Dict[str, Any]]:
    target_host = hostname or socket.gethostname()
    threshold = stale_threshold_seconds or WORKER_STALE_THRESHOLD_SECONDS
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=threshold)

    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        return False, {
            "status": "unhealthy",
            "database": "disconnected",
            "hostname": target_host,
            "reason": f"database_unreachable:{type(exc).__name__}",
        }

    workers = (
        db.query(CloudWorkerHeartbeat)
        .filter(
            CloudWorkerHeartbeat.hostname == target_host,
            CloudWorkerHeartbeat.status.in_(("active", "idle", "busy")),
        )
        .all()
    )

    fresh_workers = [
        w for w in workers
        if w.last_heartbeat_at is not None and w.last_heartbeat_at >= cutoff
    ]

    if not fresh_workers:
        return False, {
            "status": "unhealthy",
            "database": "connected",
            "hostname": target_host,
            "fresh_workers": 0,
            "reason": "no_fresh_worker_heartbeat",
        }

    return True, {
        "status": "healthy",
        "database": "connected",
        "hostname": target_host,
        "fresh_workers": len(fresh_workers),
    }


def main() -> int:
    db = SessionLocal()
    try:
        healthy, _details = evaluate_local_worker_health(db)
        return 0 if healthy else 1
    except Exception:
        return 1
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
