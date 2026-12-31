"""
CloudPilot — Infrastructure Drift Detection & Audit Engine Package (Phase 3C.5).
"""

from app.services.audit.fingerprint import (
    VOLATILE_METADATA_KEYS,
    build_canonical_snapshot_payload,
    compute_config_fingerprint,
    diff_canonical_configs,
    classify_drift_severity,
    sanitize_state_dict,
)
from app.services.audit.drift_engine import (
    AuditRunNotFoundError,
    RecoverableAuditError,
    DriftDetectionEngine,
    AuditJobQueue,
)

__all__ = [
    "VOLATILE_METADATA_KEYS",
    "build_canonical_snapshot_payload",
    "compute_config_fingerprint",
    "diff_canonical_configs",
    "classify_drift_severity",
    "sanitize_state_dict",
    "AuditRunNotFoundError",
    "RecoverableAuditError",
    "DriftDetectionEngine",
    "AuditJobQueue",
]
