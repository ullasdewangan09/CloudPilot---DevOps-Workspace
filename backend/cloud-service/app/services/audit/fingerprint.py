"""
CloudPilot — Canonical Resource Normalization, Deterministic Fingerprinting & Diffing (Phase 3C.5).

Design & Trade-Offs:
1. Canonical SHA-256 fingerprints are computed over normalized resource structure
   (provider, resource_type, region, provider_resource_id, name, status, tags, metadata).
2. Volatile telemetry counters (`available_ip_address_count`, transient S3 read-permission flags,
   discovery timestamps) are explicitly excluded so normal operational churn never produces
   false-positive `RESOURCE_MODIFIED` drift.
3. Unordered AWS collections (security group IDs, ingress/egress rule lists, CIDR blocks,
   subnets, route tables, tags) are recursively canonicalized and deterministically sorted.
4. Any sensitive credential-bearing keys or token patterns are redacted before persistence or
   comparison so before/after drift evidence never leaks secrets.
"""

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from app.models.cloud_resource import DriftChangeType, InsightSeverity

# Volatile fields excluded from drift configuration fingerprints
VOLATILE_METADATA_KEYS: Set[str] = {
    "available_ip_address_count",
    "permissions_accessible",
    "first_discovered_at",
    "last_discovered_at",
    "created_at",
    "updated_at",
    "snapshot_timestamp",
}

SENSITIVE_KEY_MARKERS: Tuple[str, ...] = (
    "password",
    "secret",
    "session_token",
    "access_key",
    "secret_key",
    "private_key",
    "external_id",
    "role_arn",
    "credential",
    "auth_token",
    "jwt",
)

HIGH_RISK_DRIFT_FIELDS: Tuple[str, ...] = (
    "metadata.ingress_rules",
    "metadata.egress_rules",
    "metadata.ingress_rule_count",
    "metadata.egress_rule_count",
    "metadata.publicly_accessible",
    "metadata.encryption",
    "metadata.security_groups",
    "metadata.vpc_security_groups",
    "metadata.public_ip",
    "metadata.vpc_id",
    "metadata.subnet_id",
    "metadata.map_public_ip_on_launch",
    "metadata.versioning_status",
    "metadata.storage_encrypted",
    "metadata.iam_instance_profile",
    "status",
)


def _redact_string(val: str) -> str:
    val = re.sub(r"AKIA[0-9A-Z]{16}", "[REDACTED_ACCESS_KEY]", val)
    val = re.sub(r"ASIA[0-9A-Z]{16}", "[REDACTED_TEMP_KEY]", val)
    val = re.sub(r"(?i)(token|secret|password|external_id|externalid)=[^\s&'\"]+", r"\1=[REDACTED]", val)
    return val


def _is_sensitive_key(key: str) -> bool:
    low = key.lower().strip()
    if low == "token" or low.endswith("_token"):
        return True
    return any(marker in low for marker in SENSITIVE_KEY_MARKERS)


def _canonicalize_value(val: Any) -> Any:
    """
    Recursively normalizes Python objects into canonical, JSON-serializable,
    order-independent representations while omitting volatile fields and redacting secrets.
    """
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val
    if isinstance(val, str):
        return _redact_string(val)
    if isinstance(val, dict):
        result: Dict[str, Any] = {}
        for k in sorted(val.keys(), key=lambda x: str(x)):
            key_str = str(k)
            if key_str in VOLATILE_METADATA_KEYS:
                continue
            if _is_sensitive_key(key_str):
                result[key_str] = "[REDACTED]" if val[k] is not None else None
                continue
            result[key_str] = _canonicalize_value(val[k])
        return result
    if isinstance(val, (list, tuple, set)):
        normalized_items = [_canonicalize_value(item) for item in val]
        return sorted(
            normalized_items,
            key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"), default=str),
        )
    return _redact_string(str(val))


def sanitize_state_dict(data: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Sanitizes an arbitrary state dictionary before returning or persisting drift evidence."""
    if data is None:
        return None
    if not isinstance(data, dict):
        return {"value": _canonicalize_value(data)}
    return _canonicalize_value(data)


def build_canonical_snapshot_payload(
    provider: str,
    resource_type: str,
    region: str,
    provider_resource_id: str,
    name: Optional[str],
    status: Optional[str],
    tags: Optional[Dict[str, Any]],
    metadata: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Produces a deterministic, canonical configuration snapshot safe for missing/partial
    metadata and free of volatile runtime noise or sensitive credentials.
    """
    raw_tags = tags if isinstance(tags, dict) else {}
    normalized_tags: Dict[str, str] = {}
    for k in sorted(raw_tags.keys(), key=lambda x: str(x)):
        key_str = str(k)
        v = raw_tags[k]
        if v is None:
            continue
        if _is_sensitive_key(key_str):
            normalized_tags[key_str] = "[REDACTED]"
        else:
            normalized_tags[key_str] = _redact_string(str(v))

    raw_metadata = metadata if isinstance(metadata, dict) else {}
    normalized_metadata = _canonicalize_value(raw_metadata)

    return {
        "provider": (provider or "aws").strip().lower(),
        "resource_type": str(resource_type).strip(),
        "region": str(region).strip(),
        "provider_resource_id": str(provider_resource_id).strip(),
        "name": _redact_string(str(name)) if name else str(provider_resource_id).strip(),
        "status": (str(status).strip().lower() if status else "unknown"),
        "tags": normalized_tags,
        "metadata": normalized_metadata if isinstance(normalized_metadata, dict) else {},
    }


def compute_config_fingerprint(canonical_payload: Dict[str, Any]) -> str:
    """Computes deterministic SHA-256 hex digest of a canonical resource snapshot."""
    serialized = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def diff_canonical_configs(
    before: Dict[str, Any],
    after: Dict[str, Any],
) -> Tuple[List[str], Dict[str, Any], Dict[str, Any]]:
    """
    Computes field-level structural diff between two canonical snapshots.
    Returns: (sorted changed field paths, compact before_state diff dict, compact after_state diff dict).
    """
    changed_fields: List[str] = []
    before_evidence: Dict[str, Any] = {}
    after_evidence: Dict[str, Any] = {}

    for top_key in ("name", "status"):
        if before.get(top_key) != after.get(top_key):
            changed_fields.append(top_key)
            before_evidence[top_key] = before.get(top_key)
            after_evidence[top_key] = after.get(top_key)

    # Tag changes
    b_tags = before.get("tags") or {}
    a_tags = after.get("tags") or {}
    if b_tags != a_tags:
        tag_before: Dict[str, Any] = {}
        tag_after: Dict[str, Any] = {}
        for tk in sorted(set(b_tags.keys()) | set(a_tags.keys())):
            if b_tags.get(tk) != a_tags.get(tk):
                changed_fields.append(f"tags.{tk}")
                tag_before[tk] = b_tags.get(tk)
                tag_after[tk] = a_tags.get(tk)
        if tag_before or tag_after:
            before_evidence["tags"] = tag_before
            after_evidence["tags"] = tag_after

    # Metadata changes
    b_meta = before.get("metadata") or {}
    a_meta = after.get("metadata") or {}
    if b_meta != a_meta:
        meta_before: Dict[str, Any] = {}
        meta_after: Dict[str, Any] = {}
        for mk in sorted(set(b_meta.keys()) | set(a_meta.keys())):
            if b_meta.get(mk) != a_meta.get(mk):
                changed_fields.append(f"metadata.{mk}")
                meta_before[mk] = b_meta.get(mk)
                meta_after[mk] = a_meta.get(mk)
        if meta_before or meta_after:
            before_evidence["metadata"] = meta_before
            after_evidence["metadata"] = meta_after

    return sorted(changed_fields), sanitize_state_dict(before_evidence) or {}, sanitize_state_dict(after_evidence) or {}


def classify_drift_severity(
    change_type: str,
    resource_type: str,
    changed_fields: List[str],
) -> str:
    """Deterministically classifies drift severity without speculative inference."""
    if change_type == DriftChangeType.RESOURCE_REMOVED.value:
        if resource_type in ("vpc", "subnet", "rds_instance", "s3_bucket", "security_group"):
            return InsightSeverity.HIGH.value
        return InsightSeverity.MEDIUM.value

    if change_type == DriftChangeType.RESOURCE_ADDED.value:
        if resource_type in ("security_group", "rds_instance", "s3_bucket"):
            return InsightSeverity.LOW.value
        return InsightSeverity.INFORMATIONAL.value

    if change_type == DriftChangeType.RESOURCE_MODIFIED.value:
        if any(
            field == risk or field.startswith(f"{risk}.")
            for field in changed_fields
            for risk in HIGH_RISK_DRIFT_FIELDS
        ):
            return InsightSeverity.HIGH.value
        if changed_fields and all(f == "name" or f.startswith("tags.") for f in changed_fields):
            return InsightSeverity.LOW.value
        return InsightSeverity.MEDIUM.value

    return InsightSeverity.MEDIUM.value
