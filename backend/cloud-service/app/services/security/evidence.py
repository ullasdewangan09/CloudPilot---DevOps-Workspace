"""
CloudPilot — Sanitized Security Evidence Builder (Phase 3C.3).

Constructs structured, JSON-serializable, strictly secret-free evidence payloads
for CloudSecurityFinding records across Network, Storage, Database, Compute, and
Configuration controls.
"""

from typing import Any, Dict, List, Optional

from app.models.cloud_resource import CloudResource

FORBIDDEN_EVIDENCE_KEYS = {
    "role_arn",
    "external_id",
    "access_key",
    "secret_key",
    "session_token",
    "password",
    "master_password",
    "credentials",
}


def sanitize_evidence(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively strips any accidentally passed secret-bearing keys from evidence dicts."""
    clean: Dict[str, Any] = {}
    for k, v in payload.items():
        if str(k).lower() in FORBIDDEN_EVIDENCE_KEYS:
            continue
        if isinstance(v, dict):
            clean[k] = sanitize_evidence(v)
        elif isinstance(v, list):
            clean[k] = [sanitize_evidence(i) if isinstance(i, dict) else i for i in v]
        else:
            clean[k] = v
    return clean


class SecurityEvidenceBuilder:
    """Factory helpers producing standardized evidence records per resource control."""

    @staticmethod
    def base_resource_evidence(res: CloudResource, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "resource_type": res.resource_type,
            "provider_resource_id": res.provider_resource_id,
            "region": res.region,
            "status": res.status,
        }
        if extra:
            payload.update(extra)
        return sanitize_evidence(payload)

    @staticmethod
    def for_network_sg(
        sg_id: str,
        region: str,
        associated_resource_ids: List[str],
        rule_evidence: Dict[str, Any],
    ) -> Dict[str, Any]:
        return sanitize_evidence({
            "resource_type": "security_group",
            "provider_resource_id": sg_id,
            "region": region,
            "associated_resource_ids": associated_resource_ids,
            **rule_evidence,
        })

    @staticmethod
    def for_s3_bucket(
        bucket: CloudResource,
        check: str,
        observed: Dict[str, Any],
    ) -> Dict[str, Any]:
        return SecurityEvidenceBuilder.base_resource_evidence(
            bucket,
            {"check": check, **observed},
        )

    @staticmethod
    def for_rds_instance(
        db_res: CloudResource,
        check: str,
        observed: Dict[str, Any],
    ) -> Dict[str, Any]:
        return SecurityEvidenceBuilder.base_resource_evidence(
            db_res,
            {"check": check, **observed},
        )

    @staticmethod
    def for_ec2_instance(
        ec2_res: CloudResource,
        check: str,
        observed: Dict[str, Any],
    ) -> Dict[str, Any]:
        return SecurityEvidenceBuilder.base_resource_evidence(
            ec2_res,
            {"check": check, **observed},
        )
