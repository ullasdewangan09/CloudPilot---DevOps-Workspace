"""
CloudPilot — Modular Cloud Security Posture Rule Registry & Evaluators (Phase 3C.3).

Every rule has:
- Explicit Rule ID & Version
- Category, Severity & Classification
- Required metadata contract (distinguishing confirmed, potential, insufficient_data, unsupported)
- Evidence builder & Non-destructive remediation guidance
- Zero duplicate SG logic: Network SG rules reuse Phase 3C.2's ExposureAnalyzer directly.
"""

import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set

from app.models.cloud_resource import (
    CloudResource,
    InsightSeverity,
    RelationshipType,
    ResourceType,
    SecurityCategory,
    SecurityClassification,
)
from app.schemas.cloud_resource import (
    ExposureAnalysisResponse,
    SecurityRuleMetadataSchema,
    UnsupportedSecurityCheckSchema,
)
from app.services.intelligence.common import AccountGraphData, get_resource_metadata
from app.services.intelligence.exposure_analyzer import ExposureAnalyzer
from app.services.security.evidence import SecurityEvidenceBuilder
from app.services.security.remediation import SecurityRecommendationEngine


@dataclass(frozen=True)
class SecurityRuleDefinition:
    rule_id: str
    rule_version: str
    name: str
    description: str
    category: str
    default_severity: str
    affected_resource_types: List[str]
    required_metadata: List[str]
    evaluation_mode: str  # "supported" | "conditional_on_metadata"
    required_aws_permissions: List[str]
    evaluator: Callable[[AccountGraphData, Optional[ExposureAnalysisResponse]], List["SecurityFindingCandidate"]]

    def to_schema(self) -> SecurityRuleMetadataSchema:
        return SecurityRuleMetadataSchema(
            rule_id=self.rule_id,
            rule_version=self.rule_version,
            name=self.name,
            description=self.description,
            category=self.category,
            default_severity=self.default_severity,
            affected_resource_types=list(self.affected_resource_types),
            required_metadata=list(self.required_metadata),
            evaluation_mode=self.evaluation_mode,
            required_aws_permissions=list(self.required_aws_permissions),
        )


@dataclass
class SecurityFindingCandidate:
    resource_id: Optional[uuid.UUID]
    finding_key: str
    rule_id: str
    rule_version: str
    category: str
    classification: str
    severity: str
    title: str
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    remediation: str = ""


# ── Helpers ──────────────────────────────────────────────────────────────────

_HIGH_RISK_EXPOSURE_TYPES = {
    "unrestricted_all_traffic",
    "exposed_management_port",
    "broad_public_port_range",
}


def _exposed_sg_ids_by_resource(exposure_report: ExposureAnalysisResponse) -> Dict[uuid.UUID, List[Dict[str, Any]]]:
    """Indexes ExposureAnalyzer findings by Security Group UUID without re-evaluating CIDRs."""
    by_sg: Dict[uuid.UUID, List[Dict[str, Any]]] = {}
    for f in exposure_report.findings:
        if f.finding_type == "missing_rule_data":
            continue
        by_sg.setdefault(f.security_group.id, []).append({
            "finding_type": f.finding_type,
            "severity": f.severity,
            "public_cidrs": f.rule_evidence.get("public_cidrs", []),
            "from_port": f.rule_evidence.get("from_port"),
            "to_port": f.rule_evidence.get("to_port"),
            "ip_protocol": f.rule_evidence.get("ip_protocol"),
            "security_group_provider_id": f.security_group.provider_resource_id,
        })
    return by_sg


# ── Network Security Rules (Reusing ExposureAnalyzer) ────────────────────────

def _map_exposure_to_rule(finding_type: str) -> Optional[tuple]:
    """Maps ExposureAnalyzer finding types cleanly onto deterministic NET rules."""
    mapping = {
        "unrestricted_all_traffic": (
            "NET-001",
            "1.0.0",
            SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
        ),
        "exposed_management_port": (
            "NET-002",
            "1.0.0",
            SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
        ),
        "broad_public_port_range": (
            "NET-003",
            "1.0.0",
            SecurityClassification.POTENTIAL_RISK.value,
        ),
        "public_web_ingress": (
            "NET-004",
            "1.0.0",
            SecurityClassification.POTENTIAL_RISK.value,
        ),
        "public_custom_ingress": (
            "NET-004",
            "1.0.0",
            SecurityClassification.POTENTIAL_RISK.value,
        ),
        "missing_rule_data": (
            "NET-005",
            "1.0.0",
            SecurityClassification.INSUFFICIENT_DATA.value,
        ),
    }
    return mapping.get(finding_type)


def _eval_network_group(
    target_rule_id: str,
    graph: AccountGraphData,
    exposure_report: Optional[ExposureAnalysisResponse] = None,
) -> List[SecurityFindingCandidate]:
    report = exposure_report or ExposureAnalyzer.analyze(graph)
    results: List[SecurityFindingCandidate] = []
    for e in report.findings:
        mapped = _map_exposure_to_rule(e.finding_type)
        if not mapped:
            continue
        rule_id, version, classification = mapped
        if rule_id != target_rule_id:
            continue

        proto = e.rule_evidence.get("ip_protocol", "na")
        fp = e.rule_evidence.get("from_port", "na")
        tp = e.rule_evidence.get("to_port", "na")
        cidrs = "_".join(sorted(e.rule_evidence.get("public_cidrs", []))) or "meta"
        key = f"{rule_id}:{e.security_group.id}:{e.finding_type}:{proto}:{fp}:{tp}:{cidrs}"[:255]

        evidence = SecurityEvidenceBuilder.for_network_sg(
            sg_id=e.security_group.provider_resource_id,
            region=e.security_group.region,
            associated_resource_ids=[r.provider_resource_id for r in e.associated_resources],
            rule_evidence=e.rule_evidence,
        )
        results.append(
            SecurityFindingCandidate(
                resource_id=e.security_group.id,
                finding_key=key,
                rule_id=rule_id,
                rule_version=version,
                category=SecurityCategory.NETWORK_SECURITY.value,
                classification=classification,
                severity=e.severity,
                title=e.title[:255],
                description=f"{e.description} {e.reasoning}",
                evidence=evidence,
                remediation=SecurityRecommendationEngine.for_rule(rule_id),
            )
        )
    return results


def eval_net_001(graph: AccountGraphData, exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    return _eval_network_group("NET-001", graph, exp)


def eval_net_002(graph: AccountGraphData, exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    return _eval_network_group("NET-002", graph, exp)


def eval_net_003(graph: AccountGraphData, exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    return _eval_network_group("NET-003", graph, exp)


def eval_net_004(graph: AccountGraphData, exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    return _eval_network_group("NET-004", graph, exp)


def eval_net_005(graph: AccountGraphData, exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    return _eval_network_group("NET-005", graph, exp)


# ── Storage Security Rules (S3) ──────────────────────────────────────────────

def eval_str_001(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """STR-001: S3 Bucket Encryption Disabled or Inaccessible (AccessDenied)."""
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.S3_BUCKET.value:
            continue
        meta = get_resource_metadata(res)
        enc = meta.get("encryption")
        perms = meta.get("permissions_accessible") or {}

        enc_status = enc.get("status") if isinstance(enc, dict) else None
        enc_error = enc.get("error") if isinstance(enc, dict) else None

        # Explicitly distinguish AccessDenied / missing permission from Disabled encryption!
        if enc_status == "Unknown" or enc_error == "AccessDenied" or perms.get("encryption") is False or not enc_status:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"STR-001:{res.id}",
                    rule_id="STR-001",
                    rule_version="1.0.0",
                    category=SecurityCategory.STORAGE_SECURITY.value,
                    classification=SecurityClassification.INSUFFICIENT_DATA.value,
                    severity=InsightSeverity.INFORMATIONAL.value,
                    title=f"S3 bucket '{res.provider_resource_id}' encryption status unverified",
                    description=(
                        f"S3 bucket '{res.provider_resource_id}' encryption configuration could not be "
                        f"verified (status='{enc_status or 'missing'}', error='{enc_error or 'none'}'). "
                        "This is treated as insufficient data rather than unencrypted storage."
                    ),
                    evidence=SecurityEvidenceBuilder.for_s3_bucket(
                        res,
                        "s3_default_encryption",
                        {"encryption_status": enc_status or "missing", "error": enc_error},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("STR-001-DATA"),
                )
            )
        elif str(enc_status).lower() == "disabled":
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"STR-001:{res.id}",
                    rule_id="STR-001",
                    rule_version="1.0.0",
                    category=SecurityCategory.STORAGE_SECURITY.value,
                    classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
                    severity=InsightSeverity.HIGH.value,
                    title=f"S3 bucket '{res.provider_resource_id}' lacks default encryption",
                    description=(
                        f"S3 bucket '{res.provider_resource_id}' reports default server-side encryption status='Disabled'."
                    ),
                    evidence=SecurityEvidenceBuilder.for_s3_bucket(
                        res,
                        "s3_default_encryption",
                        {"encryption_status": enc_status},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("STR-001"),
                )
            )
    return results


def eval_str_002(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """STR-002: S3 Bucket Versioning Disabled/Suspended or Inaccessible."""
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.S3_BUCKET.value:
            continue
        meta = get_resource_metadata(res)
        perms = meta.get("permissions_accessible") or {}
        ver = meta.get("versioning_status")

        if not ver or ver == "Unknown" or perms.get("versioning") is False:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"STR-002:{res.id}",
                    rule_id="STR-002",
                    rule_version="1.0.0",
                    category=SecurityCategory.STORAGE_SECURITY.value,
                    classification=SecurityClassification.INSUFFICIENT_DATA.value,
                    severity=InsightSeverity.INFORMATIONAL.value,
                    title=f"S3 bucket '{res.provider_resource_id}' versioning status unverified",
                    description=(
                        f"S3 bucket '{res.provider_resource_id}' versioning status is unavailable "
                        "(AccessDenied or missing metadata) and cannot be classified as enabled or disabled."
                    ),
                    evidence=SecurityEvidenceBuilder.for_s3_bucket(
                        res,
                        "s3_versioning",
                        {"versioning_status": ver or "missing"},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("STR-002-DATA"),
                )
            )
        elif str(ver).lower() in ("disabled", "suspended"):
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"STR-002:{res.id}",
                    rule_id="STR-002",
                    rule_version="1.0.0",
                    category=SecurityCategory.STORAGE_SECURITY.value,
                    classification=SecurityClassification.POTENTIAL_RISK.value,
                    severity=InsightSeverity.MEDIUM.value,
                    title=f"S3 bucket '{res.provider_resource_id}' versioning is {str(ver).lower()}",
                    description=(
                        f"S3 bucket '{res.provider_resource_id}' reports versioning_status='{ver}', "
                        "leaving objects vulnerable to irreversible overwrite or deletion."
                    ),
                    evidence=SecurityEvidenceBuilder.for_s3_bucket(
                        res,
                        "s3_versioning",
                        {"versioning_status": ver},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("STR-002"),
                )
            )
    return results


def eval_str_003(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """STR-003: S3 Public Access Block Disabled (evaluated strictly when metadata is present)."""
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.S3_BUCKET.value:
            continue
        meta = get_resource_metadata(res)
        pab = meta.get("public_access_block")
        if not isinstance(pab, dict):
            continue
        flags = {
            "BlockPublicAcls": pab.get("BlockPublicAcls"),
            "IgnorePublicAcls": pab.get("IgnorePublicAcls"),
            "BlockPublicPolicy": pab.get("BlockPublicPolicy"),
            "RestrictPublicBuckets": pab.get("RestrictPublicBuckets"),
        }
        disabled_flags = [k for k, v in flags.items() if v is False]
        if disabled_flags:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"STR-003:{res.id}",
                    rule_id="STR-003",
                    rule_version="1.0.0",
                    category=SecurityCategory.STORAGE_SECURITY.value,
                    classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
                    severity=InsightSeverity.CRITICAL.value,
                    title=f"S3 bucket '{res.provider_resource_id}' has Public Access Block disabled",
                    description=(
                        f"S3 bucket '{res.provider_resource_id}' has Public Access Block flags disabled: "
                        f"{', '.join(disabled_flags)}."
                    ),
                    evidence=SecurityEvidenceBuilder.for_s3_bucket(
                        res,
                        "s3_public_access_block",
                        {"disabled_flags": disabled_flags, "public_access_block": flags},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("STR-003"),
                )
            )
    return results


def eval_str_004(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """STR-004: S3 Bucket Policy Public Exposure (evaluated strictly when policy_status is present)."""
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.S3_BUCKET.value:
            continue
        meta = get_resource_metadata(res)
        ps = meta.get("policy_status")
        if not isinstance(ps, dict):
            continue
        if ps.get("IsPublic") is True:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"STR-004:{res.id}",
                    rule_id="STR-004",
                    rule_version="1.0.0",
                    category=SecurityCategory.STORAGE_SECURITY.value,
                    classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
                    severity=InsightSeverity.CRITICAL.value,
                    title=f"S3 bucket '{res.provider_resource_id}' policy permits public access",
                    description=f"S3 bucket '{res.provider_resource_id}' reports policy_status.IsPublic=True.",
                    evidence=SecurityEvidenceBuilder.for_s3_bucket(
                        res,
                        "s3_policy_status",
                        {"is_public": True},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("STR-004"),
                )
            )
    return results


# ── Database Security Rules (RDS) ────────────────────────────────────────────

def eval_db_001(graph: AccountGraphData, exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """DB-001: RDS Instance PubliclyAccessible=True (Critical if SG is also public, else High)."""
    report = exp or ExposureAnalyzer.analyze(graph)
    sg_exposures = _exposed_sg_ids_by_resource(report)
    results: List[SecurityFindingCandidate] = []

    for res in graph.resources:
        if res.resource_type != ResourceType.RDS_INSTANCE.value:
            continue
        meta = get_resource_metadata(res)
        if "publicly_accessible" not in meta:
            continue
        if meta.get("publicly_accessible") is True:
            sg_edges = [
                r for r in graph.outgoing.get(res.id, [])
                if r.relationship_type == RelationshipType.USES_SECURITY_GROUP.value
            ]
            exposed_sgs = []
            for edge in sg_edges:
                exposed_sgs.extend(sg_exposures.get(edge.target_resource_id, []))

            sev = InsightSeverity.CRITICAL.value if exposed_sgs else InsightSeverity.HIGH.value
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"DB-001:{res.id}",
                    rule_id="DB-001",
                    rule_version="1.0.0",
                    category=SecurityCategory.DATABASE_SECURITY.value,
                    classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
                    severity=sev,
                    title=f"RDS instance '{res.provider_resource_id}' is publicly accessible",
                    description=(
                        f"RDS instance '{res.provider_resource_id}' (engine='{meta.get('engine')}') "
                        "has publicly_accessible=True"
                        + (f" and is associated with {len(exposed_sgs)} unrestricted security group rule(s)." if exposed_sgs else ".")
                    ),
                    evidence=SecurityEvidenceBuilder.for_rds_instance(
                        res,
                        "rds_public_accessibility",
                        {
                            "publicly_accessible": True,
                            "engine": meta.get("engine"),
                            "exposed_security_group_rules": exposed_sgs,
                        },
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("DB-001"),
                )
            )
    return results


def eval_db_002(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """DB-002: RDS Instance Storage Encryption at Rest Disabled."""
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.RDS_INSTANCE.value:
            continue
        meta = get_resource_metadata(res)
        if "storage_encrypted" not in meta:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"DB-002:{res.id}",
                    rule_id="DB-002",
                    rule_version="1.0.0",
                    category=SecurityCategory.DATABASE_SECURITY.value,
                    classification=SecurityClassification.INSUFFICIENT_DATA.value,
                    severity=InsightSeverity.INFORMATIONAL.value,
                    title=f"RDS instance '{res.provider_resource_id}' encryption metadata missing",
                    description=f"RDS instance '{res.provider_resource_id}' lacks storage_encrypted metadata.",
                    evidence=SecurityEvidenceBuilder.for_rds_instance(res, "rds_storage_encryption", {"storage_encrypted": "missing"}),
                    remediation=SecurityRecommendationEngine.for_rule("INSUFFICIENT-DATA"),
                )
            )
        elif meta.get("storage_encrypted") is False:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"DB-002:{res.id}",
                    rule_id="DB-002",
                    rule_version="1.0.0",
                    category=SecurityCategory.DATABASE_SECURITY.value,
                    classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
                    severity=InsightSeverity.HIGH.value,
                    title=f"RDS instance '{res.provider_resource_id}' storage is not encrypted",
                    description=f"RDS instance '{res.provider_resource_id}' (engine='{meta.get('engine')}') has storage_encrypted=False.",
                    evidence=SecurityEvidenceBuilder.for_rds_instance(
                        res,
                        "rds_storage_encryption",
                        {"storage_encrypted": False, "engine": meta.get("engine")},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("DB-002"),
                )
            )
    return results


def eval_db_003(graph: AccountGraphData, exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """DB-003: RDS Instance Associated with Unrestricted Public Security Group."""
    report = exp or ExposureAnalyzer.analyze(graph)
    sg_exposures = _exposed_sg_ids_by_resource(report)
    results: List[SecurityFindingCandidate] = []

    for res in graph.resources:
        if res.resource_type != ResourceType.RDS_INSTANCE.value:
            continue
        meta = get_resource_metadata(res)
        sg_edges = [
            r for r in graph.outgoing.get(res.id, [])
            if r.relationship_type == RelationshipType.USES_SECURITY_GROUP.value
        ]
        risky_rules: List[Dict[str, Any]] = []
        for edge in sg_edges:
            risky_rules.extend(sg_exposures.get(edge.target_resource_id, []))

        if risky_rules:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"DB-003:{res.id}",
                    rule_id="DB-003",
                    rule_version="1.0.0",
                    category=SecurityCategory.DATABASE_SECURITY.value,
                    classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
                    severity=InsightSeverity.CRITICAL.value,
                    title=f"RDS instance '{res.provider_resource_id}' attached to unrestricted security group",
                    description=(
                        f"RDS instance '{res.provider_resource_id}' is linked via USES_SECURITY_GROUP "
                        f"to {len(risky_rules)} public ingress rule(s) allowing 0.0.0.0/0 or ::/0."
                    ),
                    evidence=SecurityEvidenceBuilder.for_rds_instance(
                        res,
                        "rds_security_group_exposure",
                        {
                            "publicly_accessible": meta.get("publicly_accessible"),
                            "exposed_sg_rules": risky_rules,
                        },
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("DB-003"),
                )
            )
    return results


def eval_db_004(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """DB-004: RDS Automated Backups Disabled (backup_retention_period == 0)."""
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.RDS_INSTANCE.value:
            continue
        meta = get_resource_metadata(res)
        retention = meta.get("backup_retention_period")
        if retention is None:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"DB-004:{res.id}",
                    rule_id="DB-004",
                    rule_version="1.0.0",
                    category=SecurityCategory.DATABASE_SECURITY.value,
                    classification=SecurityClassification.INSUFFICIENT_DATA.value,
                    severity=InsightSeverity.INFORMATIONAL.value,
                    title=f"RDS instance '{res.provider_resource_id}' backup retention metadata missing",
                    description=f"RDS instance '{res.provider_resource_id}' lacks backup_retention_period metadata.",
                    evidence=SecurityEvidenceBuilder.for_rds_instance(res, "rds_backup_retention", {"backup_retention_period": None}),
                    remediation=SecurityRecommendationEngine.for_rule("INSUFFICIENT-DATA"),
                )
            )
        elif isinstance(retention, int) and retention == 0:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"DB-004:{res.id}",
                    rule_id="DB-004",
                    rule_version="1.0.0",
                    category=SecurityCategory.DATABASE_SECURITY.value,
                    classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
                    severity=InsightSeverity.MEDIUM.value,
                    title=f"RDS instance '{res.provider_resource_id}' automated backups disabled",
                    description=f"RDS instance '{res.provider_resource_id}' has backup_retention_period=0 days.",
                    evidence=SecurityEvidenceBuilder.for_rds_instance(
                        res, "rds_backup_retention", {"backup_retention_period": 0}
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("DB-004"),
                )
            )
    return results


def eval_db_005(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """DB-005: RDS Auto Minor Version Upgrade Disabled."""
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.RDS_INSTANCE.value:
            continue
        meta = get_resource_metadata(res)
        if meta.get("auto_minor_version_upgrade") is False:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"DB-005:{res.id}",
                    rule_id="DB-005",
                    rule_version="1.0.0",
                    category=SecurityCategory.DATABASE_SECURITY.value,
                    classification=SecurityClassification.POTENTIAL_RISK.value,
                    severity=InsightSeverity.LOW.value,
                    title=f"RDS instance '{res.provider_resource_id}' auto minor version upgrade disabled",
                    description=(
                        f"RDS instance '{res.provider_resource_id}' has auto_minor_version_upgrade=False."
                    ),
                    evidence=SecurityEvidenceBuilder.for_rds_instance(
                        res,
                        "rds_auto_minor_version_upgrade",
                        {"auto_minor_version_upgrade": False, "engine": meta.get("engine"), "engine_version": meta.get("engine_version")},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("DB-005"),
                )
            )
    return results


# ── Compute Security Rules (EC2) ─────────────────────────────────────────────

def eval_cmp_001(graph: AccountGraphData, exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """CMP-001: Running EC2 Instance with Direct Public IP AND High-Risk Unrestricted Security Group."""
    report = exp or ExposureAnalyzer.analyze(graph)
    sg_exposures = _exposed_sg_ids_by_resource(report)
    results: List[SecurityFindingCandidate] = []

    for res in graph.resources:
        if res.resource_type != ResourceType.EC2_INSTANCE.value:
            continue
        if (res.status or "").lower() == "terminated":
            continue
        meta = get_resource_metadata(res)
        public_ip = meta.get("public_ip")
        if not public_ip:
            continue

        sg_edges = [
            r for r in graph.outgoing.get(res.id, [])
            if r.relationship_type == RelationshipType.USES_SECURITY_GROUP.value
        ]
        severe_rules: List[Dict[str, Any]] = []
        for edge in sg_edges:
            for item in sg_exposures.get(edge.target_resource_id, []):
                if item.get("finding_type") in _HIGH_RISK_EXPOSURE_TYPES:
                    severe_rules.append(item)

        if severe_rules:
            sev = InsightSeverity.CRITICAL.value if (res.status or "").lower() == "running" else InsightSeverity.HIGH.value
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"CMP-001:{res.id}",
                    rule_id="CMP-001",
                    rule_version="1.0.0",
                    category=SecurityCategory.COMPUTE_SECURITY.value,
                    classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
                    severity=sev,
                    title=f"EC2 instance '{res.provider_resource_id}' has public IP and exposed security group",
                    description=(
                        f"EC2 instance '{res.provider_resource_id}' (state='{res.status}', public_ip='{public_ip}') "
                        f"is associated with {len(severe_rules)} unrestricted high-risk security group rule(s)."
                    ),
                    evidence=SecurityEvidenceBuilder.for_ec2_instance(
                        res,
                        "ec2_public_ip_exposed_sg",
                        {"public_ip": public_ip, "exposed_sg_rules": severe_rules},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("CMP-001"),
                )
            )
    return results


def eval_cmp_002(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """CMP-002: Active EC2 Instance Assigned Direct Public IPv4 Address."""
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.EC2_INSTANCE.value:
            continue
        if (res.status or "").lower() == "terminated":
            continue
        meta = get_resource_metadata(res)
        public_ip = meta.get("public_ip")
        if public_ip:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"CMP-002:{res.id}",
                    rule_id="CMP-002",
                    rule_version="1.0.0",
                    category=SecurityCategory.COMPUTE_SECURITY.value,
                    classification=SecurityClassification.POTENTIAL_RISK.value,
                    severity=InsightSeverity.MEDIUM.value,
                    title=f"EC2 instance '{res.provider_resource_id}' has a direct public IP address",
                    description=(
                        f"EC2 instance '{res.provider_resource_id}' (state='{res.status}') is assigned "
                        f"public IP '{public_ip}', enabling direct external IP addressing."
                    ),
                    evidence=SecurityEvidenceBuilder.for_ec2_instance(
                        res,
                        "ec2_public_ip",
                        {"public_ip": public_ip, "subnet_id": meta.get("subnet_id"), "vpc_id": meta.get("vpc_id")},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("CMP-002"),
                )
            )
    return results


def eval_cmp_003(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """CMP-003: Non-terminated EC2 Instance Missing Security Group Association After VPC Discovery."""
    if not graph.has_vpc_discovery_context():
        return []
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.EC2_INSTANCE.value:
            continue
        if (res.status or "").lower() == "terminated":
            continue
        meta = get_resource_metadata(res)
        sg_edges = [
            r for r in graph.outgoing.get(res.id, [])
            if r.relationship_type == RelationshipType.USES_SECURITY_GROUP.value
        ]
        if not sg_edges:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"CMP-003:{res.id}",
                    rule_id="CMP-003",
                    rule_version="1.0.0",
                    category=SecurityCategory.COMPUTE_SECURITY.value,
                    classification=SecurityClassification.INSUFFICIENT_DATA.value,
                    severity=InsightSeverity.INFORMATIONAL.value,
                    title=f"EC2 instance '{res.provider_resource_id}' lacks resolved security group link",
                    description=(
                        f"EC2 instance '{res.provider_resource_id}' has no active USES_SECURITY_GROUP "
                        "relationship in CloudPilot despite VPC/SG discovery context."
                    ),
                    evidence=SecurityEvidenceBuilder.for_ec2_instance(
                        res,
                        "ec2_security_group_association",
                        {"declared_security_groups": meta.get("security_groups", [])},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("CMP-003"),
                )
            )
    return results


def eval_cmp_004(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """CMP-004: EC2 IMDSv2 Not Enforced (evaluated strictly when metadata_options exists)."""
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.EC2_INSTANCE.value:
            continue
        if (res.status or "").lower() == "terminated":
            continue
        meta = get_resource_metadata(res)
        mo = meta.get("metadata_options")
        if not isinstance(mo, dict):
            continue
        http_tokens = str(mo.get("http_tokens") or mo.get("HttpTokens") or "").lower()
        if http_tokens and http_tokens != "required":
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"CMP-004:{res.id}",
                    rule_id="CMP-004",
                    rule_version="1.0.0",
                    category=SecurityCategory.COMPUTE_SECURITY.value,
                    classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
                    severity=InsightSeverity.MEDIUM.value,
                    title=f"EC2 instance '{res.provider_resource_id}' does not enforce IMDSv2",
                    description=(
                        f"EC2 instance '{res.provider_resource_id}' has metadata_options.http_tokens='{http_tokens}' "
                        "instead of 'required'."
                    ),
                    evidence=SecurityEvidenceBuilder.for_ec2_instance(
                        res,
                        "ec2_imdsv2_enforcement",
                        {"http_tokens": http_tokens},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("CMP-004"),
                )
            )
    return results


# ── Configuration Security Rules ─────────────────────────────────────────────

def eval_cfg_001(graph: AccountGraphData, _exp: Optional[ExposureAnalysisResponse] = None) -> List[SecurityFindingCandidate]:
    """CFG-001: Active Compute/Database Workloads Running Inside AWS Default VPC."""
    results: List[SecurityFindingCandidate] = []
    for res in graph.resources:
        if res.resource_type != ResourceType.VPC.value:
            continue
        meta = get_resource_metadata(res)
        if meta.get("is_default") is not True:
            continue
        attached_workloads = []
        for edge in graph.incoming.get(res.id, []):
            if edge.relationship_type == RelationshipType.BELONGS_TO_VPC.value:
                src = graph.resource_by_id.get(edge.source_resource_id)
                if src and src.resource_type in (ResourceType.EC2_INSTANCE.value, ResourceType.RDS_INSTANCE.value):
                    if (src.status or "").lower() != "terminated":
                        attached_workloads.append(src.provider_resource_id)
        if attached_workloads:
            results.append(
                SecurityFindingCandidate(
                    resource_id=res.id,
                    finding_key=f"CFG-001:{res.id}",
                    rule_id="CFG-001",
                    rule_version="1.0.0",
                    category=SecurityCategory.CONFIGURATION_SECURITY.value,
                    classification=SecurityClassification.POTENTIAL_RISK.value,
                    severity=InsightSeverity.LOW.value,
                    title=f"Default VPC '{res.provider_resource_id}' hosts active workloads",
                    description=(
                        f"AWS Default VPC '{res.provider_resource_id}' currently hosts {len(attached_workloads)} "
                        "active compute/database workload(s) instead of isolated custom VPCs."
                    ),
                    evidence=SecurityEvidenceBuilder.base_resource_evidence(
                        res,
                        {"is_default": True, "workload_ids": sorted(attached_workloads)},
                    ),
                    remediation=SecurityRecommendationEngine.for_rule("CFG-001"),
                )
            )
    return results


# ── Rule Registry ────────────────────────────────────────────────────────────

RULE_CATALOG: List[SecurityRuleDefinition] = [
    SecurityRuleDefinition(
        rule_id="NET-001",
        rule_version="1.0.0",
        name="Unrestricted All-Traffic Security Group Ingress",
        description="Detects Security Group rules permitting all protocols (-1 or 0-65535) from 0.0.0.0/0 or ::/0.",
        category=SecurityCategory.NETWORK_SECURITY.value,
        default_severity=InsightSeverity.CRITICAL.value,
        affected_resource_types=[ResourceType.SECURITY_GROUP.value],
        required_metadata=["ingress_rules"],
        evaluation_mode="supported",
        required_aws_permissions=["ec2:DescribeSecurityGroups"],
        evaluator=eval_net_001,
    ),
    SecurityRuleDefinition(
        rule_id="NET-002",
        rule_version="1.0.0",
        name="Unrestricted Public Management/Database Port Ingress",
        description="Detects Security Group rules exposing SSH, RDP, Telnet, MySQL, PostgreSQL, MSSQL, Redis, or MongoDB to 0.0.0.0/0 or ::/0.",
        category=SecurityCategory.NETWORK_SECURITY.value,
        default_severity=InsightSeverity.CRITICAL.value,
        affected_resource_types=[ResourceType.SECURITY_GROUP.value],
        required_metadata=["ingress_rules"],
        evaluation_mode="supported",
        required_aws_permissions=["ec2:DescribeSecurityGroups"],
        evaluator=eval_net_002,
    ),
    SecurityRuleDefinition(
        rule_id="NET-003",
        rule_version="1.0.0",
        name="Broad Public Port Range Ingress",
        description="Detects Security Group rules opening >=100 ports publicly to 0.0.0.0/0 or ::/0.",
        category=SecurityCategory.NETWORK_SECURITY.value,
        default_severity=InsightSeverity.HIGH.value,
        affected_resource_types=[ResourceType.SECURITY_GROUP.value],
        required_metadata=["ingress_rules"],
        evaluation_mode="supported",
        required_aws_permissions=["ec2:DescribeSecurityGroups"],
        evaluator=eval_net_003,
    ),
    SecurityRuleDefinition(
        rule_id="NET-004",
        rule_version="1.0.0",
        name="Public Application Port Ingress",
        description="Identifies public internet ingress on web (80/443) or custom application ports.",
        category=SecurityCategory.NETWORK_SECURITY.value,
        default_severity=InsightSeverity.MEDIUM.value,
        affected_resource_types=[ResourceType.SECURITY_GROUP.value],
        required_metadata=["ingress_rules"],
        evaluation_mode="supported",
        required_aws_permissions=["ec2:DescribeSecurityGroups"],
        evaluator=eval_net_004,
    ),
    SecurityRuleDefinition(
        rule_id="NET-005",
        rule_version="1.0.0",
        name="Missing Security Group Rule Details",
        description="Flags Security Groups recording ingress rule counts without normalized CIDR/port details (insufficient data).",
        category=SecurityCategory.NETWORK_SECURITY.value,
        default_severity=InsightSeverity.INFORMATIONAL.value,
        affected_resource_types=[ResourceType.SECURITY_GROUP.value],
        required_metadata=["ingress_rules", "ingress_rule_count"],
        evaluation_mode="supported",
        required_aws_permissions=["ec2:DescribeSecurityGroups"],
        evaluator=eval_net_005,
    ),
    SecurityRuleDefinition(
        rule_id="STR-001",
        rule_version="1.0.0",
        name="S3 Bucket Default Encryption Disabled",
        description="Verifies S3 default server-side encryption status and separates AccessDenied into insufficient_data.",
        category=SecurityCategory.STORAGE_SECURITY.value,
        default_severity=InsightSeverity.HIGH.value,
        affected_resource_types=[ResourceType.S3_BUCKET.value],
        required_metadata=["encryption"],
        evaluation_mode="supported",
        required_aws_permissions=["s3:ListAllMyBuckets", "s3:GetEncryptionConfiguration"],
        evaluator=eval_str_001,
    ),
    SecurityRuleDefinition(
        rule_id="STR-002",
        rule_version="1.0.0",
        name="S3 Bucket Versioning Disabled or Suspended",
        description="Checks S3 bucket versioning status and reports AccessDenied cleanly as insufficient_data.",
        category=SecurityCategory.STORAGE_SECURITY.value,
        default_severity=InsightSeverity.MEDIUM.value,
        affected_resource_types=[ResourceType.S3_BUCKET.value],
        required_metadata=["versioning_status"],
        evaluation_mode="supported",
        required_aws_permissions=["s3:ListAllMyBuckets", "s3:GetBucketVersioning"],
        evaluator=eval_str_002,
    ),
    SecurityRuleDefinition(
        rule_id="STR-003",
        rule_version="1.0.0",
        name="S3 Bucket Public Access Block Disabled",
        description="Checks BlockPublicAcls/IgnorePublicAcls/BlockPublicPolicy/RestrictPublicBuckets when public_access_block metadata is present.",
        category=SecurityCategory.STORAGE_SECURITY.value,
        default_severity=InsightSeverity.CRITICAL.value,
        affected_resource_types=[ResourceType.S3_BUCKET.value],
        required_metadata=["public_access_block"],
        evaluation_mode="conditional_on_metadata",
        required_aws_permissions=["s3:GetBucketPublicAccessBlock"],
        evaluator=eval_str_003,
    ),
    SecurityRuleDefinition(
        rule_id="STR-004",
        rule_version="1.0.0",
        name="S3 Bucket Policy Public Exposure",
        description="Checks S3 bucket policy public status when policy_status metadata is collected.",
        category=SecurityCategory.STORAGE_SECURITY.value,
        default_severity=InsightSeverity.CRITICAL.value,
        affected_resource_types=[ResourceType.S3_BUCKET.value],
        required_metadata=["policy_status"],
        evaluation_mode="conditional_on_metadata",
        required_aws_permissions=["s3:GetBucketPolicyStatus"],
        evaluator=eval_str_004,
    ),
    SecurityRuleDefinition(
        rule_id="DB-001",
        rule_version="1.0.0",
        name="RDS Instance Publicly Accessible",
        description="Detects RDS DB instances configured with PubliclyAccessible=True.",
        category=SecurityCategory.DATABASE_SECURITY.value,
        default_severity=InsightSeverity.HIGH.value,
        affected_resource_types=[ResourceType.RDS_INSTANCE.value],
        required_metadata=["publicly_accessible"],
        evaluation_mode="supported",
        required_aws_permissions=["rds:DescribeDBInstances"],
        evaluator=eval_db_001,
    ),
    SecurityRuleDefinition(
        rule_id="DB-002",
        rule_version="1.0.0",
        name="RDS Storage Encryption at Rest Disabled",
        description="Detects RDS DB instances where storage_encrypted=False.",
        category=SecurityCategory.DATABASE_SECURITY.value,
        default_severity=InsightSeverity.HIGH.value,
        affected_resource_types=[ResourceType.RDS_INSTANCE.value],
        required_metadata=["storage_encrypted"],
        evaluation_mode="supported",
        required_aws_permissions=["rds:DescribeDBInstances"],
        evaluator=eval_db_002,
    ),
    SecurityRuleDefinition(
        rule_id="DB-003",
        rule_version="1.0.0",
        name="RDS Instance Linked to Unrestricted Public Security Group",
        description="Detects RDS instances associated via USES_SECURITY_GROUP with Security Groups permitting 0.0.0.0/0 or ::/0 ingress.",
        category=SecurityCategory.DATABASE_SECURITY.value,
        default_severity=InsightSeverity.CRITICAL.value,
        affected_resource_types=[ResourceType.RDS_INSTANCE.value],
        required_metadata=["vpc_security_groups"],
        evaluation_mode="supported",
        required_aws_permissions=["rds:DescribeDBInstances", "ec2:DescribeSecurityGroups"],
        evaluator=eval_db_003,
    ),
    SecurityRuleDefinition(
        rule_id="DB-004",
        rule_version="1.0.0",
        name="RDS Automated Backups Disabled",
        description="Detects RDS instances with backup_retention_period set to 0.",
        category=SecurityCategory.DATABASE_SECURITY.value,
        default_severity=InsightSeverity.MEDIUM.value,
        affected_resource_types=[ResourceType.RDS_INSTANCE.value],
        required_metadata=["backup_retention_period"],
        evaluation_mode="supported",
        required_aws_permissions=["rds:DescribeDBInstances"],
        evaluator=eval_db_004,
    ),
    SecurityRuleDefinition(
        rule_id="DB-005",
        rule_version="1.0.0",
        name="RDS Auto Minor Version Upgrade Disabled",
        description="Detects RDS instances where auto_minor_version_upgrade=False.",
        category=SecurityCategory.DATABASE_SECURITY.value,
        default_severity=InsightSeverity.LOW.value,
        affected_resource_types=[ResourceType.RDS_INSTANCE.value],
        required_metadata=["auto_minor_version_upgrade"],
        evaluation_mode="supported",
        required_aws_permissions=["rds:DescribeDBInstances"],
        evaluator=eval_db_005,
    ),
    SecurityRuleDefinition(
        rule_id="CMP-001",
        rule_version="1.0.0",
        name="EC2 Instance Public IP Combined with Unrestricted Security Group",
        description="Detects non-terminated EC2 instances with a public IP attached to high-risk public security group rules.",
        category=SecurityCategory.COMPUTE_SECURITY.value,
        default_severity=InsightSeverity.CRITICAL.value,
        affected_resource_types=[ResourceType.EC2_INSTANCE.value],
        required_metadata=["public_ip", "security_groups"],
        evaluation_mode="supported",
        required_aws_permissions=["ec2:DescribeInstances", "ec2:DescribeSecurityGroups"],
        evaluator=eval_cmp_001,
    ),
    SecurityRuleDefinition(
        rule_id="CMP-002",
        rule_version="1.0.0",
        name="EC2 Instance Assigned Direct Public IPv4 Address",
        description="Flags active non-terminated EC2 instances assigned a public IP address.",
        category=SecurityCategory.COMPUTE_SECURITY.value,
        default_severity=InsightSeverity.MEDIUM.value,
        affected_resource_types=[ResourceType.EC2_INSTANCE.value],
        required_metadata=["public_ip"],
        evaluation_mode="supported",
        required_aws_permissions=["ec2:DescribeInstances"],
        evaluator=eval_cmp_002,
    ),
    SecurityRuleDefinition(
        rule_id="CMP-003",
        rule_version="1.0.0",
        name="EC2 Instance Missing Security Group Association",
        description="Flags active EC2 instances lacking resolved security group relationships when VPC context is present.",
        category=SecurityCategory.COMPUTE_SECURITY.value,
        default_severity=InsightSeverity.INFORMATIONAL.value,
        affected_resource_types=[ResourceType.EC2_INSTANCE.value],
        required_metadata=["security_groups"],
        evaluation_mode="supported",
        required_aws_permissions=["ec2:DescribeInstances", "ec2:DescribeSecurityGroups"],
        evaluator=eval_cmp_003,
    ),
    SecurityRuleDefinition(
        rule_id="CMP-004",
        rule_version="1.0.0",
        name="EC2 IMDSv2 Enforcement Check",
        description="Checks whether EC2 MetadataOptions enforce HttpTokens=required when metadata_options is normalized.",
        category=SecurityCategory.COMPUTE_SECURITY.value,
        default_severity=InsightSeverity.MEDIUM.value,
        affected_resource_types=[ResourceType.EC2_INSTANCE.value],
        required_metadata=["metadata_options"],
        evaluation_mode="conditional_on_metadata",
        required_aws_permissions=["ec2:DescribeInstances"],
        evaluator=eval_cmp_004,
    ),
    SecurityRuleDefinition(
        rule_id="CFG-001",
        rule_version="1.0.0",
        name="Active Workloads Deployed in Default VPC",
        description="Detects default VPCs hosting active EC2 or RDS workloads.",
        category=SecurityCategory.CONFIGURATION_SECURITY.value,
        default_severity=InsightSeverity.LOW.value,
        affected_resource_types=[ResourceType.VPC.value],
        required_metadata=["is_default"],
        evaluation_mode="supported",
        required_aws_permissions=["ec2:DescribeVpcs"],
        evaluator=eval_cfg_001,
    ),
]


class SecurityRuleRegistry:
    """Central registry exposing all deterministic Cloud Security Posture rules."""

    _RULES: Dict[str, SecurityRuleDefinition] = {r.rule_id: r for r in RULE_CATALOG}

    @classmethod
    def list_rules(cls) -> List[SecurityRuleDefinition]:
        return list(RULE_CATALOG)

    @classmethod
    def get_rule(cls, rule_id: str) -> Optional[SecurityRuleDefinition]:
        return cls._RULES.get(rule_id)

    @classmethod
    def valid_rule_ids(cls) -> Set[str]:
        return set(cls._RULES.keys())

    @classmethod
    def get_unsupported_checks(cls, graph: AccountGraphData) -> List[UnsupportedSecurityCheckSchema]:
        """
        Reports conditional rules whose required discovery metadata is absent on matching
        active resources, transparently separating unsupported checks from clean posture.
        """
        unsupported: List[UnsupportedSecurityCheckSchema] = []
        for rule in RULE_CATALOG:
            if rule.evaluation_mode != "conditional_on_metadata":
                continue
            for rtype in rule.affected_resource_types:
                matching = [
                    r for r in graph.resources
                    if r.resource_type == rtype and (r.status or "").lower() != "terminated"
                ]
                if not matching:
                    continue
                missing_count = 0
                for res in matching:
                    meta = get_resource_metadata(res)
                    if not all(k in meta and meta[k] is not None for k in rule.required_metadata):
                        missing_count += 1
                if missing_count > 0:
                    unsupported.append(
                        UnsupportedSecurityCheckSchema(
                            rule_id=rule.rule_id,
                            rule_version=rule.rule_version,
                            name=rule.name,
                            category=rule.category,
                            affected_resource_type=rtype,
                            affected_resource_count=missing_count,
                            reason=(
                                f"Current CloudPilot discovery metadata omits {rule.required_metadata} "
                                f"for {missing_count} active {rtype} resource(s)."
                            ),
                            required_aws_permissions=list(rule.required_aws_permissions),
                        )
                    )
        return unsupported
