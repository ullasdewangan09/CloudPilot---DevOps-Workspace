import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Optional, Dict, Any, List
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


# ── CloudResource Schemas ────────────────────────────────────────────────────

class CloudResourceBase(BaseModel):
    provider: str = "aws"
    resource_type: str
    provider_resource_id: str
    name: Optional[str] = None
    region: str
    status: str = "unknown"
    tags: Dict[str, Any] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class CloudResourceCreate(CloudResourceBase):
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID


class CloudResourceResponse(CloudResourceBase):
    id: uuid.UUID
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    is_deleted: bool = False
    first_discovered_at: datetime
    last_discovered_at: datetime
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @model_validator(mode="before")
    @classmethod
    def extract_orm_attributes(cls, data: Any) -> Any:
        """
        Safely extract resource_metadata and attributes from SQLAlchemy ORM instances,
        preventing attribute collision between SQLAlchemy Base.metadata and Column metadata.
        """
        if hasattr(data, "__dict__") or hasattr(data, "metadata_"):
            res_meta = getattr(data, "resource_metadata", None)
            if res_meta is None:
                res_meta = getattr(data, "metadata_", {})
            return {
                "id": getattr(data, "id", None),
                "cloud_account_id": getattr(data, "cloud_account_id", None),
                "workspace_id": getattr(data, "workspace_id", None),
                "provider": getattr(data, "provider", "aws"),
                "resource_type": getattr(data, "resource_type", ""),
                "provider_resource_id": getattr(data, "provider_resource_id", ""),
                "name": getattr(data, "name", None),
                "region": getattr(data, "region", ""),
                "status": getattr(data, "status", "unknown"),
                "tags": getattr(data, "tags", {}) or {},
                "metadata": res_meta or {},
                "is_deleted": bool(getattr(data, "is_deleted", False)),
                "first_discovered_at": getattr(data, "first_discovered_at", None),
                "last_discovered_at": getattr(data, "last_discovered_at", None),
                "created_at": getattr(data, "created_at", None),
                "updated_at": getattr(data, "updated_at", None),
            }
        return data


class CloudResourceListResponse(BaseModel):
    items: List[CloudResourceResponse]
    total: int
    page: int
    limit: int


class ResourceSummaryResponse(BaseModel):
    cloud_account_id: uuid.UUID
    total_active_resources: int
    ec2_instances: int
    s3_buckets: int
    vpc_resources: int
    rds_instances: int
    by_region: Dict[str, int] = Field(default_factory=dict)
    by_status: Dict[str, int] = Field(default_factory=dict)


# ── CloudSyncJob Schemas ─────────────────────────────────────────────────────

class CloudSyncJobBase(BaseModel):
    sync_type: str = "full"
    status: str = "pending"
    total_resources: int = 0
    discovered_resources: int = 0
    updated_resources: int = 0
    deleted_resources: int = 0
    summary: Dict[str, Any] = Field(default_factory=dict)
    errors: List[Dict[str, Any]] = Field(default_factory=list)


class CloudSyncJobResponse(CloudSyncJobBase):
    id: uuid.UUID
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    triggered_by_user_id: Optional[int] = None
    worker_id: Optional[str] = None
    lease_token: Optional[str] = None
    correlation_id: Optional[str] = None
    attempts: int = 0
    max_attempts: int = 3
    heartbeat_at: Optional[datetime] = None
    next_retry_at: Optional[datetime] = None
    started_at: datetime
    completed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CloudSyncJobListResponse(BaseModel):
    items: List[CloudSyncJobResponse]
    total: int
    page: int
    limit: int


class SyncStatusResponse(BaseModel):
    cloud_account_id: uuid.UUID
    has_active_job: bool
    active_job: Optional[CloudSyncJobResponse] = None
    latest_job: Optional[CloudSyncJobResponse] = None


class SyncTriggerRequest(BaseModel):
    sync_type: str = Field(
        default="full",
        description="Type of synchronization to perform: 'full', 'ec2', 's3', 'vpc', 'rds'"
    )

    @field_validator("sync_type")
    @classmethod
    def validate_sync_type(cls, v: str) -> str:
        valid_types = {"full", "ec2", "s3", "vpc", "rds"}
        val = v.lower().strip()
        if val not in valid_types:
            raise ValueError(f"Invalid sync_type '{v}'. Must be one of: {', '.join(sorted(valid_types))}")
        return val


class SyncTriggerResponse(BaseModel):
    job_id: uuid.UUID
    cloud_account_id: uuid.UUID
    status: str = "pending"
    sync_type: str = "full"
    message: str
    created_at: datetime


# ── Verification Schemas ─────────────────────────────────────────────────────

class CloudAccountVerifyResponse(BaseModel):
    status: str = "verified"
    provider: str = "aws"
    account_id: str
    assumed_role_arn: str
    user_id: Optional[str] = None
    verified_at: datetime


# ── Resource Relationship Schemas (Phase 3C.1) ───────────────────────────────

class ConnectedResourceNodeSchema(BaseModel):
    """Sanitized resource summary attached to relationship & connection API responses."""
    id: uuid.UUID
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    provider: str
    resource_type: str
    provider_resource_id: str
    name: Optional[str] = None
    region: str
    status: str

    model_config = ConfigDict(from_attributes=True)


class CloudResourceRelationshipResponse(BaseModel):
    id: uuid.UUID
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    source_resource_id: uuid.UUID
    target_resource_id: uuid.UUID
    relationship_type: str
    source_resource: Optional[ConnectedResourceNodeSchema] = None
    target_resource: Optional[ConnectedResourceNodeSchema] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CloudResourceRelationshipListResponse(BaseModel):
    items: List[CloudResourceRelationshipResponse]
    total: int
    page: int
    limit: int


class ResourceConnectionItem(BaseModel):
    direction: str  # "outgoing" | "incoming"
    relationship_id: uuid.UUID
    relationship_type: str
    resource: ConnectedResourceNodeSchema
    created_at: datetime
    updated_at: datetime


class ResourceConnectionsResponse(BaseModel):
    resource_id: uuid.UUID
    items: List[ResourceConnectionItem]
    total: int
    page: int
    limit: int


# ── Infrastructure Intelligence Schemas (Phase 3C.2) ─────────────────────────

class InfrastructureInsightResponse(BaseModel):
    id: uuid.UUID
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    resource_id: Optional[uuid.UUID] = None
    insight_key: str
    category: str
    severity: str
    status: str
    title: str
    description: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    recommendation: str
    first_detected_at: datetime
    last_detected_at: datetime
    resolved_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class InfrastructureInsightListResponse(BaseModel):
    items: List[InfrastructureInsightResponse]
    total: int
    page: int
    limit: int


class TopologyEdgeSchema(BaseModel):
    relationship_id: uuid.UUID
    source_resource_id: uuid.UUID
    target_resource_id: uuid.UUID
    relationship_type: str


class TopologyNodeSchema(BaseModel):
    resource: ConnectedResourceNodeSchema
    depth: int


class ResourceTopologyResponse(BaseModel):
    root_resource_id: uuid.UUID
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    max_depth: int
    direction: str
    total_connected_resources: int
    total_edges: int
    nodes: List[TopologyNodeSchema] = Field(default_factory=list)
    edges: List[TopologyEdgeSchema] = Field(default_factory=list)
    dependency_summary: Dict[str, int] = Field(default_factory=dict)


class AccountTopologySummaryResponse(BaseModel):
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    total_active_resources: int
    total_relationships: int
    connected_resources: int
    isolated_resources: int
    by_resource_type: Dict[str, int] = Field(default_factory=dict)
    by_relationship_type: Dict[str, int] = Field(default_factory=dict)


class WorkspaceTopologySummaryResponse(BaseModel):
    workspace_id: uuid.UUID
    total_accounts: int
    total_active_resources: int
    total_relationships: int
    connected_resources: int
    isolated_resources: int
    by_resource_type: Dict[str, int] = Field(default_factory=dict)
    by_relationship_type: Dict[str, int] = Field(default_factory=dict)
    accounts: List[AccountTopologySummaryResponse] = Field(default_factory=list)


class OrphanFindingSchema(BaseModel):
    resource: ConnectedResourceNodeSchema
    classification: str  # "missing_relationship" | "incomplete_discovery" | "dangling_reference" | "unsupported_relationship" | "standalone"
    severity: str
    expected_relationship: Optional[str] = None
    missing_target_type: Optional[str] = None
    reason: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    recommendation: str


class OrphanAnalysisResponse(BaseModel):
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    total_resources_evaluated: int
    missing_relationship_count: int
    incomplete_discovery_count: int
    dangling_reference_count: int
    standalone_count: int
    findings: List[OrphanFindingSchema] = Field(default_factory=list)


class ConnectivityCheckSchema(BaseModel):
    resource: ConnectedResourceNodeSchema
    check_type: str
    status: str  # "associated" | "missing_association" | "inconsistent" | "incomplete_discovery"
    severity: str
    description: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    recommendation: str


class ConnectivityDiagnosticsResponse(BaseModel):
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    disclaimer: str
    total_checks: int
    healthy_associations: int
    missing_associations: int
    inconsistent_associations: int
    incomplete_discovery_count: int
    checks: List[ConnectivityCheckSchema] = Field(default_factory=list)


class ExposureFindingSchema(BaseModel):
    security_group: ConnectedResourceNodeSchema
    finding_type: str
    severity: str
    title: str
    description: str
    rule_evidence: Dict[str, Any] = Field(default_factory=dict)
    associated_resources: List[ConnectedResourceNodeSchema] = Field(default_factory=list)
    reasoning: str
    recommendation: str


class ExposureAnalysisResponse(BaseModel):
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    disclaimer: str
    total_security_groups_evaluated: int
    total_findings: int
    findings_by_severity: Dict[str, int] = Field(default_factory=dict)
    findings: List[ExposureFindingSchema] = Field(default_factory=list)


class BlastRadiusNodeSchema(BaseModel):
    resource: ConnectedResourceNodeSchema
    depth: int
    impact_scope: str  # "direct" | "indirect"
    via_relationship_types: List[str] = Field(default_factory=list)


class BlastRadiusResponse(BaseModel):
    root_resource: ConnectedResourceNodeSchema
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    max_depth: int
    relationship_type_filter: Optional[str] = None
    disclaimer: str
    direct_impact_count: int
    indirect_impact_count: int
    total_potentially_affected: int
    affected_by_resource_type: Dict[str, int] = Field(default_factory=dict)
    affected_by_depth: Dict[str, int] = Field(default_factory=dict)
    affected_resources: List[BlastRadiusNodeSchema] = Field(default_factory=list)


class IntelligenceAnalysisRunResponse(BaseModel):
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    insights_created: int
    insights_updated: int
    insights_resolved: int
    total_active_insights: int
    analyzed_at: datetime


# ── Cloud Security Posture Schemas (Phase 3C.3) ──────────────────────────────

class SecurityRuleMetadataSchema(BaseModel):
    rule_id: str
    rule_version: str
    name: str
    description: str
    category: str
    default_severity: str
    affected_resource_types: List[str] = Field(default_factory=list)
    required_metadata: List[str] = Field(default_factory=list)
    evaluation_mode: str  # "supported" | "conditional_on_metadata"
    required_aws_permissions: List[str] = Field(default_factory=list)


class UnsupportedSecurityCheckSchema(BaseModel):
    rule_id: str
    rule_version: str
    name: str
    category: str
    affected_resource_type: str
    affected_resource_count: int
    reason: str
    required_aws_permissions: List[str] = Field(default_factory=list)


class SecurityFindingResponse(BaseModel):
    id: uuid.UUID
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    resource_id: Optional[uuid.UUID] = None
    finding_key: str
    rule_id: str
    rule_version: str
    category: str
    classification: str
    severity: str
    status: str
    title: str
    description: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    remediation: str
    first_detected_at: datetime
    last_detected_at: datetime
    resolved_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SecurityFindingListResponse(BaseModel):
    items: List[SecurityFindingResponse]
    total: int
    page: int
    limit: int


class AccountSecuritySummaryResponse(BaseModel):
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    total_evaluated_resources: int
    total_active_findings: int
    total_resolved_findings: int
    confirmed_misconfigurations: int
    potential_risks: int
    insufficient_data_count: int
    by_severity: Dict[str, int] = Field(default_factory=dict)
    by_category: Dict[str, int] = Field(default_factory=dict)
    by_rule_id: Dict[str, int] = Field(default_factory=dict)
    posture_index: Optional[float] = None
    scoring_methodology: str
    disclaimer: str
    unsupported_checks: List[UnsupportedSecurityCheckSchema] = Field(default_factory=list)
    last_assessed_at: Optional[datetime] = None


class WorkspaceSecuritySummaryResponse(BaseModel):
    workspace_id: uuid.UUID
    total_accounts: int
    total_evaluated_resources: int
    total_active_findings: int
    total_resolved_findings: int
    confirmed_misconfigurations: int
    potential_risks: int
    insufficient_data_count: int
    by_severity: Dict[str, int] = Field(default_factory=dict)
    by_category: Dict[str, int] = Field(default_factory=dict)
    posture_index: Optional[float] = None
    scoring_methodology: str
    disclaimer: str
    accounts: List[AccountSecuritySummaryResponse] = Field(default_factory=list)


class SecurityAssessmentRunResponse(BaseModel):
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    findings_created: int
    findings_updated: int
    findings_resolved: int
    total_active_findings: int
    confirmed_misconfigurations: int
    potential_risks: int
    insufficient_data_count: int
    unsupported_checks: List[UnsupportedSecurityCheckSchema] = Field(default_factory=list)
    assessed_at: datetime


class SecurityRuleCatalogResponse(BaseModel):
    total_rules: int
    disclaimer: str
    rules: List[SecurityRuleMetadataSchema] = Field(default_factory=list)


# ── Cloud Cost Intelligence & FinOps Schemas (Phase 3C.4) ────────────────────

class CurrencyTotalSchema(BaseModel):
    currency: str
    unblended_cost: str
    amortized_cost: Optional[str] = None
    record_count: int


class CostSummaryResponse(BaseModel):
    workspace_id: uuid.UUID
    cloud_account_id: Optional[uuid.UUID] = None
    start_date: date
    end_date: date
    granularity: str
    has_data: bool
    currency_totals: List[CurrencyTotalSchema] = Field(default_factory=list)
    top_services: List[Dict[str, Any]] = Field(default_factory=list)
    by_region: List[Dict[str, Any]] = Field(default_factory=list)
    data_completeness_note: str
    disclaimer: str


class DailyCostPointSchema(BaseModel):
    usage_date: date
    currency: str
    unblended_cost: str
    amortized_cost: Optional[str] = None
    estimated: bool = False
    service_count: int


class DailyCostListResponse(BaseModel):
    items: List[DailyCostPointSchema]
    total: int
    page: int
    limit: int
    start_date: date
    end_date: date


class MonthlyCostPointSchema(BaseModel):
    month: str  # YYYY-MM
    currency: str
    unblended_cost: str
    amortized_cost: Optional[str] = None
    days_with_data: int


class MonthlyCostListResponse(BaseModel):
    items: List[MonthlyCostPointSchema]
    total: int
    page: int
    limit: int
    start_date: date
    end_date: date


class ServiceCostBreakdownSchema(BaseModel):
    service: str
    currency: str
    unblended_cost: str
    amortized_cost: Optional[str] = None
    share_percent: Optional[float] = None
    record_count: int


class ServiceCostListResponse(BaseModel):
    items: List[ServiceCostBreakdownSchema]
    total: int
    page: int
    limit: int
    start_date: date
    end_date: date


class CostTrendPeriodSchema(BaseModel):
    start_date: date
    end_date: date
    currency: str
    current_cost: str
    previous_cost: Optional[str] = None
    delta_amount: Optional[str] = None
    percentage_change: Optional[float] = None
    trend_status: str  # "increased" | "decreased" | "unchanged" | "zero_baseline" | "no_baseline"


class CostTrendsResponse(BaseModel):
    workspace_id: uuid.UUID
    cloud_account_id: Optional[uuid.UUID] = None
    current_start: date
    current_end: date
    previous_start: date
    previous_end: date
    trends_by_currency: List[CostTrendPeriodSchema] = Field(default_factory=list)
    daily_series: List[DailyCostPointSchema] = Field(default_factory=list)


class CostAnomalySchema(BaseModel):
    detection_date: date
    cloud_account_id: uuid.UUID
    service: str
    currency: str
    actual_cost: str
    baseline_cost: str
    baseline_std_dev: str
    deviation_amount: str
    deviation_percent: Optional[float] = None
    severity: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    explanation: str


class CostAnomalyListResponse(BaseModel):
    items: List[CostAnomalySchema]
    total: int
    page: int
    limit: int
    methodology: str
    min_history_days: int


class FinOpsRecommendationSchema(BaseModel):
    recommendation_id: str
    rule_id: str
    title: str
    category: str
    severity: str
    cloud_account_id: Optional[uuid.UUID] = None
    service: Optional[str] = None
    currency: Optional[str] = None
    observed_spend: Optional[str] = None
    description: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    advisory_action: str
    estimated_savings_note: str


class FinOpsRecommendationListResponse(BaseModel):
    items: List[FinOpsRecommendationSchema]
    total: int
    page: int
    limit: int
    unsupported_checks: List[Dict[str, Any]] = Field(default_factory=list)
    disclaimer: str


class BudgetCreate(BaseModel):
    workspace_id: uuid.UUID
    cloud_account_id: Optional[uuid.UUID] = None
    budget_name: str = Field(..., min_length=2, max_length=150)
    amount: Decimal = Field(..., gt=Decimal("0"))
    currency: str = Field(default="USD", min_length=3, max_length=10)
    period: str = Field(default="monthly")
    threshold_percent: Decimal = Field(default=Decimal("80.00"), gt=Decimal("0"), le=Decimal("100"))
    critical_threshold_percent: Decimal = Field(default=Decimal("95.00"), gt=Decimal("0"), le=Decimal("100"))
    enabled: bool = True

    @field_validator("currency")
    @classmethod
    def normalize_currency(cls, v: str) -> str:
        c = v.strip().upper()
        if not c.isalpha():
            raise ValueError("Currency must be a valid alphabetic ISO code (e.g., USD, EUR)")
        return c

    @field_validator("period")
    @classmethod
    def validate_period(cls, v: str) -> str:
        p = v.strip().lower()
        if p != "monthly":
            raise ValueError("Only 'monthly' budget period is supported in Phase 3C.4")
        return p

    @model_validator(mode="after")
    def validate_thresholds(self) -> "BudgetCreate":
        if self.critical_threshold_percent < self.threshold_percent:
            raise ValueError("critical_threshold_percent must be >= threshold_percent")
        return self


class BudgetUpdate(BaseModel):
    budget_name: Optional[str] = Field(default=None, min_length=2, max_length=150)
    amount: Optional[Decimal] = Field(default=None, gt=Decimal("0"))
    currency: Optional[str] = Field(default=None, min_length=3, max_length=10)
    threshold_percent: Optional[Decimal] = Field(default=None, gt=Decimal("0"), le=Decimal("100"))
    critical_threshold_percent: Optional[Decimal] = Field(default=None, gt=Decimal("0"), le=Decimal("100"))
    enabled: Optional[bool] = None

    @field_validator("currency")
    @classmethod
    def normalize_currency(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        c = v.strip().upper()
        if not c.isalpha():
            raise ValueError("Currency must be a valid alphabetic ISO code (e.g., USD, EUR)")
        return c


class BudgetEvaluationResponse(BaseModel):
    id: uuid.UUID
    workspace_id: uuid.UUID
    cloud_account_id: Optional[uuid.UUID] = None
    budget_name: str
    amount: str
    currency: str
    period: str
    threshold_percent: float
    critical_threshold_percent: float
    enabled: bool
    evaluation_month: str
    actual_spend: str
    usage_percent: Optional[float] = None
    status: str  # "normal" | "warning" | "critical" | "exceeded" | "disabled" | "currency_mismatch"
    projected_spend: Optional[str] = None
    projection_note: str
    threshold_methodology: str
    created_at: datetime
    updated_at: datetime


class BudgetListResponse(BaseModel):
    items: List[BudgetEvaluationResponse]
    total: int
    page: int
    limit: int


class CostSyncRequest(BaseModel):
    start_date: Optional[date] = None
    end_date: Optional[date] = None
    granularity: str = Field(default="DAILY")

    @field_validator("granularity")
    @classmethod
    def validate_granularity(cls, v: str) -> str:
        g = v.strip().upper()
        if g not in ("DAILY", "MONTHLY"):
            raise ValueError("granularity must be DAILY or MONTHLY")
        return g


class CostSyncTriggerResponse(BaseModel):
    job_id: uuid.UUID
    cloud_account_id: uuid.UUID
    status: str
    start_date: date
    end_date: date
    granularity: str
    message: str
    created_at: datetime


class CostSyncJobResponse(BaseModel):
    id: uuid.UUID
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    triggered_by_user_id: Optional[int] = None
    status: str
    start_date: date
    end_date: date
    granularity: str
    records_ingested: int
    missing_dates: List[str] = Field(default_factory=list)
    summary: Dict[str, Any] = Field(default_factory=dict)
    error_details: List[Dict[str, Any]] = Field(default_factory=list)
    retry_count: int = 0
    max_retries: int = 3
    started_at: datetime
    completed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CostSyncJobListResponse(BaseModel):
    items: List[CostSyncJobResponse]
    total: int
    page: int
    limit: int


# ── Phase 3C.5 Infrastructure Drift Detection & Audit Engine Schemas ─────────

class DriftEventResponse(BaseModel):
    id: uuid.UUID
    audit_run_id: uuid.UUID
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    resource_id: Optional[uuid.UUID] = None
    sync_job_id: Optional[uuid.UUID] = None
    resource_type: str
    region: str
    provider_resource_id: str
    resource_name: Optional[str] = None
    change_type: str
    severity: str
    previous_fingerprint: Optional[str] = None
    current_fingerprint: Optional[str] = None
    changed_fields: List[str] = Field(default_factory=list)
    before_state: Optional[Dict[str, Any]] = None
    after_state: Optional[Dict[str, Any]] = None
    summary: str
    detected_at: datetime
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class DriftEventListResponse(BaseModel):
    items: List[DriftEventResponse]
    total: int
    page: int
    limit: int


class AuditRunResponse(BaseModel):
    id: uuid.UUID
    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    sync_job_id: Optional[uuid.UUID] = None
    triggered_by_user_id: Optional[int] = None
    trigger_source: str
    status: str
    scopes_evaluated: List[Dict[str, Any]] = Field(default_factory=list)
    scopes_failed: List[Dict[str, Any]] = Field(default_factory=list)
    resources_evaluated: int = 0
    added_count: int = 0
    removed_count: int = 0
    modified_count: int = 0
    unchanged_count: int = 0
    error_details: List[Dict[str, Any]] = Field(default_factory=list)
    summary: Dict[str, Any] = Field(default_factory=dict)
    correlation_id: Optional[str] = None
    retry_count: int = 0
    max_retries: int = 3
    started_at: datetime
    completed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuditRunListResponse(BaseModel):
    items: List[AuditRunResponse]
    total: int
    page: int
    limit: int


class DriftSummaryResponse(BaseModel):
    workspace_id: uuid.UUID
    cloud_account_id: Optional[uuid.UUID] = None
    total_events: int = 0
    by_change_type: Dict[str, int] = Field(default_factory=dict)
    by_severity: Dict[str, int] = Field(default_factory=dict)
    by_resource_type: Dict[str, int] = Field(default_factory=dict)
    active_snapshots: int = 0
    removed_snapshots: int = 0
    latest_audit_run: Optional[AuditRunResponse] = None
    recent_events: List[DriftEventResponse] = Field(default_factory=list)


class AuditTriggerRequest(BaseModel):
    resource_types: Optional[List[str]] = None
    regions: Optional[List[str]] = None


class AuditTriggerResponse(BaseModel):
    audit_run_id: uuid.UUID
    cloud_account_id: uuid.UUID
    status: str
    trigger_source: str
    message: str
    created_at: datetime
