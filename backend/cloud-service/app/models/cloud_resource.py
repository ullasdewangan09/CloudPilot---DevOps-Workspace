import enum
import uuid
from sqlalchemy import (
    Column,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    CheckConstraint,
    Integer,
    Numeric,
    String,
    Text,
    Boolean,
    UniqueConstraint,
    Index,
    desc,
    text,
)
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.core.database import Base


class SyncStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL_FAILURE = "partial_failure"
    FAILED = "failed"


class SyncType(str, enum.Enum):
    FULL = "full"
    EC2 = "ec2"
    S3 = "s3"
    VPC = "vpc"
    RDS = "rds"


class ResourceType(str, enum.Enum):
    EC2_INSTANCE = "ec2_instance"
    S3_BUCKET = "s3_bucket"
    VPC = "vpc"
    SUBNET = "subnet"
    SECURITY_GROUP = "security_group"
    INTERNET_GATEWAY = "internet_gateway"
    NAT_GATEWAY = "nat_gateway"
    ROUTE_TABLE = "route_table"
    RDS_INSTANCE = "rds_instance"
    RDS_CLUSTER = "rds_cluster"


class RelationshipType(str, enum.Enum):
    IN_SUBNET = "in_subnet"
    BELONGS_TO_VPC = "belongs_to_vpc"
    USES_SECURITY_GROUP = "uses_security_group"


class InsightCategory(str, enum.Enum):
    TOPOLOGY = "topology"
    ORPHAN = "orphan"
    CONNECTIVITY = "connectivity"
    EXPOSURE = "exposure"
    BLAST_RADIUS = "blast_radius"


class InsightSeverity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class InsightStatus(str, enum.Enum):
    ACTIVE = "active"
    RESOLVED = "resolved"


class SecurityCategory(str, enum.Enum):
    NETWORK_SECURITY = "network_security"
    STORAGE_SECURITY = "storage_security"
    DATABASE_SECURITY = "database_security"
    COMPUTE_SECURITY = "compute_security"
    CONFIGURATION_SECURITY = "configuration_security"


class SecurityClassification(str, enum.Enum):
    CONFIRMED_MISCONFIGURATION = "confirmed_misconfiguration"
    POTENTIAL_RISK = "potential_risk"
    INSUFFICIENT_DATA = "insufficient_data"


class DriftChangeType(str, enum.Enum):
    RESOURCE_ADDED = "RESOURCE_ADDED"
    RESOURCE_REMOVED = "RESOURCE_REMOVED"
    RESOURCE_MODIFIED = "RESOURCE_MODIFIED"


class AuditTriggerSource(str, enum.Enum):
    SYNC_PIPELINE = "sync_pipeline"
    MANUAL_AUDIT = "manual_audit"


class SnapshotState(str, enum.Enum):
    PRESENT = "present"
    REMOVED = "removed"


class CostGranularity(str, enum.Enum):
    DAILY = "DAILY"
    MONTHLY = "MONTHLY"


class BudgetPeriod(str, enum.Enum):
    MONTHLY = "monthly"


class BudgetStatus(str, enum.Enum):
    NORMAL = "normal"
    WARNING = "warning"
    CRITICAL = "critical"
    EXCEEDED = "exceeded"
    DISABLED = "disabled"
    CURRENCY_MISMATCH = "currency_mismatch"


class _UserRef(Base):
    """Read-only reference to shared users table for ORM foreign key resolution."""
    __tablename__ = "users"
    __table_args__ = {"extend_existing": True}
    id = Column(Integer, primary_key=True)


class CloudResource(Base):
    """
    Normalized Cloud Resource model.
    Stores normalized infrastructure attributes discovered from cloud providers.
    Uses compound unique constraint on (cloud_account_id, resource_type, provider_resource_id)
    to prevent cross-type identifier collisions while supporting idempotent upserts.
    """
    __tablename__ = "cloud_resources"
    __table_args__ = (
        UniqueConstraint(
            "cloud_account_id",
            "resource_type",
            "provider_resource_id",
            name="uq_account_resource_type_provider_id"
        ),
        UniqueConstraint(
            "id",
            "cloud_account_id",
            "workspace_id",
            name="uq_cloud_resources_id_account_workspace"
        ),
        Index("ix_cloud_resources_account_type", "cloud_account_id", "resource_type"),
        Index("ix_cloud_resources_last_discovered", "cloud_account_id", "resource_type", "last_discovered_at"),
        Index("ix_cloud_resources_tags", "tags", postgresql_using="gin"),
        {"extend_existing": True}
    )

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    # Cloud account this resource belongs to (FK references cloud_accounts.id)
    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )

    # Workspace this resource belongs to (FK references workspaces.id for tenant isolation)
    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    # Provider name (aws, azure, gcp)
    provider = Column(
        String(30),
        nullable=False,
        default="aws",
        server_default=text("'aws'"),
    )

    # Normalized resource type (ec2_instance, s3_bucket, vpc, etc.)
    resource_type = Column(
        String(50),
        nullable=False,
    )

    # Native provider identifier (e.g., i-0123456789abcdef0, my-bucket, vpc-12345)
    provider_resource_id = Column(
        String(255),
        nullable=False,
    )

    # Human-readable name or Tag:Name
    name = Column(
        String(255),
        nullable=True,
    )

    # Cloud region (e.g., us-east-1, global)
    region = Column(
        String(100),
        nullable=False,
        index=True
    )

    # Normalized operational status (running, stopped, available, terminated, etc.)
    status = Column(
        String(50),
        nullable=False,
        default="unknown",
        server_default=text("'unknown'"),
        index=True
    )

    # Cloud resource tags (e.g. {"Environment": "prod", "Owner": "devops"})
    tags = Column(
        JSONB,
        nullable=False,
        default=dict,
        server_default="{}"
    )

    # Service-specific metadata (e.g. instance type, IPs, CIDR, versioning, storage size)
    metadata_ = Column(
        "metadata",
        JSONB,
        nullable=False,
        default=dict,
        server_default="{}"
    )

    # Soft delete / reconciliation flag
    is_deleted = Column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
        index=True
    )

    # Discovery timestamp tracking
    first_discovered_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    last_discovered_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now()
    )

    # Relationship to parent CloudAccount
    account = relationship("CloudAccount", back_populates="resources")

    @property
    def resource_metadata(self):
        return self.metadata_

    @resource_metadata.setter
    def resource_metadata(self, val):
        self.metadata_ = val


class CloudSyncJob(Base):
    """
    Cloud Sync Job tracking model.
    Records metadata, statistics, errors, and progress for cloud discovery operations.
    """
    __tablename__ = "cloud_sync_jobs"
    __table_args__ = (
        Index("ix_cloud_sync_jobs_account_started", "cloud_account_id", desc("started_at")),
        Index("ix_cloud_sync_jobs_pending_claim", "status", "next_retry_at", postgresql_where=text("status = 'pending'")),
        Index("ix_cloud_sync_jobs_running_heartbeat", "status", "heartbeat_at", postgresql_where=text("status = 'running'")),
        {"extend_existing": True}
    )

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    # Cloud account targeted by this synchronization job
    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )

    # Workspace this synchronization job belongs to
    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    # User who triggered the job (None if triggered by background automation)
    triggered_by_user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    # Operational status: pending, running, completed, partial_failure, failed
    status = Column(
        String(30),
        nullable=False,
        default=SyncStatus.PENDING,
        server_default=text("'pending'"),
        index=True
    )

    # Synchronization scope: full, ec2, s3, vpc, rds
    sync_type = Column(
        String(30),
        nullable=False,
        default=SyncType.FULL,
        server_default=text("'full'"),
    )

    # Resource counts
    total_resources = Column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )

    discovered_resources = Column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )

    updated_resources = Column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )

    deleted_resources = Column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )

    # Breakdown summary: e.g. {"ec2": 10, "s3": 4, "vpc": 2, "rds": 1}
    summary = Column(
        JSONB,
        nullable=False,
        default=dict,
        server_default="{}"
    )

    # Error log: e.g. [{"service": "rds", "region": "ap-south-1", "error": "AccessDenied"}]
    errors = Column(
        JSONB,
        nullable=False,
        default=list,
        server_default="[]"
    )

    # Worker ownership and execution tracking (Phase 3B.7 & 3B.8)
    worker_id = Column(
        String(100),
        nullable=True,
    )

    lease_token = Column(
        String(100),
        nullable=True,
        index=True
    )

    correlation_id = Column(
        String(100),
        nullable=True,
        index=True
    )

    attempts = Column(
        Integer,
        nullable=False,
        default=0,
        server_default="0"
    )

    max_attempts = Column(
        Integer,
        nullable=False,
        default=3,
        server_default="3"
    )

    heartbeat_at = Column(
        DateTime(timezone=True),
        nullable=True,
    )

    next_retry_at = Column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Job lifecycle timestamps
    started_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    completed_at = Column(
        DateTime(timezone=True),
        nullable=True
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now()
    )

    # Relationship to parent CloudAccount
    account = relationship("CloudAccount", back_populates="sync_jobs")


class CloudWorkerHeartbeat(Base):
    """
    Authoritative record of background synchronization worker instances and their
    liveness/heartbeat freshness in PostgreSQL (Phase 3B.8.1).
    """
    __tablename__ = "cloud_worker_heartbeats"
    __table_args__ = (
        Index("ix_cloud_worker_heartbeats_status", "status"),
        Index("ix_cloud_worker_heartbeats_last_heartbeat", "last_heartbeat_at"),
        {"extend_existing": True}
    )

    worker_id = Column(
        String(100),
        primary_key=True,
    )

    status = Column(
        String(50),
        nullable=False,
        default="active",  # "active", "idle", "busy", "stopping", "stopped"
        server_default=text("'active'"),
    )

    hostname = Column(
        String(255),
        nullable=True
    )

    pid = Column(
        Integer,
        nullable=True
    )

    current_job_id = Column(
        UUID(as_uuid=True),
        nullable=True
    )

    last_heartbeat_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    started_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now()
    )


class CloudResourceRelationship(Base):
    """
    Directed Infrastructure Resource Relationship model (Phase 3C.1).
    Represents structural and network connectivity between two active CloudResource records
    (e.g., ec2_instance -> subnet, ec2_instance -> vpc, ec2_instance -> security_group,
    subnet -> vpc, security_group -> vpc, rds_instance -> vpc, rds_instance -> security_group).

    Database-Level Tenant & Account Consistency:
    Composite foreign keys referencing (id, cloud_account_id, workspace_id) on cloud_resources
    physically prevent relationships from spanning across cloud accounts or workspaces.
    """
    __tablename__ = "cloud_resource_relationships"
    __table_args__ = (
        UniqueConstraint(
            "cloud_account_id",
            "source_resource_id",
            "target_resource_id",
            "relationship_type",
            name="uq_resource_relationship"
        ),
        CheckConstraint(
            "source_resource_id <> target_resource_id",
            name="ck_relationship_no_self_loop"
        ),
        ForeignKeyConstraint(
            ["source_resource_id", "cloud_account_id", "workspace_id"],
            ["cloud_resources.id", "cloud_resources.cloud_account_id", "cloud_resources.workspace_id"],
            ondelete="CASCADE",
            name="fk_rel_source_account_workspace"
        ),
        ForeignKeyConstraint(
            ["target_resource_id", "cloud_account_id", "workspace_id"],
            ["cloud_resources.id", "cloud_resources.cloud_account_id", "cloud_resources.workspace_id"],
            ondelete="CASCADE",
            name="fk_rel_target_account_workspace"
        ),
        Index("ix_cloud_rel_workspace_id", "workspace_id"),
        Index("ix_cloud_rel_account_type", "cloud_account_id", "relationship_type"),
        Index("ix_cloud_rel_source", "source_resource_id", "relationship_type"),
        Index("ix_cloud_rel_target", "target_resource_id", "relationship_type"),
        {"extend_existing": True}
    )

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )

    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )

    source_resource_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_resources.id", ondelete="CASCADE"),
        nullable=False,
    )

    target_resource_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_resources.id", ondelete="CASCADE"),
        nullable=False,
    )

    relationship_type = Column(
        String(64),
        nullable=False,
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now()
    )

    source_resource = relationship(
        "CloudResource",
        foreign_keys=[source_resource_id],
        primaryjoin="CloudResourceRelationship.source_resource_id == CloudResource.id",
        passive_deletes=True,
    )

    target_resource = relationship(
        "CloudResource",
        foreign_keys=[target_resource_id],
        primaryjoin="CloudResourceRelationship.target_resource_id == CloudResource.id",
        passive_deletes=True,
    )

    account = relationship(
        "CloudAccount",
        back_populates="resource_relationships",
        passive_deletes=True,
    )


class CloudInfrastructureInsight(Base):
    """
    Persistent deterministic Infrastructure Intelligence Insight model (Phase 3C.2).
    Stores evidence-backed operational, orphan, connectivity, topology, and exposure
    findings derived strictly from persisted CloudResource & CloudResourceRelationship data.
    Deduplicated via (cloud_account_id, insight_key).
    """
    __tablename__ = "cloud_infrastructure_insights"
    __table_args__ = (
        UniqueConstraint(
            "cloud_account_id",
            "insight_key",
            name="uq_account_insight_key"
        ),
        ForeignKeyConstraint(
            ["resource_id", "cloud_account_id", "workspace_id"],
            ["cloud_resources.id", "cloud_resources.cloud_account_id", "cloud_resources.workspace_id"],
            ondelete="CASCADE",
            name="fk_insight_resource_account_workspace"
        ),
        Index("ix_cloud_insights_workspace_status", "workspace_id", "status"),
        Index("ix_cloud_insights_account_sev_status", "cloud_account_id", "severity", "status"),
        Index("ix_cloud_insights_resource", "resource_id", "status"),
        Index("ix_cloud_insights_category", "cloud_account_id", "category"),
        {"extend_existing": True}
    )

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )

    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )

    resource_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_resources.id", ondelete="CASCADE"),
        nullable=True,
    )

    insight_key = Column(
        String(255),
        nullable=False
    )

    category = Column(
        String(50),
        nullable=False,
    )

    severity = Column(
        String(20),
        nullable=False,
    )

    status = Column(
        String(20),
        nullable=False,
        default=InsightStatus.ACTIVE.value,
        server_default=text("'active'"),
    )

    title = Column(
        String(255),
        nullable=False
    )

    description = Column(
        Text,
        nullable=False
    )

    evidence = Column(
        JSONB,
        nullable=False,
        default=dict,
        server_default="{}"
    )

    recommendation = Column(
        Text,
        nullable=False
    )

    first_detected_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    last_detected_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    resolved_at = Column(
        DateTime(timezone=True),
        nullable=True
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now()
    )

    resource = relationship(
        "CloudResource",
        foreign_keys=[resource_id],
        primaryjoin="CloudInfrastructureInsight.resource_id == CloudResource.id",
        passive_deletes=True,
    )

    account = relationship(
        "CloudAccount",
        back_populates="insights",
        passive_deletes=True,
    )


class CloudSecurityFinding(Base):
    """
    Persistent Cloud Security Posture Finding model (Phase 3C.3).
    Stores deterministic, rule-versioned, evidence-backed security posture findings
    strictly scoped to (cloud_account_id, workspace_id) and deduplicated via
    (cloud_account_id, finding_key).
    """
    __tablename__ = "cloud_security_findings"
    __table_args__ = (
        UniqueConstraint(
            "cloud_account_id",
            "finding_key",
            name="uq_account_security_finding_key"
        ),
        ForeignKeyConstraint(
            ["resource_id", "cloud_account_id", "workspace_id"],
            ["cloud_resources.id", "cloud_resources.cloud_account_id", "cloud_resources.workspace_id"],
            ondelete="CASCADE",
            name="fk_sec_finding_resource_account_workspace"
        ),
        Index("ix_cloud_sec_findings_workspace_status", "workspace_id", "status"),
        Index("ix_cloud_sec_findings_account_sev_status", "cloud_account_id", "severity", "status"),
        Index("ix_cloud_sec_findings_rule", "cloud_account_id", "rule_id"),
        Index("ix_cloud_sec_findings_category", "cloud_account_id", "category"),
        Index("ix_cloud_sec_findings_resource", "resource_id", "status"),
        {"extend_existing": True}
    )

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )

    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )

    resource_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_resources.id", ondelete="CASCADE"),
        nullable=True,
    )

    finding_key = Column(
        String(255),
        nullable=False
    )

    rule_id = Column(
        String(32),
        nullable=False,
    )

    rule_version = Column(
        String(20),
        nullable=False,
        default="1.0.0",
        server_default=text("'1.0.0'"),
    )

    category = Column(
        String(50),
        nullable=False,
    )

    classification = Column(
        String(40),
        nullable=False,
        default=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
        server_default=text("'confirmed_misconfiguration'"),
    )

    severity = Column(
        String(20),
        nullable=False,
    )

    status = Column(
        String(20),
        nullable=False,
        default=InsightStatus.ACTIVE.value,
        server_default=text("'active'"),
    )

    title = Column(
        String(255),
        nullable=False
    )

    description = Column(
        Text,
        nullable=False
    )

    evidence = Column(
        JSONB,
        nullable=False,
        default=dict,
        server_default="{}"
    )

    remediation = Column(
        Text,
        nullable=False
    )

    first_detected_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    last_detected_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    resolved_at = Column(
        DateTime(timezone=True),
        nullable=True
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now()
    )

    resource = relationship(
        "CloudResource",
        foreign_keys=[resource_id],
        primaryjoin="CloudSecurityFinding.resource_id == CloudResource.id",
        passive_deletes=True,
    )

    account = relationship(
        "CloudAccount",
        back_populates="security_findings",
        passive_deletes=True,
    )


class CloudCostRecord(Base):
    """
    Normalized AWS Billing & Cost Explorer Record (Phase 3C.4).
    Stores exact decimal spending sourced directly from AWS Cost Explorer without
    fabricated pricing or artificial resource-level cost splitting.
    Deduplicated via (cloud_account_id, usage_date, granularity, service, region, usage_type, currency).
    """
    __tablename__ = "cloud_cost_records"
    __table_args__ = (
        UniqueConstraint(
            "cloud_account_id",
            "usage_date",
            "granularity",
            "service",
            "region",
            "usage_type",
            "currency",
            name="uq_cost_record_identity",
        ),
        Index("ix_cost_records_ws_date", "workspace_id", "usage_date"),
        Index("ix_cost_records_acct_date", "cloud_account_id", "usage_date"),
        Index("ix_cost_records_acct_service_date", "cloud_account_id", "service", "usage_date"),
        Index("ix_cost_records_acct_currency", "cloud_account_id", "currency"),
        {"extend_existing": True},
    )

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )

    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )

    billing_period_start = Column(Date, nullable=False)
    billing_period_end = Column(Date, nullable=False)
    usage_date = Column(Date, nullable=False)
    granularity = Column(String(20), nullable=False, default=CostGranularity.DAILY.value, server_default=text("'DAILY'"))
    service = Column(String(255), nullable=False)
    region = Column(String(64), nullable=False, default="unattributed", server_default=text("'unattributed'"))
    usage_type = Column(String(255), nullable=False, default="ALL", server_default=text("'ALL'"))
    currency = Column(String(10), nullable=False, default="USD", server_default=text("'USD'"))

    unblended_cost = Column(Numeric(18, 6), nullable=False)
    amortized_cost = Column(Numeric(18, 6), nullable=True)
    estimated = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    source = Column(String(50), nullable=False, default="aws_cost_explorer", server_default=text("'aws_cost_explorer'"))

    ingestion_timestamp = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    account = relationship(
        "CloudAccount",
        back_populates="cost_records",
        passive_deletes=True,
    )


class CostSyncJob(Base):
    """
    Durable PostgreSQL-backed Cost Ingestion Job model (Phase 3C.4).
    Decoupled from CloudSyncJob resource syncs so cost ingestion never blocks
    infrastructure resource discovery while preserving lease fencing and retries.
    """
    __tablename__ = "cost_sync_jobs"
    __table_args__ = (
        Index("ix_cost_sync_jobs_acct_started", "cloud_account_id", desc("started_at")),
        Index("ix_cost_sync_jobs_pending", "status", "next_retry_at"),
        {"extend_existing": True},
    )

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )

    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )

    triggered_by_user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    status = Column(
        String(30),
        nullable=False,
        default=SyncStatus.PENDING.value,
        server_default=text("'pending'"),
    )

    start_date = Column(Date, nullable=False)
    end_date = Column(Date, nullable=False)
    granularity = Column(String(20), nullable=False, default=CostGranularity.DAILY.value, server_default=text("'DAILY'"))

    records_ingested = Column(Integer, nullable=False, default=0, server_default=text("0"))

    missing_dates = Column(
        JSONB,
        nullable=False,
        default=list,
        server_default="[]",
    )

    summary = Column(
        JSONB,
        nullable=False,
        default=dict,
        server_default="{}",
    )

    error_details = Column(
        JSONB,
        nullable=False,
        default=list,
        server_default="[]",
    )

    worker_id = Column(String(100), nullable=True)
    lease_token = Column(String(100), nullable=True)
    correlation_id = Column(String(100), nullable=True)
    retry_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    max_retries = Column(Integer, nullable=False, default=3, server_default=text("3"))
    heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    next_retry_at = Column(DateTime(timezone=True), nullable=True)

    started_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    completed_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    account = relationship(
        "CloudAccount",
        back_populates="cost_sync_jobs",
        passive_deletes=True,
    )


class Budget(Base):
    """
    CloudPilot Internal Budget Definition model (Phase 3C.4).
    Supports workspace-wide (cloud_account_id=None) or account-scoped monthly
    budgets with configurable warning and critical thresholds.
    """
    __tablename__ = "budgets"
    __table_args__ = (
        CheckConstraint("amount > 0", name="ck_budgets_amount_positive"),
        CheckConstraint("threshold_percent > 0 AND threshold_percent <= 100", name="ck_budgets_threshold_range"),
        CheckConstraint(
            "critical_threshold_percent >= threshold_percent AND critical_threshold_percent <= 100",
            name="ck_budgets_critical_threshold_range",
        ),
        Index("ix_budgets_workspace_enabled", "workspace_id", "enabled"),
        Index("ix_budgets_account_enabled", "cloud_account_id", "enabled"),
        {"extend_existing": True},
    )

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )

    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=True,
    )

    created_by_user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    budget_name = Column(String(150), nullable=False)
    amount = Column(Numeric(18, 6), nullable=False)
    currency = Column(String(10), nullable=False, default="USD", server_default=text("'USD'"))
    period = Column(String(20), nullable=False, default=BudgetPeriod.MONTHLY.value, server_default=text("'monthly'"))
    threshold_percent = Column(Numeric(5, 2), nullable=False, default=80.00, server_default=text("80.00"))
    critical_threshold_percent = Column(Numeric(5, 2), nullable=False, default=95.00, server_default=text("95.00"))
    enabled = Column(Boolean, nullable=False, default=True, server_default=text("true"))

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    account = relationship(
        "CloudAccount",
        back_populates="budgets",
        passive_deletes=True,
    )


class InfrastructureAuditRun(Base):
    """
    Durable Infrastructure Drift Audit Execution & Job Queue Record (Phase 3C.5).
    Tracks both sync-pipeline triggered audits and durable manual audit jobs queued for CloudSyncWorker.
    """
    __tablename__ = "infrastructure_audit_runs"
    __table_args__ = (
        Index("ix_audit_runs_workspace_created", "workspace_id", "created_at"),
        Index("ix_audit_runs_account_status", "cloud_account_id", "status"),
        Index("ix_audit_runs_status_retry", "status", "next_retry_at"),
        {"extend_existing": True},
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()"))
    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )
    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )
    sync_job_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_sync_jobs.id", ondelete="SET NULL"),
        nullable=True,
    )
    triggered_by_user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    trigger_source = Column(String(32), nullable=False, default=AuditTriggerSource.SYNC_PIPELINE.value, server_default=text("'sync_pipeline'"))
    status = Column(String(30), nullable=False, default=SyncStatus.PENDING.value, server_default=text("'pending'"))

    scopes_evaluated = Column(JSONB, nullable=False, default=list, server_default="[]")
    scopes_failed = Column(JSONB, nullable=False, default=list, server_default="[]")

    resources_evaluated = Column(Integer, nullable=False, default=0, server_default=text("0"))
    added_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    removed_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    modified_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    unchanged_count = Column(Integer, nullable=False, default=0, server_default=text("0"))

    error_details = Column(JSONB, nullable=False, default=list, server_default="[]")
    summary = Column(JSONB, nullable=False, default=dict, server_default="{}")

    worker_id = Column(String(128), nullable=True)
    lease_token = Column(String(64), nullable=True)
    correlation_id = Column(String(64), nullable=True)

    retry_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    max_retries = Column(Integer, nullable=False, default=3, server_default=text("3"))

    heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    next_retry_at = Column(DateTime(timezone=True), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    account = relationship(
        "CloudAccount",
        back_populates="audit_runs",
        passive_deletes=True,
    )


class InfrastructureResourceSnapshot(Base):
    """
    Normalized Canonical Resource Configuration Baseline (Phase 3C.5).
    Stores the latest committed sanitized snapshot and deterministic SHA-256 fingerprint
    per (cloud_account_id, resource_type, region, provider_resource_id).
    """
    __tablename__ = "infrastructure_resource_snapshots"
    __table_args__ = (
        UniqueConstraint(
            "cloud_account_id",
            "resource_type",
            "region",
            "provider_resource_id",
            name="uq_infra_snapshot_scope_resource",
        ),
        Index("ix_infra_snap_scope_state", "cloud_account_id", "resource_type", "region", "snapshot_state"),
        Index("ix_infra_snap_workspace", "workspace_id", "snapshot_state"),
        Index("ix_infra_snap_timestamp", "cloud_account_id", "resource_type", "region", "snapshot_timestamp"),
        {"extend_existing": True},
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()"))
    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )
    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )
    resource_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_resources.id", ondelete="SET NULL"),
        nullable=True,
    )
    provider = Column(String(30), nullable=False, default="aws", server_default=text("'aws'"))
    resource_type = Column(String(64), nullable=False)
    region = Column(String(100), nullable=False)
    provider_resource_id = Column(String(255), nullable=False)
    name = Column(String(255), nullable=True)

    snapshot_state = Column(String(20), nullable=False, default=SnapshotState.PRESENT.value, server_default=text("'present'"))
    resource_status = Column(String(64), nullable=False, default="unknown", server_default=text("'unknown'"))
    tags = Column(JSONB, nullable=False, default=dict, server_default="{}")
    normalized_config = Column(JSONB, nullable=False, default=dict, server_default="{}")
    config_fingerprint = Column(String(64), nullable=False)

    last_audit_run_id = Column(
        UUID(as_uuid=True),
        ForeignKey("infrastructure_audit_runs.id", ondelete="SET NULL"),
        nullable=True,
    )
    last_sync_job_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_sync_jobs.id", ondelete="SET NULL"),
        nullable=True,
    )
    snapshot_timestamp = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    account = relationship(
        "CloudAccount",
        back_populates="resource_snapshots",
        passive_deletes=True,
    )


class InfrastructureDriftEvent(Base):
    """
    Immutable Infrastructure Drift Event Audit Trail (Phase 3C.5).
    Records deterministic RESOURCE_ADDED, RESOURCE_REMOVED, and RESOURCE_MODIFIED events
    with sanitized before/after evidence and unique idempotency per audit run.
    """
    __tablename__ = "infrastructure_drift_events"
    __table_args__ = (
        UniqueConstraint(
            "audit_run_id",
            "resource_type",
            "region",
            "provider_resource_id",
            "change_type",
            name="uq_drift_event_audit_resource_change",
        ),
        Index("ix_drift_events_workspace_detected", "workspace_id", "detected_at"),
        Index("ix_drift_events_account_change", "cloud_account_id", "change_type", "detected_at"),
        Index("ix_drift_events_resource_detected", "resource_id", "detected_at"),
        Index("ix_drift_events_provider_resource", "cloud_account_id", "provider_resource_id", "detected_at"),
        {"extend_existing": True},
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()"))
    audit_run_id = Column(
        UUID(as_uuid=True),
        ForeignKey("infrastructure_audit_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )
    workspace_id = Column(
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )
    resource_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_resources.id", ondelete="SET NULL"),
        nullable=True,
    )
    sync_job_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_sync_jobs.id", ondelete="SET NULL"),
        nullable=True,
    )
    resource_type = Column(String(64), nullable=False)
    region = Column(String(100), nullable=False)
    provider_resource_id = Column(String(255), nullable=False)
    resource_name = Column(String(255), nullable=True)

    change_type = Column(String(32), nullable=False)
    severity = Column(String(30), nullable=False, default=InsightSeverity.MEDIUM.value, server_default=text("'medium'"))

    previous_fingerprint = Column(String(64), nullable=True)
    current_fingerprint = Column(String(64), nullable=True)
    changed_fields = Column(JSONB, nullable=False, default=list, server_default="[]")
    before_state = Column(JSONB, nullable=True)
    after_state = Column(JSONB, nullable=True)
    summary = Column(Text, nullable=False)

    detected_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    account = relationship(
        "CloudAccount",
        back_populates="drift_events",
        passive_deletes=True,
    )
    audit_run = relationship(
        "InfrastructureAuditRun",
        passive_deletes=True,
    )

