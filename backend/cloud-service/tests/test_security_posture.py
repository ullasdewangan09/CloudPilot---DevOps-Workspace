"""
CloudPilot — Phase 3C.3 Automated Test Suite
Cloud Security Posture Analysis Engine Tests.

Covers:
1. Network Rules (NET-001..NET-005): IPv4 0.0.0.0/0, IPv6 ::/0, restricted CIDRs, mgmt/DB ports, broad port ranges, missing metadata, parity with ExposureAnalyzer
2. Storage Rules (STR-001..STR-004): S3 encryption enabled/disabled, versioning enabled/disabled/suspended, AccessDenied -> insufficient_data, conditional public_access_block & policy_status, unsupported_checks reporting
3. Database Rules (DB-001..DB-005): RDS PubliclyAccessible, unencrypted storage, exposed SG link, backups disabled, auto minor upgrade disabled, missing metadata
4. Compute & Config Rules (CMP-001..CMP-004, CFG-001): EC2 public IP + exposed SG, direct public IP, terminated ignored, missing SG, IMDSv2 conditional, default VPC
5. Finding Lifecycle & Reliability: creation, uq_account_security_finding_key deduplication, update preserving first_detected_at, resolution, reappearance, partial-sync preservation, lease-loss atomic rollback, posture scoring transparency
6. Security, RBAC, Tenant/Account Isolation, Secret Redaction & Redis Cache / Offline Fallback
"""

import uuid
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.core.cache import cache_manager
from app.core.security import encrypt_credential
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    CloudResource,
    CloudSecurityFinding,
    CloudSyncJob,
    InsightSeverity,
    InsightStatus,
    ResourceType,
    SecurityCategory,
    SecurityClassification,
    SyncStatus,
    SyncType,
)
from app.providers.aws.session import AWSSessionManager
from app.services.intelligence import load_account_graph
from app.services.resource_sync import DiscoveryScopeResult, LeaseLostError, ResourceSyncEngine
from app.services.security import SecurityAnalyzer, SecurityEvidenceBuilder, SecurityRuleRegistry
from app.services.security.rules import (
    eval_cfg_001,
    eval_cmp_001,
    eval_cmp_002,
    eval_cmp_003,
    eval_cmp_004,
    eval_db_001,
    eval_db_002,
    eval_db_003,
    eval_db_004,
    eval_db_005,
    eval_net_001,
    eval_net_002,
    eval_net_003,
    eval_net_004,
    eval_net_005,
    eval_str_001,
    eval_str_002,
    eval_str_003,
    eval_str_004,
)
from tests.test_infrastructure_intelligence import (
    _create_resource_row,
    _mark_sync_completed,
    _seed_sg_only_vpc_bundle,
    _sg_item,
)
from tests.test_redis_cache import FakeRedis, fake_redis  # noqa: F401
from tests.test_resource_relationships import make_ec2_item, make_rds_item, make_s3_item


# ── Fixtures ─────────────────────────────────────────────────────────────────

@pytest.fixture
def sec_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Security Posture Account",
        account_id="123456789012",
        default_region="us-east-1",
        role_arn=encrypt_credential("arn:aws:iam::123456789012:role/CloudPilotSecRole"),
        external_id=encrypt_credential("ultra-secret-external-id-3c3"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


@pytest.fixture
def second_sec_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Isolated Second Account",
        account_id="555566667777",
        default_region="us-east-1",
        role_arn=encrypt_credential("arn:aws:iam::555566667777:role/SecondSecRole"),
        external_id=encrypt_credential("second-secret-external-id-3c3"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


@pytest.fixture
def mock_sts():
    with patch.object(AWSSessionManager, "assume_role") as mock_assume:
        mock_assume.return_value = {
            "account_id": "123456789012",
            "assumed_role_arn": "arn:aws:iam::123456789012:role/CloudPilotSecRole",
            "user_id": "AROAEXAMPLE:CloudPilot",
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "status": "active",
        }
        yield mock_assume


def _seed_insecure_stack(db, account, mock_sts, secure_mode: bool = False):
    """Seeds EC2 + SG + VPC/Subnet + S3 + RDS in either insecure or remediated state."""
    if secure_mode:
        sg_web_rules = [
            {
                "ip_protocol": "tcp",
                "from_port": 443,
                "to_port": 443,
                "cidr_ipv4": ["10.0.0.0/8"],
                "cidr_ipv6": [],
                "referenced_group_ids": [],
                "prefix_list_ids": [],
            }
        ]
        ec2 = make_ec2_item("i-web-01", sg_ids=("sg-web",))
        ec2["metadata"]["public_ip"] = None
        s3 = make_s3_item("secure-bucket")
        rds = make_rds_item("db-main", sg_ids=("sg-db",))
        rds["metadata"]["publicly_accessible"] = False
        rds["metadata"]["storage_encrypted"] = True
        rds["metadata"]["backup_retention_period"] = 7
        rds["metadata"]["auto_minor_version_upgrade"] = True
        sg_db_rules = [
            {
                "ip_protocol": "tcp",
                "from_port": 5432,
                "to_port": 5432,
                "cidr_ipv4": ["10.0.0.0/16"],
                "cidr_ipv6": [],
                "referenced_group_ids": [],
                "prefix_list_ids": [],
            }
        ]
    else:
        sg_web_rules = [
            {
                "ip_protocol": "tcp",
                "from_port": 22,
                "to_port": 22,
                "cidr_ipv4": ["0.0.0.0/0"],
                "cidr_ipv6": ["::/0"],
                "referenced_group_ids": [],
                "prefix_list_ids": [],
            }
        ]
        ec2 = make_ec2_item("i-web-01", sg_ids=("sg-web",))
        ec2["metadata"]["public_ip"] = "54.10.20.30"
        s3 = {
            "provider": "aws",
            "resource_type": ResourceType.S3_BUCKET.value,
            "provider_resource_id": "insecure-bucket",
            "name": "insecure-bucket",
            "region": "us-east-1",
            "status": "available",
            "tags": {},
            "metadata": {
                "versioning_status": "Disabled",
                "encryption": {"status": "Disabled"},
                "permissions_accessible": {"tags": True, "encryption": True, "versioning": True},
            },
        }
        rds = make_rds_item("db-main", sg_ids=("sg-db",))
        rds["metadata"]["publicly_accessible"] = True
        rds["metadata"]["storage_encrypted"] = False
        rds["metadata"]["backup_retention_period"] = 0
        rds["metadata"]["auto_minor_version_upgrade"] = False
        sg_db_rules = [
            {
                "ip_protocol": "tcp",
                "from_port": 5432,
                "to_port": 5432,
                "cidr_ipv4": ["0.0.0.0/0"],
                "cidr_ipv6": [],
                "referenced_group_ids": [],
                "prefix_list_ids": [],
            }
        ]

    vpc_bundle = _seed_sg_only_vpc_bundle([
        _sg_item("sg-web", vpc_id="vpc-100", ingress_rules=sg_web_rules),
        _sg_item("sg-db", vpc_id="vpc-100", ingress_rules=sg_db_rules),
    ])

    engine = ResourceSyncEngine(db)
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=[ec2]), \
         patch("app.services.resource_sync.S3Discovery.discover", return_value=[s3]), \
         patch("app.services.resource_sync.VPCDiscovery.discover", return_value=vpc_bundle), \
         patch("app.services.resource_sync.RDSDiscovery.discover", return_value=[rds]):
        return engine.sync_account(account.id, account.workspace_id, sync_type=SyncType.FULL)


# ==============================================================================
# 1. NETWORK SECURITY RULES (NET-001 .. NET-005)
# ==============================================================================

def test_network_security_rules_ipv4_ipv6_ports_restricted_and_missing(db, sec_account, mock_sts):
    """Verify NET-001..NET-005 across IPv4, IPv6, restricted CIDRs, broad ranges, and missing metadata."""
    vpc_bundle = _seed_sg_only_vpc_bundle([
        _sg_item("sg-all", ingress_rules=[{"ip_protocol": "-1", "cidr_ipv4": ["0.0.0.0/0"], "cidr_ipv6": ["::/0"]}]),
        _sg_item("sg-db-port", ingress_rules=[{"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv4": [], "cidr_ipv6": ["::/0"]}]),
        _sg_item("sg-broad", ingress_rules=[{"ip_protocol": "tcp", "from_port": 8000, "to_port": 8250, "cidr_ipv4": ["0.0.0.0/0"], "cidr_ipv6": []}]),
        _sg_item("sg-web-only", ingress_rules=[{"ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": ["0.0.0.0/0"], "cidr_ipv6": []}]),
        _sg_item("sg-restricted", ingress_rules=[{"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": ["10.0.0.0/8"], "cidr_ipv6": []}]),
        {
            "provider": "aws",
            "resource_type": ResourceType.SECURITY_GROUP.value,
            "provider_resource_id": "sg-nometa",
            "name": "sg-nometa",
            "region": "us-east-1",
            "status": "active",
            "tags": {},
            "metadata": {"group_id": "sg-nometa", "vpc_id": "vpc-100", "ingress_rule_count": 3},
        },
    ])

    engine = ResourceSyncEngine(db)
    ec2 = make_ec2_item("i-attached", sg_ids=("sg-all",))
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=[ec2]), \
         patch("app.services.resource_sync.S3Discovery.discover", return_value=[]), \
         patch("app.services.resource_sync.VPCDiscovery.discover", return_value=vpc_bundle), \
         patch("app.services.resource_sync.RDSDiscovery.discover", return_value=[]):
        engine.sync_account(sec_account.id, sec_account.workspace_id, sync_type=SyncType.FULL)

    graph = load_account_graph(db, sec_account.id, sec_account.workspace_id)

    c1 = eval_net_001(graph)
    assert len(c1) == 1
    assert c1[0].severity == InsightSeverity.CRITICAL.value
    assert c1[0].classification == SecurityClassification.CONFIRMED_MISCONFIGURATION.value

    c2 = eval_net_002(graph)
    assert len(c2) == 1
    assert c2[0].severity == InsightSeverity.HIGH.value  # unattached DB SG

    c3 = eval_net_003(graph)
    assert len(c3) == 1
    assert c3[0].classification == SecurityClassification.POTENTIAL_RISK.value

    c4 = eval_net_004(graph)
    assert len(c4) == 1
    assert c4[0].severity == InsightSeverity.LOW.value

    c5 = eval_net_005(graph)
    assert len(c5) == 1
    assert c5[0].classification == SecurityClassification.INSUFFICIENT_DATA.value
    assert c5[0].severity == InsightSeverity.INFORMATIONAL.value

    # Confirm restricted SG produced ZERO findings across all NET rules
    all_net = c1 + c2 + c3 + c4 + c5
    assert all(f.evidence["provider_resource_id"] != "sg-restricted" for f in all_net)


# ==============================================================================
# 2. STORAGE SECURITY RULES (STR-001 .. STR-004 & ACCESS DENIED / UNSUPPORTED)
# ==============================================================================

def test_storage_rules_encryption_versioning_access_denied_and_unsupported(db, sec_account):
    """
    Verify:
    - Encryption enabled & Versioning enabled -> 0 findings
    - Encryption disabled -> STR-001 High (confirmed_misconfiguration)
    - Versioning disabled/suspended -> STR-002 Medium (potential_risk)
    - AccessDenied / missing metadata -> Informational insufficient_data (never false unencrypted)
    - Conditional public_access_block & policy_status -> evaluated if present, else reported unsupported
    """
    _create_resource_row(
        db,
        sec_account,
        ResourceType.S3_BUCKET.value,
        "bkt-compliant",
        metadata={
            "encryption": {"status": "Enabled", "sse_algorithm": "AES256"},
            "versioning_status": "Enabled",
            "permissions_accessible": {"encryption": True, "versioning": True},
        },
    )
    _create_resource_row(
        db,
        sec_account,
        ResourceType.S3_BUCKET.value,
        "bkt-insecure",
        metadata={
            "encryption": {"status": "Disabled"},
            "versioning_status": "Suspended",
            "permissions_accessible": {"encryption": True, "versioning": True},
        },
    )
    _create_resource_row(
        db,
        sec_account,
        ResourceType.S3_BUCKET.value,
        "bkt-access-denied",
        metadata={
            "encryption": {"status": "Unknown", "error": "AccessDenied"},
            "versioning_status": "Unknown",
            "permissions_accessible": {"encryption": False, "versioning": False},
        },
    )
    _create_resource_row(
        db,
        sec_account,
        ResourceType.S3_BUCKET.value,
        "bkt-missing-meta",
        metadata={},
    )
    _create_resource_row(
        db,
        sec_account,
        ResourceType.S3_BUCKET.value,
        "bkt-conditional-public",
        metadata={
            "encryption": {"status": "Enabled"},
            "versioning_status": "Enabled",
            "permissions_accessible": {"encryption": True, "versioning": True},
            "public_access_block": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
            "policy_status": {"IsPublic": True},
        },
    )
    db.commit()

    graph = load_account_graph(db, sec_account.id, sec_account.workspace_id)

    str1 = {f.evidence["provider_resource_id"]: f for f in eval_str_001(graph)}
    assert "bkt-compliant" not in str1
    assert str1["bkt-insecure"].severity == InsightSeverity.HIGH.value
    assert str1["bkt-insecure"].classification == SecurityClassification.CONFIRMED_MISCONFIGURATION.value
    assert str1["bkt-access-denied"].severity == InsightSeverity.INFORMATIONAL.value
    assert str1["bkt-access-denied"].classification == SecurityClassification.INSUFFICIENT_DATA.value
    assert str1["bkt-missing-meta"].classification == SecurityClassification.INSUFFICIENT_DATA.value

    str2 = {f.evidence["provider_resource_id"]: f for f in eval_str_002(graph)}
    assert "bkt-compliant" not in str2
    assert str2["bkt-insecure"].severity == InsightSeverity.MEDIUM.value
    assert str2["bkt-insecure"].classification == SecurityClassification.POTENTIAL_RISK.value
    assert str2["bkt-access-denied"].classification == SecurityClassification.INSUFFICIENT_DATA.value

    str3 = eval_str_003(graph)
    assert len(str3) == 1
    assert str3[0].evidence["provider_resource_id"] == "bkt-conditional-public"
    assert str3[0].severity == InsightSeverity.CRITICAL.value

    str4 = eval_str_004(graph)
    assert len(str4) == 1
    assert str4[0].severity == InsightSeverity.CRITICAL.value

    unsupported = SecurityRuleRegistry.get_unsupported_checks(graph)
    unsupported_ids = {u.rule_id: u for u in unsupported}
    assert "STR-003" in unsupported_ids
    assert unsupported_ids["STR-003"].affected_resource_count == 4
    assert "s3:GetBucketPublicAccessBlock" in unsupported_ids["STR-003"].required_aws_permissions
    assert "STR-004" in unsupported_ids


# ==============================================================================
# 3. DATABASE SECURITY RULES (DB-001 .. DB-005)
# ==============================================================================

def test_database_rules_public_encryption_sg_backups_and_missing(db, sec_account, mock_sts):
    """Verify DB-001..DB-005 including Critical escalation when public RDS meets exposed SG."""
    _seed_insecure_stack(db, sec_account, mock_sts, secure_mode=False)
    # Also create an RDS with missing metadata
    _create_resource_row(db, sec_account, ResourceType.RDS_INSTANCE.value, "db-empty-meta", metadata={})
    db.commit()

    graph = load_account_graph(db, sec_account.id, sec_account.workspace_id)

    db1 = eval_db_001(graph)
    assert len(db1) == 1
    assert db1[0].severity == InsightSeverity.CRITICAL.value  # PubliclyAccessible + public SG

    db2 = {f.evidence["provider_resource_id"]: f for f in eval_db_002(graph)}
    assert db2["db-main"].severity == InsightSeverity.HIGH.value
    assert db2["db-empty-meta"].classification == SecurityClassification.INSUFFICIENT_DATA.value

    db3 = eval_db_003(graph)
    assert len(db3) == 1
    assert db3[0].severity == InsightSeverity.CRITICAL.value

    db4 = {f.evidence["provider_resource_id"]: f for f in eval_db_004(graph)}
    assert db4["db-main"].severity == InsightSeverity.MEDIUM.value
    assert db4["db-empty-meta"].classification == SecurityClassification.INSUFFICIENT_DATA.value

    db5 = eval_db_005(graph)
    assert len(db5) == 1
    assert db5[0].severity == InsightSeverity.LOW.value


# ==============================================================================
# 4. COMPUTE & CONFIGURATION RULES (CMP-001 .. CMP-004, CFG-001)
# ==============================================================================

def test_compute_and_configuration_rules(db, sec_account, mock_sts):
    """Verify CMP-001..CMP-004 and CFG-001, plus ignoring terminated EC2 instances."""
    _seed_insecure_stack(db, sec_account, mock_sts, secure_mode=False)

    # Terminated EC2 with public IP should be ignored by compute checks
    _create_resource_row(
        db,
        sec_account,
        ResourceType.EC2_INSTANCE.value,
        "i-terminated",
        status="terminated",
        metadata={"public_ip": "1.2.3.4", "security_groups": []},
    )
    # Running EC2 with missing SG link and IMDSv1 optional metadata
    _create_resource_row(
        db,
        sec_account,
        ResourceType.EC2_INSTANCE.value,
        "i-no-sg-imdsv1",
        status="running",
        metadata={"security_groups": [], "metadata_options": {"http_tokens": "optional"}},
    )
    # Mark vpc-100 as default VPC to verify CFG-001
    db.execute(
        text("UPDATE cloud_resources SET metadata = jsonb_set(metadata, '{is_default}', 'true'::jsonb) WHERE cloud_account_id = :aid AND resource_type = 'vpc'"),
        {"aid": sec_account.id},
    )
    db.commit()

    graph = load_account_graph(db, sec_account.id, sec_account.workspace_id)

    cmp1 = eval_cmp_001(graph)
    assert len(cmp1) == 1
    assert cmp1[0].evidence["provider_resource_id"] == "i-web-01"
    assert cmp1[0].severity == InsightSeverity.CRITICAL.value

    cmp2 = eval_cmp_002(graph)
    assert len(cmp2) == 1  # i-terminated skipped
    assert cmp2[0].severity == InsightSeverity.MEDIUM.value

    cmp3 = eval_cmp_003(graph)
    assert any(f.evidence["provider_resource_id"] == "i-no-sg-imdsv1" for f in cmp3)

    cmp4 = eval_cmp_004(graph)
    assert len(cmp4) == 1
    assert cmp4[0].evidence["http_tokens"] == "optional"

    cfg1 = eval_cfg_001(graph)
    assert len(cfg1) == 1
    assert cfg1[0].severity == InsightSeverity.LOW.value
    assert "i-web-01" in cfg1[0].evidence["workload_ids"]


# ==============================================================================
# 5. FINDING LIFECYCLE, DEDUPLICATION, REAPPEARANCE & PARTIAL-SYNC SAFETY
# ==============================================================================

def test_finding_lifecycle_dedup_resolution_reappearance_and_partial_sync(db, sec_account, mock_sts):
    """
    Verify:
    - Initial sync creates security findings with first_detected_at
    - Duplicate DB insert rejected by uq_account_security_finding_key
    - Repeated sync preserves first_detected_at and updates last_detected_at without duplicates
    - Partial failure in RDS/VPC preserves findings for failed scopes
    - Remediation transitions findings to 'resolved' with resolved_at
    - Regression (reappearance) transitions resolved -> active, clears resolved_at, preserves first_detected_at
    """
    # 1. Initial insecure sync
    job1 = _seed_insecure_stack(db, sec_account, mock_sts, secure_mode=False)
    assert job1.status == SyncStatus.COMPLETED.value

    db_finding = db.query(CloudSecurityFinding).filter(
        CloudSecurityFinding.cloud_account_id == sec_account.id,
        CloudSecurityFinding.rule_id == "DB-001",
    ).first()
    assert db_finding is not None
    assert db_finding.status == InsightStatus.ACTIVE.value
    orig_first_detected = db_finding.first_detected_at

    # Verify DB unique constraint blocks duplicate finding_key
    dup = CloudSecurityFinding(
        cloud_account_id=sec_account.id,
        workspace_id=sec_account.workspace_id,
        resource_id=db_finding.resource_id,
        finding_key=db_finding.finding_key,
        rule_id="DB-001",
        rule_version="1.0.0",
        category=SecurityCategory.DATABASE_SECURITY.value,
        classification=SecurityClassification.CONFIRMED_MISCONFIGURATION.value,
        severity="critical",
        status="active",
        title="Dup",
        description="Dup",
        evidence={},
        remediation="None",
    )
    db.add(dup)
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()

    # 2. Repeated sync -> no duplicate rows, first_detected_at preserved
    count_before = db.query(CloudSecurityFinding).filter(
        CloudSecurityFinding.cloud_account_id == sec_account.id
    ).count()
    _seed_insecure_stack(db, sec_account, mock_sts, secure_mode=False)
    count_after = db.query(CloudSecurityFinding).filter(
        CloudSecurityFinding.cloud_account_id == sec_account.id
    ).count()
    assert count_after == count_before
    db.refresh(db_finding)
    assert db_finding.first_detected_at == orig_first_detected

    # 3. Partial failure on RDS scope preserves active DB-001 even if not re-evaluated
    engine = ResourceSyncEngine(db)
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=[]), \
         patch("app.services.resource_sync.S3Discovery.discover", return_value=[]), \
         patch("app.services.resource_sync.VPCDiscovery.discover", return_value=_seed_sg_only_vpc_bundle([])), \
         patch("app.services.resource_sync.RDSDiscovery.discover", side_effect=RuntimeError("RDS timeout")):
        partial_job = engine.sync_account(sec_account.id, sec_account.workspace_id, sync_type=SyncType.FULL)
    assert partial_job.status == SyncStatus.PARTIAL_FAILURE.value
    db.refresh(db_finding)
    assert db_finding.status == InsightStatus.ACTIVE.value

    # 4. Remediate full stack -> DB-001 resolves cleanly
    _seed_insecure_stack(db, sec_account, mock_sts, secure_mode=True)
    db.refresh(db_finding)
    assert db_finding.status == InsightStatus.RESOLVED.value
    assert db_finding.resolved_at is not None

    # 5. Reintroduce misconfiguration -> resolved finding reactivates and keeps original first_detected_at
    _seed_insecure_stack(db, sec_account, mock_sts, secure_mode=False)
    db.refresh(db_finding)
    assert db_finding.status == InsightStatus.ACTIVE.value
    assert db_finding.resolved_at is None
    assert db_finding.first_detected_at == orig_first_detected


# ==============================================================================
# 6. RELIABILITY: LEASE LOSS & ROLLBACK + SECRET REDACTION
# ==============================================================================

def test_security_sync_rolls_back_on_lease_loss_and_secret_redaction(db, sec_account):
    """Verify worker lease loss inside SecurityAnalyzer rolls back ALL sync writes, plus evidence sanitizer."""
    sanitized = SecurityEvidenceBuilder.base_resource_evidence(
        CloudResource(resource_type="s3_bucket", provider_resource_id="b1", region="us-east-1", status="available"),
        extra={
            "role_arn": "arn:aws:iam::123:role/secret",
            "external_id": "secret-ext-id",
            "session_token": "tok-123",
            "nested": {"password": "pw", "safe": "ok"},
        },
    )
    assert "role_arn" not in sanitized
    assert "external_id" not in sanitized
    assert "session_token" not in sanitized
    assert "password" not in sanitized["nested"]
    assert sanitized["nested"]["safe"] == "ok"

    # Lease loss rollback test inside _finalize_sync
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(sec_account.id, sec_account.workspace_id, sync_type=SyncType.S3)
    claimed = db.query(CloudSyncJob).filter(CloudSyncJob.id == job.id).first()
    claimed.status = SyncStatus.RUNNING.value
    claimed.worker_id = "worker-stale-3c3"
    claimed.lease_token = str(uuid.uuid4())
    db.commit()

    fenced_engine = ResourceSyncEngine(db, worker_id="worker-stale-3c3", lease_token=claimed.lease_token)
    s3_bad = {
        "provider": "aws",
        "resource_type": ResourceType.S3_BUCKET.value,
        "provider_resource_id": "lease-s3",
        "name": "lease-s3",
        "region": "us-east-1",
        "status": "available",
        "tags": {},
        "metadata": {"encryption": {"status": "Disabled"}, "versioning_status": "Disabled"},
    }
    scopes = [DiscoveryScopeResult("s3", ResourceType.S3_BUCKET.value, "us-east-1", True, [s3_bad])]

    original_verify = fenced_engine._verify_lease_ownership
    call_idx = 0

    def _fail_at_security(target_job_id, lock_row=False):
        nonlocal call_idx
        call_idx += 1
        # entry lock + upsert + reconcile + relationship + intelligence -> fail on SecurityAnalyzer
        if call_idx >= 7:
            fenced_engine.db.rollback()
            raise LeaseLostError("Lease lost before security persistence")
        return original_verify(target_job_id, lock_row=lock_row)

    with patch.object(fenced_engine, "_verify_lease_ownership", side_effect=_fail_at_security):
        with pytest.raises(LeaseLostError):
            fenced_engine._finalize_sync(job, sec_account, scopes)

    assert db.query(CloudResource).filter(CloudResource.cloud_account_id == sec_account.id).count() == 0
    assert db.query(CloudSecurityFinding).filter(CloudSecurityFinding.cloud_account_id == sec_account.id).count() == 0


# ==============================================================================
# 7. APIs, RBAC, TENANT ISOLATION, FILTERING & REDIS CACHE FALLBACK
# ==============================================================================

def test_security_apis_rbac_isolation_filtering_and_redis_cache(
    client, db, test_user, other_user, sec_account, second_sec_account, mock_sts, fake_redis
):
    """Verify all Phase 3C.3 REST endpoints, RBAC, cross-workspace isolation, filters, and Redis fallback."""
    _seed_insecure_stack(db, sec_account, mock_sts, secure_mode=False)

    finding = db.query(CloudSecurityFinding).filter(
        CloudSecurityFinding.cloud_account_id == sec_account.id,
        CloudSecurityFinding.rule_id == "STR-001",
    ).first()
    assert finding is not None

    s3_res = db.query(CloudResource).filter(
        CloudResource.cloud_account_id == sec_account.id,
        CloudResource.resource_type == ResourceType.S3_BUCKET.value,
    ).first()

    # 1. Unauthenticated -> 401
    assert client.get("/api/v1/cloud/security/rules").status_code == 401
    assert client.get(f"/api/v1/cloud/accounts/{sec_account.id}/security/summary").status_code == 401

    # 2. Non-member -> 403
    for url in (
        f"/api/v1/cloud/security/findings?workspace_id={sec_account.workspace_id}",
        f"/api/v1/cloud/security/findings/{finding.id}",
        f"/api/v1/cloud/security/summary?workspace_id={sec_account.workspace_id}",
        f"/api/v1/cloud/accounts/{sec_account.id}/security/summary",
        f"/api/v1/cloud/accounts/{sec_account.id}/security/findings",
        f"/api/v1/cloud/resources/{s3_res.id}/security/findings",
    ):
        assert client.get(url, headers=other_user["headers"]).status_code == 403
    assert client.post(
        f"/api/v1/cloud/accounts/{sec_account.id}/security/analyze",
        headers=other_user["headers"],
    ).status_code == 403

    # 3. Grant viewer membership -> read endpoints return 200, POST analyze returns 403
    db.execute(
        text("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (:ws, :uid, 'viewer')"),
        {"ws": sec_account.workspace_id, "uid": other_user["id"]},
    )
    db.commit()

    assert client.post(
        f"/api/v1/cloud/accounts/{sec_account.id}/security/analyze",
        headers=other_user["headers"],
    ).status_code == 403

    rules_resp = client.get("/api/v1/cloud/security/rules", headers=other_user["headers"])
    assert rules_resp.status_code == 200
    assert rules_resp.json()["total_rules"] >= 15

    # Verify account & workspace summaries and secret masking
    acct_sum = client.get(f"/api/v1/cloud/accounts/{sec_account.id}/security/summary", headers=other_user["headers"])
    assert acct_sum.status_code == 200
    sum_json = acct_sum.json()
    assert sum_json["total_active_findings"] >= 6
    assert sum_json["confirmed_misconfigurations"] >= 4
    assert sum_json["posture_index"] is not None
    assert "not a certified CSPM/CIS benchmark audit" in sum_json["disclaimer"]
    assert "ultra-secret-external-id-3c3" not in acct_sum.text
    assert "role_arn" not in acct_sum.text

    # Account isolation: second_sec_account has 0 findings
    second_acct_findings = client.get(
        f"/api/v1/cloud/accounts/{second_sec_account.id}/security/findings",
        headers=test_user["headers"],
    )
    assert second_acct_findings.status_code == 200
    assert second_acct_findings.json()["total"] == 0

    # Filtering & pagination & status=all historical view
    filtered = client.get(
        f"/api/v1/cloud/security/findings?workspace_id={sec_account.workspace_id}&rule_id=STR-001&severity=high&status=all&page=1&limit=5",
        headers=other_user["headers"],
    )
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    assert filtered.json()["items"][0]["id"] == str(finding.id)

    assert client.get(f"/api/v1/cloud/security/findings/{finding.id}", headers=other_user["headers"]).status_code == 200
    assert client.get(f"/api/v1/cloud/security/summary?workspace_id={sec_account.workspace_id}", headers=other_user["headers"]).status_code == 200
    assert client.get(f"/api/v1/cloud/resources/{s3_res.id}/security/findings", headers=other_user["headers"]).status_code == 200

    # Invalid filter -> 422; Non-existent finding -> 404
    assert client.get(
        f"/api/v1/cloud/accounts/{sec_account.id}/security/findings?rule_id=BAD-999",
        headers=test_user["headers"],
    ).status_code == 422
    assert client.get(
        f"/api/v1/cloud/security/findings/{uuid.uuid4()}",
        headers=test_user["headers"],
    ).status_code == 404

    # Cross-workspace probing prevented -> 404
    ws_b = uuid.uuid4()
    db.execute(
        text("INSERT INTO workspaces (id, owner_id, name, environment, is_active) VALUES (:id, :uid, 'SecProbeWS', 'dev', TRUE)"),
        {"id": ws_b, "uid": other_user["id"]},
    )
    db.execute(
        text("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (:ws, :uid, 'owner')"),
        {"ws": ws_b, "uid": other_user["id"]},
    )
    db.commit()
    assert client.get(
        f"/api/v1/cloud/security/findings?workspace_id={ws_b}&cloud_account_id={sec_account.id}",
        headers=other_user["headers"],
    ).status_code == 404

    # 4. Cache hit/miss, bypass_cache, and POST analyze invalidation
    fake_redis.data.clear()
    sum_url = f"/api/v1/cloud/accounts/{sec_account.id}/security/summary"
    keys_before = set(fake_redis.data.keys())
    c1 = client.get(sum_url, headers=test_user["headers"])
    assert c1.status_code == 200
    assert len(set(fake_redis.data.keys()) - keys_before) >= 1
    orig_findings = c1.json()["total_active_findings"]

    # Mutate S3 directly to Enabled without invalidating cache -> cached summary still shows stale findings, bypass reads live
    db.execute(
        text("UPDATE cloud_resources SET metadata = '{\"encryption\": {\"status\": \"Enabled\"}, \"versioning_status\": \"Enabled\"}'::jsonb WHERE id = :rid"),
        {"rid": s3_res.id},
    )
    db.commit()
    assert client.get(sum_url, headers=test_user["headers"]).json()["total_active_findings"] == orig_findings

    # Owner triggers POST analyze -> resolves S3 findings & invalidates cache
    run_resp = client.post(
        f"/api/v1/cloud/accounts/{sec_account.id}/security/analyze",
        headers=test_user["headers"],
    )
    assert run_resp.status_code == 200
    assert run_resp.json()["findings_resolved"] >= 2

    # Fresh summary reflects resolved S3 findings (cache was invalidated)
    fresh_sum = client.get(sum_url, headers=test_user["headers"])
    assert fresh_sum.status_code == 200
    assert fresh_sum.json()["total_resolved_findings"] >= 2
    assert fresh_sum.json()["total_active_findings"] < orig_findings

    # bypass_cache=true also succeeds
    assert client.get(f"{sum_url}?bypass_cache=true", headers=test_user["headers"]).status_code == 200

    # Redis offline fallback -> returns 200 from PostgreSQL
    cache_manager._client = None
    cache_manager._is_connected = False
    offline_resp = client.get(
        f"/api/v1/cloud/security/summary?workspace_id={sec_account.workspace_id}",
        headers=test_user["headers"],
    )
    assert offline_resp.status_code == 200
    assert offline_resp.json()["total_accounts"] == 2


def test_worker_retry_completes_security_posture_cleanly(db, sec_account, mock_sts):
    """Verify worker transient retry scheduling preserves safety and creates findings on retry success."""
    from app.providers.aws.session import AWSThrottlingError
    from app.services.job_queue import JobQueueService

    worker_id = "sec-worker-retry-test"
    job = ResourceSyncEngine(db).create_sync_job(
        sec_account.id, sec_account.workspace_id, sync_type=SyncType.S3
    )

    # First attempt raises transient AWSThrottlingError -> job re-queued to PENDING for retry, 0 findings created
    claimed = JobQueueService.claim_next_job(db, worker_id)
    assert claimed is not None
    assert claimed.id == job.id
    with patch(
        "app.services.resource_sync.S3Discovery.discover",
        side_effect=AWSThrottlingError("Rate exceeded"),
    ):
        try:
            engine = ResourceSyncEngine(db, worker_id=worker_id, lease_token=claimed.lease_token)
            engine.execute_sync(claimed.id, raise_on_recoverable=True)
        except Exception:
            JobQueueService.schedule_retry(
                db,
                claimed.id,
                "Rate exceeded",
                worker_id=worker_id,
                lease_token=claimed.lease_token,
            )

    db.refresh(job)
    assert job.status == SyncStatus.PENDING.value
    assert job.attempts == 1
    assert db.query(CloudSecurityFinding).filter(CloudSecurityFinding.cloud_account_id == sec_account.id).count() == 0

    # Force retry due now and execute second attempt successfully -> S3 findings created
    job.next_retry_at = datetime.now(timezone.utc)
    db.commit()

    s3_insecure = {
        "provider": "aws",
        "resource_type": ResourceType.S3_BUCKET.value,
        "provider_resource_id": "retry-insecure-bucket",
        "name": "retry-insecure-bucket",
        "region": "us-east-1",
        "status": "available",
        "tags": {},
        "metadata": {"encryption": {"status": "Disabled"}, "versioning_status": "Disabled"},
    }
    claimed2 = JobQueueService.claim_next_job(db, worker_id)
    assert claimed2 is not None
    with patch("app.services.resource_sync.S3Discovery.discover", return_value=[s3_insecure]):
        engine2 = ResourceSyncEngine(db, worker_id=worker_id, lease_token=claimed2.lease_token)
        res_job = engine2.execute_sync(claimed2.id, raise_on_recoverable=True)

    assert res_job.status == SyncStatus.COMPLETED.value
    findings = db.query(CloudSecurityFinding).filter(
        CloudSecurityFinding.cloud_account_id == sec_account.id,
        CloudSecurityFinding.status == InsightStatus.ACTIVE.value,
    ).all()
    assert {f.rule_id for f in findings} >= {"STR-001", "STR-002"}

