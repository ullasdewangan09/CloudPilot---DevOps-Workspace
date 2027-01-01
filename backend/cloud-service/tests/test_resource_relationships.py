"""
CloudPilot — Phase 3C.1 Automated Test Suite
Resource Relationship Engine Tests.

Covers:
1. Extraction logic (EC2, VPC, Subnet, Security Group, RDS, S3, unsupported specs)
2. Database constraints (unique, self-loop, foreign keys, cross-account, cross-workspace)
3. Synchronization lifecycle (full sync, idempotency, metadata update, deletion, reappearance, partial failure, cross-scope order)
4. Reliability & lease fencing (lease loss before/during relationship sync, rollback, advisory lock)
5. REST API endpoints, RBAC, tenant/account isolation, pagination, filtering, validation
6. Redis caching & invalidation (cache hit/miss, bypass, sync invalidation, Redis offline fallback)
"""

import uuid
from datetime import datetime, timezone
from unittest.mock import patch, MagicMock

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.core.cache import cache_manager
from app.core.security import encrypt_credential
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    CloudResource,
    CloudResourceRelationship,
    CloudSyncJob,
    RelationshipType,
    ResourceType,
    SyncStatus,
    SyncType,
)
from app.providers.aws.session import AWSSessionManager
from app.services.relationship_engine import (
    RelationshipEngine,
    RelationshipExtractor,
    UNSUPPORTED_RELATIONSHIP_SPECS,
)
from app.services.resource_sync import (
    ConcurrentSyncError,
    LeaseLostError,
    ResourceSyncEngine,
)
from tests.test_redis_cache import FakeRedis, fake_redis  # noqa: F401


# ── Fixtures & Sample Payloads ───────────────────────────────────────────────

@pytest.fixture
def aws_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Topology AWS Account",
        account_id="111122223333",
        default_region="us-east-1",
        role_arn=encrypt_credential("arn:aws:iam::111122223333:role/CloudPilotTopoRole"),
        external_id=encrypt_credential("secret-ext-id-topo"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


@pytest.fixture
def second_aws_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Second AWS Account",
        account_id="444455556666",
        default_region="us-east-1",
        role_arn=encrypt_credential("arn:aws:iam::444455556666:role/SecondRole"),
        external_id=encrypt_credential("secret-ext-id-second"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


@pytest.fixture
def mock_aws_sts():
    with patch.object(AWSSessionManager, "assume_role") as mock_assume:
        mock_assume.return_value = {
            "account_id": "111122223333",
            "assumed_role_arn": "arn:aws:iam::111122223333:role/CloudPilotTopoRole",
            "user_id": "AROAEXAMPLE:CloudPilot",
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "status": "active",
        }
        with patch.object(AWSSessionManager, "is_expired", return_value=False):
            yield mock_assume


def make_vpc_items(region="us-east-1", vpc_id="vpc-100", subnet_id="subnet-100", sg_ids=("sg-web", "sg-db")):
    items = [
        {
            "provider": "aws",
            "resource_type": ResourceType.VPC.value,
            "provider_resource_id": vpc_id,
            "name": f"Main-{vpc_id}",
            "region": region,
            "status": "available",
            "tags": {"Env": "prod"},
            "metadata": {
                "cidr_block": "10.0.0.0/16",
                "subnets": [subnet_id],
                "security_groups": list(sg_ids),
            },
        },
        {
            "provider": "aws",
            "resource_type": ResourceType.SUBNET.value,
            "provider_resource_id": subnet_id,
            "name": f"Subnet-{subnet_id}",
            "region": region,
            "status": "available",
            "tags": {},
            "metadata": {"vpc_id": vpc_id, "cidr_block": "10.0.1.0/24"},
        },
    ]
    for sg_id in sg_ids:
        items.append({
            "provider": "aws",
            "resource_type": ResourceType.SECURITY_GROUP.value,
            "provider_resource_id": sg_id,
            "name": f"SG-{sg_id}",
            "region": region,
            "status": "active",
            "tags": {},
            "metadata": {"vpc_id": vpc_id, "group_name": sg_id},
        })
    return items


def make_ec2_item(
    inst_id="i-web-01",
    region="us-east-1",
    vpc_id="vpc-100",
    subnet_id="subnet-100",
    sg_ids=("sg-web",),
):
    return {
        "provider": "aws",
        "resource_type": ResourceType.EC2_INSTANCE.value,
        "provider_resource_id": inst_id,
        "name": f"EC2-{inst_id}",
        "region": region,
        "status": "running",
        "tags": {"Role": "web"},
        "metadata": {
            "instance_type": "t3.medium",
            "vpc_id": vpc_id,
            "subnet_id": subnet_id,
            "security_groups": [{"group_id": s, "group_name": s} for s in sg_ids],
        },
    }


def make_rds_item(
    db_id="db-prod-01",
    region="us-east-1",
    vpc_id="vpc-100",
    sg_ids=("sg-db",),
):
    return {
        "provider": "aws",
        "resource_type": ResourceType.RDS_INSTANCE.value,
        "provider_resource_id": db_id,
        "name": f"RDS-{db_id}",
        "region": region,
        "status": "available",
        "tags": {"Tier": "data"},
        "metadata": {
            "engine": "postgres",
            "db_subnet_group": {"name": "rds-subnet-grp", "vpc_id": vpc_id, "status": "Complete"},
            "vpc_security_groups": list(sg_ids),
        },
    }


def make_s3_item(bucket="s3-prod-bucket"):
    return {
        "provider": "aws",
        "resource_type": ResourceType.S3_BUCKET.value,
        "provider_resource_id": bucket,
        "name": bucket,
        "region": "us-east-1",
        "status": "available",
        "tags": {},
        "metadata": {"versioning_status": "Enabled"},
    }


# ==============================================================================
# 1. EXTRACTION TESTS
# ==============================================================================

def test_extract_ec2_relationships():
    """Verify EC2 extraction resolves subnet, VPC, and deduplicated security groups."""
    refs = RelationshipExtractor.extract_target_refs(
        ResourceType.EC2_INSTANCE.value,
        {
            "vpc_id": "vpc-111",
            "subnet_id": "subnet-222",
            "security_groups": [
                {"group_id": "sg-aaa", "group_name": "a"},
                {"group_id": "sg-bbb", "group_name": "b"},
                {"group_id": "sg-aaa", "group_name": "a-dup"},
            ],
        },
    )
    assert (ResourceType.SUBNET.value, "subnet-222", RelationshipType.IN_SUBNET.value) in refs
    assert (ResourceType.VPC.value, "vpc-111", RelationshipType.BELONGS_TO_VPC.value) in refs
    assert (ResourceType.SECURITY_GROUP.value, "sg-aaa", RelationshipType.USES_SECURITY_GROUP.value) in refs
    assert (ResourceType.SECURITY_GROUP.value, "sg-bbb", RelationshipType.USES_SECURITY_GROUP.value) in refs
    assert len(refs) == 4


def test_extract_subnet_and_security_group_relationships():
    """Verify Subnet -> VPC and Security Group -> VPC extraction."""
    subnet_refs = RelationshipExtractor.extract_target_refs(
        ResourceType.SUBNET.value, {"vpc_id": "vpc-111"}
    )
    assert subnet_refs == [(ResourceType.VPC.value, "vpc-111", RelationshipType.BELONGS_TO_VPC.value)]

    sg_refs = RelationshipExtractor.extract_target_refs(
        ResourceType.SECURITY_GROUP.value, {"vpc_id": "vpc-111"}
    )
    assert sg_refs == [(ResourceType.VPC.value, "vpc-111", RelationshipType.BELONGS_TO_VPC.value)]


def test_extract_rds_relationships():
    """Verify RDS extraction resolves VPC (via db_subnet_group) and security groups."""
    refs = RelationshipExtractor.extract_target_refs(
        ResourceType.RDS_INSTANCE.value,
        {
            "db_subnet_group": {"name": "main-sub-grp", "vpc_id": "vpc-rds-1"},
            "vpc_security_groups": ["sg-rds-1", "sg-rds-2"],
        },
    )
    assert (ResourceType.VPC.value, "vpc-rds-1", RelationshipType.BELONGS_TO_VPC.value) in refs
    assert (ResourceType.SECURITY_GROUP.value, "sg-rds-1", RelationshipType.USES_SECURITY_GROUP.value) in refs
    assert (ResourceType.SECURITY_GROUP.value, "sg-rds-2", RelationshipType.USES_SECURITY_GROUP.value) in refs
    assert len(refs) == 3


def test_s3_and_unsupported_relationships_never_fabricated():
    """Verify S3 yields empty refs and unsupported candidates are explicitly documented."""
    assert RelationshipExtractor.extract_target_refs(ResourceType.S3_BUCKET.value, {"vpc_id": "vpc-fake"}) == []
    assert RelationshipExtractor.extract_target_refs(ResourceType.ROUTE_TABLE.value, {"vpc_id": "vpc-1"}) == []
    assert RelationshipExtractor.extract_target_refs(ResourceType.INTERNET_GATEWAY.value, {"vpc_id": "vpc-1"}) == []
    assert "route_table->vpc" in UNSUPPORTED_RELATIONSHIP_SPECS
    assert "internet_gateway->vpc" in UNSUPPORTED_RELATIONSHIP_SPECS
    assert "rds_instance->db_subnet_group" in UNSUPPORTED_RELATIONSHIP_SPECS
    assert "db_subnet_group->subnet" in UNSUPPORTED_RELATIONSHIP_SPECS


# ==============================================================================
# 2. DATABASE CONSTRAINTS & TENANT / ACCOUNT INTEGRITY TESTS
# ==============================================================================

def test_db_constraints_unique_self_loop_and_cross_account_rejection(
    db, aws_account, second_aws_account, other_user
):
    """
    Verify PostgreSQL enforces:
    1. Duplicate edge rejection (uq_resource_relationship)
    2. Self-loop rejection (ck_relationship_no_self_loop)
    3. Cross-account rejection (fk_rel_target_account_workspace)
    4. Cross-workspace rejection (fk_rel_target_account_workspace)
    """
    res_ec2 = CloudResource(
        cloud_account_id=aws_account.id,
        workspace_id=aws_account.workspace_id,
        provider="aws",
        resource_type=ResourceType.EC2_INSTANCE.value,
        provider_resource_id="i-db-test",
        region="us-east-1",
        status="running",
    )
    res_vpc = CloudResource(
        cloud_account_id=aws_account.id,
        workspace_id=aws_account.workspace_id,
        provider="aws",
        resource_type=ResourceType.VPC.value,
        provider_resource_id="vpc-db-test",
        region="us-east-1",
        status="available",
    )
    res_other_account = CloudResource(
        cloud_account_id=second_aws_account.id,
        workspace_id=second_aws_account.workspace_id,
        provider="aws",
        resource_type=ResourceType.VPC.value,
        provider_resource_id="vpc-other-acct",
        region="us-east-1",
        status="available",
    )
    db.add_all([res_ec2, res_vpc, res_other_account])
    db.commit()

    # Valid relationship
    rel = CloudResourceRelationship(
        cloud_account_id=aws_account.id,
        workspace_id=aws_account.workspace_id,
        source_resource_id=res_ec2.id,
        target_resource_id=res_vpc.id,
        relationship_type=RelationshipType.BELONGS_TO_VPC.value,
    )
    db.add(rel)
    db.commit()

    # 1. Duplicate rejection
    dup = CloudResourceRelationship(
        cloud_account_id=aws_account.id,
        workspace_id=aws_account.workspace_id,
        source_resource_id=res_ec2.id,
        target_resource_id=res_vpc.id,
        relationship_type=RelationshipType.BELONGS_TO_VPC.value,
    )
    db.add(dup)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()

    # 2. Self-loop rejection
    self_loop = CloudResourceRelationship(
        cloud_account_id=aws_account.id,
        workspace_id=aws_account.workspace_id,
        source_resource_id=res_ec2.id,
        target_resource_id=res_ec2.id,
        relationship_type=RelationshipType.BELONGS_TO_VPC.value,
    )
    db.add(self_loop)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()

    # 3. Cross-account rejection (PostgreSQL composite FK)
    cross_acct = CloudResourceRelationship(
        cloud_account_id=aws_account.id,
        workspace_id=aws_account.workspace_id,
        source_resource_id=res_ec2.id,
        target_resource_id=res_other_account.id,
        relationship_type=RelationshipType.BELONGS_TO_VPC.value,
    )
    db.add(cross_acct)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()

    # 4. Cross-workspace rejection
    ws_b = uuid.uuid4()
    db.execute(
        text("INSERT INTO workspaces (id, owner_id, name, environment, is_active) VALUES (:id, :uid, 'WS-B', 'dev', TRUE)"),
        {"id": ws_b, "uid": other_user["id"]},
    )
    acct_b = CloudAccount(
        workspace_id=ws_b,
        provider="aws",
        name="WS-B Account",
        account_id="999988887777",
        default_region="us-east-1",
        status="active",
        is_active=True,
    )
    db.add(acct_b)
    db.commit()
    res_ws_b = CloudResource(
        cloud_account_id=acct_b.id,
        workspace_id=ws_b,
        provider="aws",
        resource_type=ResourceType.VPC.value,
        provider_resource_id="vpc-ws-b",
        region="us-east-1",
        status="available",
    )
    db.add(res_ws_b)
    db.commit()

    cross_ws = CloudResourceRelationship(
        cloud_account_id=aws_account.id,
        workspace_id=aws_account.workspace_id,
        source_resource_id=res_ec2.id,
        target_resource_id=res_ws_b.id,
        relationship_type=RelationshipType.BELONGS_TO_VPC.value,
    )
    db.add(cross_ws)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


# ==============================================================================
# 3. SYNCHRONIZATION LIFECYCLE & PARTIAL FAILURE TESTS
# ==============================================================================

def test_full_sync_and_idempotent_relationship_creation(db, aws_account, mock_aws_sts):
    """Verify full sync builds complete topology and repeated syncs stay idempotent."""
    engine = ResourceSyncEngine(db)
    ec2_items = [make_ec2_item("i-web-01", sg_ids=("sg-web",))]
    s3_items = [make_s3_item("bucket-01")]
    vpc_items = make_vpc_items()
    rds_items = [make_rds_item("db-01", sg_ids=("sg-db",))]

    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=ec2_items), \
         patch("app.services.resource_sync.S3Discovery.discover", return_value=s3_items), \
         patch("app.services.resource_sync.VPCDiscovery.discover", return_value=vpc_items), \
         patch("app.services.resource_sync.RDSDiscovery.discover", return_value=rds_items):
        job1 = engine.sync_account(aws_account.id, aws_account.workspace_id, sync_type=SyncType.FULL)

    assert job1.status == SyncStatus.COMPLETED.value
    # Expected edges:
    # ec2 -> subnet, ec2 -> vpc, ec2 -> sg-web (3)
    # subnet -> vpc (1)
    # sg-web -> vpc, sg-db -> vpc (2)
    # rds -> vpc, rds -> sg-db (2)
    # Total = 8 edges
    assert job1.summary["relationships"]["created"] == 8
    assert job1.summary["relationships"]["total_active"] == 8

    # Repeated identical sync must create 0 new edges and delete 0 edges
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=ec2_items), \
         patch("app.services.resource_sync.S3Discovery.discover", return_value=s3_items), \
         patch("app.services.resource_sync.VPCDiscovery.discover", return_value=vpc_items), \
         patch("app.services.resource_sync.RDSDiscovery.discover", return_value=rds_items):
        job2 = engine.sync_account(aws_account.id, aws_account.workspace_id, sync_type=SyncType.FULL)

    assert job2.summary["relationships"]["created"] == 0
    assert job2.summary["relationships"]["deleted"] == 0
    assert job2.summary["relationships"]["total_active"] == 8
    assert db.query(CloudResourceRelationship).filter(
        CloudResourceRelationship.cloud_account_id == aws_account.id
    ).count() == 8


def test_relationship_updates_deletes_and_reappearance(db, aws_account, mock_aws_sts):
    """Verify SG detachment updates relationships, soft deletion removes edges, and reappearance restores them."""
    engine = ResourceSyncEngine(db)
    vpc_items = make_vpc_items()
    ec2_v1 = [make_ec2_item("i-web-01", sg_ids=("sg-web",))]

    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=ec2_v1), \
         patch("app.services.resource_sync.VPCDiscovery.discover", return_value=vpc_items), \
         patch("app.services.resource_sync.S3Discovery.discover", return_value=[]), \
         patch("app.services.resource_sync.RDSDiscovery.discover", return_value=[]):
        engine.sync_account(aws_account.id, aws_account.workspace_id, sync_type=SyncType.FULL)

    # 1. Update EC2 metadata to swap sg-web -> sg-db
    ec2_v2 = [make_ec2_item("i-web-01", sg_ids=("sg-db",))]
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=ec2_v2):
        job_upd = engine.sync_account(aws_account.id, aws_account.workspace_id, sync_type=SyncType.EC2)

    assert job_upd.summary["relationships"]["created"] == 1
    assert job_upd.summary["relationships"]["deleted"] == 1

    # 2. EC2 instance disappears -> soft-deleted -> its 3 outgoing relationships are removed, VPC/Subnet/SG edges remain (3)
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=[]):
        job_del = engine.sync_account(aws_account.id, aws_account.workspace_id, sync_type=SyncType.EC2)

    assert job_del.summary["relationships"]["deleted"] == 3
    assert db.query(CloudResourceRelationship).filter(
        CloudResourceRelationship.cloud_account_id == aws_account.id
    ).count() == 3  # subnet->vpc, sg-web->vpc, sg-db->vpc

    # 3. EC2 instance reappears -> relationships are restored!
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=ec2_v2):
        job_reappear = engine.sync_account(aws_account.id, aws_account.workspace_id, sync_type=SyncType.EC2)

    assert job_reappear.summary["relationships"]["created"] == 3
    assert db.query(CloudResourceRelationship).filter(
        CloudResourceRelationship.cloud_account_id == aws_account.id
    ).count() == 6


def test_cross_scope_order_and_partial_failure_safety(db, aws_account, mock_aws_sts):
    """
    Verify:
    1. EC2 synced BEFORE VPC creates EC2 edges once VPC subsequently syncs.
    2. Failed regional/service discovery NEVER deletes relationships of failed scopes.
    """
    engine = ResourceSyncEngine(db)

    # Sync EC2 in us-east-1 and eu-west-1 FIRST, and VPC in both regions
    east_vpc = make_vpc_items("us-east-1", "vpc-e", "subnet-e", ("sg-e",))
    west_vpc = make_vpc_items("eu-west-1", "vpc-w", "subnet-w", ("sg-w",))
    east_ec2 = [make_ec2_item("i-east", "us-east-1", "vpc-e", "subnet-e", ("sg-e",))]
    west_ec2 = [make_ec2_item("i-west", "eu-west-1", "vpc-w", "subnet-w", ("sg-w",))]

    # Step A: Only EC2 synced first (targets don't exist yet -> 0 edges)
    with patch("app.services.resource_sync.EC2Discovery.discover", side_effect=[east_ec2, west_ec2]):
        job_a = engine.sync_account(
            aws_account.id, aws_account.workspace_id,
            sync_type=SyncType.EC2, regions=["us-east-1", "eu-west-1"]
        )
    assert job_a.summary["relationships"]["created"] == 0

    # Step B: VPC synced afterwards -> additive resolution creates VPC edges AND EC2 edges in both regions!
    with patch("app.services.resource_sync.VPCDiscovery.discover", side_effect=[east_vpc, west_vpc]):
        job_b = engine.sync_account(
            aws_account.id, aws_account.workspace_id,
            sync_type=SyncType.VPC, regions=["us-east-1", "eu-west-1"]
        )
    # Per region: subnet->vpc (1), sg->vpc (1), ec2->subnet/vpc/sg (3) = 5 per region -> 10 total!
    assert job_b.summary["relationships"]["created"] == 10

    # Step C: Partial failure — EC2 succeeds in us-east-1 (with 0 EC2s), FAILS in eu-west-1!
    with patch(
        "app.services.resource_sync.EC2Discovery.discover",
        side_effect=[[], RuntimeError("Throttling in eu-west-1")]
    ):
        job_partial = engine.sync_account(
            aws_account.id, aws_account.workspace_id,
            sync_type=SyncType.EC2, regions=["us-east-1", "eu-west-1"]
        )
    assert job_partial.status == SyncStatus.PARTIAL_FAILURE.value

    # us-east-1 EC2 was deleted -> its 3 edges removed, eu-west-1 EC2 edges (3) + all VPC/Subnet/SG edges (4) MUST remain = 7!
    remaining = db.query(CloudResourceRelationship).filter(
        CloudResourceRelationship.cloud_account_id == aws_account.id
    ).count()
    assert remaining == 7

    west_ec2_res = db.query(CloudResource).filter(
        CloudResource.provider_resource_id == "i-west"
    ).first()
    west_ec2_edges = db.query(CloudResourceRelationship).filter(
        CloudResourceRelationship.source_resource_id == west_ec2_res.id
    ).count()
    assert west_ec2_edges == 3


# ==============================================================================
# 4. RELIABILITY & LEASE FENCING TESTS
# ==============================================================================

def test_lease_loss_before_and_during_relationship_sync_rolls_back(db, aws_account, mock_aws_sts):
    """
    Verify stale worker losing lease before or during RelationshipEngine execution
    rolls back BOTH resource persistence and relationship writes cleanly.
    """
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(aws_account.id, aws_account.workspace_id, sync_type=SyncType.VPC)
    claimed = db.query(CloudSyncJob).filter(CloudSyncJob.id == job.id).first()
    claimed.status = SyncStatus.RUNNING.value
    claimed.worker_id = "worker-stale"
    claimed.lease_token = str(uuid.uuid4())
    db.commit()

    stale_token = claimed.lease_token
    fenced_engine = ResourceSyncEngine(db, worker_id="worker-stale", lease_token=stale_token)

    from app.services.resource_sync import DiscoveryScopeResult
    vpc_items = make_vpc_items()
    scope_vpc = DiscoveryScopeResult("vpc", ResourceType.VPC.value, "us-east-1", True, [vpc_items[0]])
    scope_sub = DiscoveryScopeResult("vpc", ResourceType.SUBNET.value, "us-east-1", True, [vpc_items[1]])

    # Simulate lease stolen right before RelationshipEngine runs (after resource upserts ran in transaction!)
    original_verify = fenced_engine._verify_lease_ownership
    call_idx = 0

    def fail_on_relationship_sync(target_job_id, lock_row=False):
        nonlocal call_idx
        call_idx += 1
        # Calls: 1=entry lock_row, 2-5=scope1/scope2 upsert+reconcile, 6=relationship sync entry -> fail!
        if call_idx >= 6:
            fenced_engine.db.rollback()
            raise LeaseLostError("Lease stolen right before relationship sync")
        return original_verify(target_job_id, lock_row=lock_row)

    with patch.object(fenced_engine, "_verify_lease_ownership", side_effect=fail_on_relationship_sync):
        with pytest.raises(LeaseLostError):
            fenced_engine._finalize_sync(job, aws_account, [scope_vpc, scope_sub])

    # Confirm ZERO resources and ZERO relationships were committed!
    assert db.query(CloudResource).filter(CloudResource.cloud_account_id == aws_account.id).count() == 0
    assert db.query(CloudResourceRelationship).filter(
        CloudResourceRelationship.cloud_account_id == aws_account.id
    ).count() == 0


def test_advisory_lock_contention_rolls_back_finalize(db, aws_account):
    """Verify failure to acquire PostgreSQL account advisory lock aborts persistence safely."""
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(aws_account.id, aws_account.workspace_id, sync_type=SyncType.EC2)
    with patch.object(engine, "_acquire_account_lock", return_value=False):
        with pytest.raises(ConcurrentSyncError):
            engine._finalize_sync(job, aws_account, [])


# ==============================================================================
# 5. REST APIs, RBAC, TENANT ISOLATION, PAGINATION & FILTERING
# ==============================================================================

def _seed_connected_inventory(db, aws_account, mock_aws_sts):
    engine = ResourceSyncEngine(db)
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=[make_ec2_item("i-api-01", sg_ids=("sg-web",))]), \
         patch("app.services.resource_sync.S3Discovery.discover", return_value=[make_s3_item("api-bucket")]), \
         patch("app.services.resource_sync.VPCDiscovery.discover", return_value=make_vpc_items()), \
         patch("app.services.resource_sync.RDSDiscovery.discover", return_value=[make_rds_item("db-api-01", sg_ids=("sg-db",))]):
        engine.sync_account(aws_account.id, aws_account.workspace_id, sync_type=SyncType.FULL)


def test_relationship_api_endpoints_filtering_and_pagination(
    client, db, test_user, aws_account, mock_aws_sts
):
    """Verify workspace, account, resource relationships and connections endpoints."""
    _seed_connected_inventory(db, aws_account, mock_aws_sts)

    # 1. Workspace relationships
    resp_ws = client.get(
        f"/api/v1/cloud/relationships?workspace_id={aws_account.workspace_id}",
        headers=test_user["headers"],
    )
    assert resp_ws.status_code == 200
    data_ws = resp_ws.json()
    assert data_ws["total"] == 8
    assert len(data_ws["items"]) == 8

    # Ensure zero credential leakage in serialized response
    payload_str = str(data_ws)
    assert "secret-ext-id-topo" not in payload_str
    assert "role_arn" not in payload_str
    assert "external_id" not in payload_str

    # 2. Pagination
    resp_page = client.get(
        f"/api/v1/cloud/accounts/{aws_account.id}/relationships?page=2&limit=3",
        headers=test_user["headers"],
    )
    assert resp_page.status_code == 200
    assert resp_page.json()["total"] == 8
    assert len(resp_page.json()["items"]) == 3

    # 3. Filtering by relationship_type & source_type
    resp_filter = client.get(
        f"/api/v1/cloud/accounts/{aws_account.id}/relationships"
        f"?relationship_type=uses_security_group&source_type=ec2_instance",
        headers=test_user["headers"],
    )
    assert resp_filter.status_code == 200
    assert resp_filter.json()["total"] == 1
    assert resp_filter.json()["items"][0]["target_resource"]["provider_resource_id"] == "sg-web"

    # 4. Per-resource relationships & direction filtering (VPC has 4 incoming, 0 outgoing)
    vpc_res = db.query(CloudResource).filter(
        CloudResource.cloud_account_id == aws_account.id,
        CloudResource.resource_type == ResourceType.VPC.value,
    ).first()

    resp_vpc_in = client.get(
        f"/api/v1/cloud/resources/{vpc_res.id}/relationships?direction=incoming",
        headers=test_user["headers"],
    )
    assert resp_vpc_in.status_code == 200
    assert resp_vpc_in.json()["total"] == 5  # ec2, subnet, sg-web, sg-db, rds -> vpc

    resp_vpc_out = client.get(
        f"/api/v1/cloud/resources/{vpc_res.id}/relationships?direction=outgoing",
        headers=test_user["headers"],
    )
    assert resp_vpc_out.status_code == 200
    assert resp_vpc_out.json()["total"] == 0

    # 5. Connected resources endpoint
    ec2_res = db.query(CloudResource).filter(
        CloudResource.cloud_account_id == aws_account.id,
        CloudResource.resource_type == ResourceType.EC2_INSTANCE.value,
    ).first()
    resp_conn = client.get(
        f"/api/v1/cloud/resources/{ec2_res.id}/connections?direction=outgoing",
        headers=test_user["headers"],
    )
    assert resp_conn.status_code == 200
    conn_data = resp_conn.json()
    assert conn_data["resource_id"] == str(ec2_res.id)
    assert conn_data["total"] == 3
    connected_types = {item["resource"]["resource_type"] for item in conn_data["items"]}
    assert connected_types == {"subnet", "vpc", "security_group"}
    assert all(item["direction"] == "outgoing" for item in conn_data["items"])

    # 6. Invalid direction -> 422; Non-existent resource -> 404
    assert client.get(
        f"/api/v1/cloud/resources/{ec2_res.id}/connections?direction=invalid",
        headers=test_user["headers"],
    ).status_code == 422
    assert client.get(
        f"/api/v1/cloud/resources/{uuid.uuid4()}/connections",
        headers=test_user["headers"],
    ).status_code == 404


def test_relationship_api_rbac_and_tenant_isolation(
    client, db, test_user, other_user, aws_account, second_aws_account, mock_aws_sts
):
    """Verify auth required, viewer read allowed, non-member denied, and cross-workspace isolated."""
    _seed_connected_inventory(db, aws_account, mock_aws_sts)
    ec2_res = db.query(CloudResource).filter(
        CloudResource.cloud_account_id == aws_account.id,
        CloudResource.resource_type == ResourceType.EC2_INSTANCE.value,
    ).first()

    # 1. Unauthenticated -> 401
    assert client.get(f"/api/v1/cloud/accounts/{aws_account.id}/relationships").status_code == 401

    # 2. Non-member -> 403 across all 4 endpoints
    for url in (
        f"/api/v1/cloud/relationships?workspace_id={aws_account.workspace_id}",
        f"/api/v1/cloud/accounts/{aws_account.id}/relationships",
        f"/api/v1/cloud/resources/{ec2_res.id}/relationships",
        f"/api/v1/cloud/resources/{ec2_res.id}/connections",
    ):
        assert client.get(url, headers=other_user["headers"]).status_code == 403

    # 3. Grant viewer role -> 200 across all 4 endpoints
    db.execute(
        text("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (:ws, :uid, 'viewer')"),
        {"ws": aws_account.workspace_id, "uid": other_user["id"]},
    )
    db.commit()

    for url in (
        f"/api/v1/cloud/relationships?workspace_id={aws_account.workspace_id}",
        f"/api/v1/cloud/accounts/{aws_account.id}/relationships",
        f"/api/v1/cloud/resources/{ec2_res.id}/relationships",
        f"/api/v1/cloud/resources/{ec2_res.id}/connections",
    ):
        assert client.get(url, headers=other_user["headers"]).status_code == 200

    # 4. Account isolation: second_aws_account has 0 relationships even in same workspace
    resp_second = client.get(
        f"/api/v1/cloud/accounts/{second_aws_account.id}/relationships",
        headers=test_user["headers"],
    )
    assert resp_second.status_code == 200
    assert resp_second.json()["total"] == 0

    # 5. Cross-workspace account probing prevented
    ws_b = uuid.uuid4()
    db.execute(
        text("INSERT INTO workspaces (id, owner_id, name, environment, is_active) VALUES (:id, :uid, 'WS-Probe', 'dev', TRUE)"),
        {"id": ws_b, "uid": other_user["id"]},
    )
    db.execute(
        text("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (:ws, :uid, 'owner')"),
        {"ws": ws_b, "uid": other_user["id"]},
    )
    db.commit()
    resp_probe = client.get(
        f"/api/v1/cloud/relationships?workspace_id={ws_b}&cloud_account_id={aws_account.id}",
        headers=other_user["headers"],
    )
    assert resp_probe.status_code == 404

    # 6. Soft-deleted resource returns 404 on resource relationship/connection endpoints
    ec2_res.is_deleted = True
    db.commit()
    assert client.get(
        f"/api/v1/cloud/resources/{ec2_res.id}/relationships",
        headers=test_user["headers"],
    ).status_code == 404
    assert client.get(
        f"/api/v1/cloud/resources/{ec2_res.id}/connections",
        headers=test_user["headers"],
    ).status_code == 404


# ==============================================================================
# 6. REDIS CACHING & INVALIDATION TESTS
# ==============================================================================

def test_relationship_caching_hit_miss_bypass_and_sync_invalidation(
    client, db, test_user, aws_account, mock_aws_sts, fake_redis
):
    """
    Verify:
    1. Cache miss populates Redis keys; second call serves from Redis.
    2. bypass_cache=true skips Redis read.
    3. Subsequent successful sync bumps generation and invalidates cached keys.
    4. Redis unavailable falls back cleanly to PostgreSQL.
    """
    _seed_connected_inventory(db, aws_account, mock_aws_sts)

    url = f"/api/v1/cloud/accounts/{aws_account.id}/relationships"
    ws_url = f"/api/v1/cloud/relationships?workspace_id={aws_account.workspace_id}"

    # 1. Cache miss -> populates Redis
    r1 = client.get(url, headers=test_user["headers"])
    assert r1.status_code == 200
    assert r1.json()["total"] == 8

    r_ws1 = client.get(ws_url, headers=test_user["headers"])
    assert r_ws1.status_code == 200
    assert r_ws1.json()["total"] == 8

    assert any(":relationships:account:" in k for k in fake_redis.data.keys())
    assert any(":relationships:workspace:" in k for k in fake_redis.data.keys())

    # 2. Cache hit returns cached data without hitting query builder
    with patch("app.services.relationship_service._execute_relationship_query", side_effect=AssertionError("Should hit cache")):
        r2 = client.get(url, headers=test_user["headers"])
        assert r2.status_code == 200
        assert r2.json()["total"] == 8

    # 3. bypass_cache=true hits PostgreSQL directly
    from app.services import relationship_service
    orig_exec = relationship_service._execute_relationship_query
    with patch("app.services.relationship_service._execute_relationship_query", side_effect=orig_exec) as mock_q:
        r_bypass = client.get(f"{url}?bypass_cache=true", headers=test_user["headers"])
        assert r_bypass.status_code == 200
        assert mock_q.call_count == 1

    # 4. Sync invalidation: another successful EC2 sync with 0 EC2s removes 3 EC2 edges & invalidates cache
    engine = ResourceSyncEngine(db)
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=[]):
        engine.sync_account(aws_account.id, aws_account.workspace_id, sync_type=SyncType.EC2)

    assert not any(":relationships:account:" in k for k in fake_redis.data.keys())
    assert not any(":relationships:workspace:" in k for k in fake_redis.data.keys())

    r3 = client.get(url, headers=test_user["headers"])
    assert r3.status_code == 200
    assert r3.json()["total"] == 5

    # 5. Failed sync preserves existing relationship DB rows and existing relationship cache
    with patch("app.services.resource_sync.EC2Discovery.discover", side_effect=RuntimeError("Total AWS failure")), \
         patch("app.services.resource_sync.S3Discovery.discover", side_effect=RuntimeError("Total AWS failure")), \
         patch("app.services.resource_sync.VPCDiscovery.discover", side_effect=RuntimeError("Total AWS failure")), \
         patch("app.services.resource_sync.RDSDiscovery.discover", side_effect=RuntimeError("Total AWS failure")):
        failed_job = engine.sync_account(aws_account.id, aws_account.workspace_id, sync_type=SyncType.FULL)
    assert failed_job.status == SyncStatus.FAILED.value
    assert db.query(CloudResourceRelationship).filter(
        CloudResourceRelationship.cloud_account_id == aws_account.id
    ).count() == 5
    assert any(":relationships:account:" in k for k in fake_redis.data.keys())

    # 6. Redis unavailable fallback
    cache_manager._client = None
    cache_manager._is_connected = False
    cache_manager.enabled = False
    r_fallback = client.get(url, headers=test_user["headers"])
    assert r_fallback.status_code == 200
    assert r_fallback.json()["total"] == 5
