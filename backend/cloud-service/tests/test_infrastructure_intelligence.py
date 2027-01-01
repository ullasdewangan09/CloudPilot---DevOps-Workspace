"""
CloudPilot — Phase 3C.2 Automated Test Suite
Infrastructure Intelligence Engine Tests.

Covers:
1. Bounded Infrastructure Topology (direct, multi-level, cycles, max_depth, empty & large graphs, summaries, isolation)
2. Orphan Resource Analysis (missing relationships, dangling deleted targets, incomplete discovery, unsupported RDS subnet groups, standalone S3/VPC)
3. Connectivity Diagnostics (valid associations, missing associations, EC2-Subnet-VPC inconsistency, partial discovery, non-reachability disclaimer)
4. Security Group Exposure Analysis (0.0.0.0/0 all-traffic critical, ::/0 IPv6, SSH/PostgreSQL management ports, broad port spans, restricted CIDRs, missing rule metadata, associated workloads, disclaimer)
5. Blast-Radius Analysis (direct vs indirect dependencies, depth limits, relationship filter, cycles, cross-account/tenant isolation, disclaimer)
6. Insight Rule Engine & Persistence Lifecycle (deduplication, uq_account_insight_key, repeated idempotency, auto-resolution, partial-sync scope preservation, sync engine integration, lease-loss rollback)
7. REST APIs, RBAC, Tenant Isolation, Pagination/Filtering, Secret Masking & Redis Cache / Offline Fallback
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
    CloudInfrastructureInsight,
    CloudResource,
    CloudResourceRelationship,
    CloudSyncJob,
    InsightCategory,
    InsightSeverity,
    InsightStatus,
    RelationshipType,
    ResourceType,
    SyncStatus,
    SyncType,
)
from app.providers.aws.session import AWSSessionManager
from app.services.intelligence import (
    BlastRadiusAnalyzer,
    ConnectivityAnalyzer,
    ExposureAnalyzer,
    OrphanAnalyzer,
    TopologyAnalyzer,
    load_account_graph,
)
from app.services.resource_sync import DiscoveryScopeResult, LeaseLostError, ResourceSyncEngine
from tests.test_redis_cache import FakeRedis, fake_redis  # noqa: F401
from tests.test_resource_relationships import (
    make_ec2_item,
    make_rds_item,
    make_s3_item,
)


# ── Local Test Helpers & Fixtures ────────────────────────────────────────────

@pytest.fixture
def intel_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Intelligence AWS Account",
        account_id="123456789012",
        default_region="us-east-1",
        role_arn=encrypt_credential("arn:aws:iam::123456789012:role/CloudPilotIntelRole"),
        external_id=encrypt_credential("super-secret-external-id-3c2"),
        status="active",
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


@pytest.fixture
def second_intel_account(db, test_workspace):
    account = CloudAccount(
        workspace_id=test_workspace,
        provider="aws",
        name="Second Intelligence Account",
        account_id="999988887777",
        default_region="us-east-1",
        role_arn=encrypt_credential("arn:aws:iam::999988887777:role/SecondIntelRole"),
        external_id=encrypt_credential("second-secret-external-id-3c2"),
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
            "assumed_role_arn": "arn:aws:iam::123456789012:role/CloudPilotIntelRole",
            "user_id": "AROAEXAMPLE:CloudPilot",
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "status": "active",
        }
        yield mock_assume


def _sg_item(
    sg_id: str,
    vpc_id: str = "vpc-100",
    region: str = "us-east-1",
    ingress_rules=None,
    ingress_rule_count: int = None,
):
    rules = ingress_rules if ingress_rules is not None else []
    count = ingress_rule_count if ingress_rule_count is not None else len(rules)
    return {
        "provider": "aws",
        "resource_type": ResourceType.SECURITY_GROUP.value,
        "provider_resource_id": sg_id,
        "name": f"name-{sg_id}",
        "region": region,
        "status": "active",
        "tags": {"Env": "test"},
        "metadata": {
            "group_id": sg_id,
            "group_name": f"name-{sg_id}",
            "vpc_id": vpc_id,
            "description": f"SG {sg_id}",
            "ingress_rule_count": count,
            "egress_rule_count": 1,
            "ingress_rules": rules,
            "egress_rules": [{"ip_protocol": "-1", "cidr_ipv4": ["0.0.0.0/0"]}],
        },
    }


def _seed_sg_only_vpc_bundle(sg_items, vpc_id="vpc-100", subnet_id="subnet-100", region="us-east-1"):
    return [
        {
            "provider": "aws",
            "resource_type": ResourceType.VPC.value,
            "provider_resource_id": vpc_id,
            "name": "main-vpc",
            "region": region,
            "status": "available",
            "tags": {},
            "metadata": {"vpc_id": vpc_id, "cidr_block": "10.0.0.0/16", "is_default": False},
        },
        {
            "provider": "aws",
            "resource_type": ResourceType.SUBNET.value,
            "provider_resource_id": subnet_id,
            "name": "main-subnet",
            "region": region,
            "status": "available",
            "tags": {},
            "metadata": {
                "subnet_id": subnet_id,
                "vpc_id": vpc_id,
                "cidr_block": "10.0.1.0/24",
                "availability_zone": f"{region}a",
            },
        },
        *sg_items,
    ]


def _seed_full_topology_inventory(db, account, mock_sts, sg_rules=None):
    rules = sg_rules if sg_rules is not None else [
        {
            "ip_protocol": "tcp",
            "from_port": 22,
            "to_port": 22,
            "cidr_ipv4": ["0.0.0.0/0"],
            "cidr_ipv6": [],
            "referenced_group_ids": [],
            "prefix_list_ids": [],
        }
    ]
    vpc_bundle = _seed_sg_only_vpc_bundle(
        [
            _sg_item("sg-web", vpc_id="vpc-100", ingress_rules=rules),
            _sg_item(
                "sg-db",
                vpc_id="vpc-100",
                ingress_rules=[
                    {
                        "ip_protocol": "tcp",
                        "from_port": 5432,
                        "to_port": 5432,
                        "cidr_ipv4": ["10.0.0.0/16"],
                        "cidr_ipv6": [],
                        "referenced_group_ids": [],
                        "prefix_list_ids": [],
                    }
                ],
            ),
        ]
    )
    engine = ResourceSyncEngine(db)
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=[make_ec2_item("i-app-01", sg_ids=("sg-web",))]), \
         patch("app.services.resource_sync.S3Discovery.discover", return_value=[make_s3_item("intel-bucket")]), \
         patch("app.services.resource_sync.VPCDiscovery.discover", return_value=vpc_bundle), \
         patch("app.services.resource_sync.RDSDiscovery.discover", return_value=[make_rds_item("rds-main", sg_ids=("sg-db",))]):
        return engine.sync_account(account.id, account.workspace_id, sync_type=SyncType.FULL)


def _create_resource_row(
    db,
    account,
    resource_type: str,
    provider_id: str,
    region: str = "us-east-1",
    status: str = "active",
    metadata=None,
    is_deleted: bool = False,
):
    row = CloudResource(
        cloud_account_id=account.id,
        workspace_id=account.workspace_id,
        provider="aws",
        resource_type=resource_type,
        provider_resource_id=provider_id,
        name=provider_id,
        region=region,
        status=status,
        tags={},
        resource_metadata=metadata or {},
        is_deleted=is_deleted,
    )
    db.add(row)
    db.flush()
    return row


def _mark_sync_completed(db, account, sync_type: str = "full"):
    now = datetime.now(timezone.utc)
    job = CloudSyncJob(
        cloud_account_id=account.id,
        workspace_id=account.workspace_id,
        sync_type=sync_type,
        status=SyncStatus.COMPLETED.value,
        started_at=now,
        completed_at=now,
    )
    db.add(job)
    db.flush()
    return job


# ==============================================================================
# 1. INFRASTRUCTURE TOPOLOGY TESTS
# ==============================================================================

def test_topology_direct_multilevel_and_summaries(db, test_user, intel_account, mock_sts):
    """Verify direct traversal, multi-level BFS, cycle safety, and account/workspace summaries."""
    _seed_full_topology_inventory(db, intel_account, mock_sts)
    graph = load_account_graph(db, intel_account.id, intel_account.workspace_id)

    vpc = next(r for r in graph.resources if r.provider_resource_id == "vpc-100")
    ec2 = next(r for r in graph.resources if r.provider_resource_id == "i-app-01")

    # Direct incoming (depth=1): subnet-100, sg-web, sg-db, i-app-01, rds-main -> vpc-100 (5 neighbors + root at depth=0)
    topo_d1 = TopologyAnalyzer.analyze_resource_topology(graph, vpc.id, depth=1, direction="incoming")
    assert topo_d1.total_connected_resources == 5
    neighbor_nodes = [n for n in topo_d1.nodes if n.resource.id != vpc.id]
    assert len(neighbor_nodes) == 5
    assert all(n.depth == 1 for n in neighbor_nodes)

    # Multi-level traversal from EC2 (all directions, depth=2):
    # depth 1: subnet-100, vpc-100, sg-web
    # depth 2 (reverse via vpc-100): sg-db, rds-main
    topo_ec2 = TopologyAnalyzer.analyze_resource_topology(graph, ec2.id, depth=2, direction="all")
    ids_at_depth = {n.resource.provider_resource_id: n.depth for n in topo_ec2.nodes}
    assert ids_at_depth["i-app-01"] == 0
    assert ids_at_depth["subnet-100"] == 1
    assert ids_at_depth["vpc-100"] == 1
    assert ids_at_depth["sg-web"] == 1
    assert ids_at_depth["rds-main"] == 2
    assert ids_at_depth["sg-db"] == 2
    assert topo_ec2.dependency_summary["security_group"] == 2

    # Account summary: intel-bucket is isolated (1), other 6 connected
    acct_sum = TopologyAnalyzer.summarize_account_topology(graph)
    assert acct_sum.total_active_resources == 7
    assert acct_sum.connected_resources == 6
    assert acct_sum.isolated_resources == 1
    assert acct_sum.total_relationships == 8

    # Workspace summary
    ws_sum = TopologyAnalyzer.summarize_workspace_topology(db, intel_account.workspace_id, [intel_account])
    assert ws_sum.total_accounts == 1
    assert ws_sum.total_active_resources == 7
    assert ws_sum.connected_resources == 6


def test_topology_circular_relationships_empty_and_large_graph(db, intel_account):
    """Verify cycle termination, empty graph handling, max depth bounding, and 60+ node performance."""
    # Empty graph
    empty_graph = load_account_graph(db, intel_account.id, intel_account.workspace_id)
    empty_summary = TopologyAnalyzer.summarize_account_topology(empty_graph)
    assert empty_summary.total_active_resources == 0
    assert empty_summary.total_relationships == 0

    # Create explicit cycle A -> B -> C -> A plus a 60-node fan-out
    r_a = _create_resource_row(db, intel_account, ResourceType.VPC.value, "vpc-cycle-a")
    r_b = _create_resource_row(db, intel_account, ResourceType.SUBNET.value, "subnet-cycle-b")
    r_c = _create_resource_row(db, intel_account, ResourceType.SECURITY_GROUP.value, "sg-cycle-c")

    for src, tgt in [(r_a, r_b), (r_b, r_c), (r_c, r_a)]:
        db.add(
            CloudResourceRelationship(
                cloud_account_id=intel_account.id,
                workspace_id=intel_account.workspace_id,
                source_resource_id=src.id,
                target_resource_id=tgt.id,
                relationship_type=RelationshipType.BELONGS_TO_VPC.value,
            )
        )

    for idx in range(60):
        ec2 = _create_resource_row(db, intel_account, ResourceType.EC2_INSTANCE.value, f"i-scale-{idx:03d}")
        db.add(
            CloudResourceRelationship(
                cloud_account_id=intel_account.id,
                workspace_id=intel_account.workspace_id,
                source_resource_id=ec2.id,
                target_resource_id=r_b.id,
                relationship_type=RelationshipType.IN_SUBNET.value,
            )
        )
    db.commit()

    graph = load_account_graph(db, intel_account.id, intel_account.workspace_id)
    # Cycle terminates cleanly even with clamped high depth
    topo = TopologyAnalyzer.analyze_resource_topology(graph, r_a.id, depth=10, direction="all")
    assert topo.max_depth == 5  # clamped to MAX_TRAVERSAL_DEPTH
    assert topo.total_connected_resources == 62  # r_b, r_c + 60 ec2 instances, never duplicating root


# ==============================================================================
# 2. ORPHAN RESOURCE ANALYSIS TESTS
# ==============================================================================

def test_orphan_analysis_classifications_distinction(db, intel_account):
    """
    Distinguish:
    - missing_relationship (complete VPC discovery, target missing)
    - dangling_reference (target soft-deleted)
    - incomplete_discovery (VPC discovery never ran)
    - unsupported_relationship (RDS db_subnet_group)
    - standalone (S3 bucket / VPC)
    """
    # Part A: Incomplete discovery before any VPC sync exists
    ec2_unready = _create_resource_row(
        db,
        intel_account,
        ResourceType.EC2_INSTANCE.value,
        "i-before-vpc-sync",
        status="running",
        metadata={"subnet_id": "subnet-later", "vpc_id": "vpc-later"},
    )
    db.commit()

    graph_incomplete = load_account_graph(db, intel_account.id, intel_account.workspace_id)
    orphan_incomplete = OrphanAnalyzer.analyze(graph_incomplete)
    assert orphan_incomplete.incomplete_discovery_count >= 1
    assert any(
        f.resource.id == ec2_unready.id and f.classification == "incomplete_discovery"
        for f in orphan_incomplete.findings
    )

    # Part B: Now mark VPC/Subnet discovery complete and seed dangling, missing, unsupported, standalone
    _mark_sync_completed(db, intel_account, sync_type="vpc")

    _create_resource_row(
        db, intel_account, ResourceType.VPC.value, "vpc-deleted", is_deleted=True
    )
    subnet_dangling = _create_resource_row(
        db,
        intel_account,
        ResourceType.SUBNET.value,
        "subnet-dangling",
        metadata={"vpc_id": "vpc-deleted"},
    )
    ec2_missing = _create_resource_row(
        db,
        intel_account,
        ResourceType.EC2_INSTANCE.value,
        "i-missing-subnet",
        status="running",
        metadata={"subnet_id": "subnet-nonexistent", "vpc_id": "vpc-nonexistent"},
    )
    sg_no_vpc = _create_resource_row(
        db,
        intel_account,
        ResourceType.SECURITY_GROUP.value,
        "sg-no-vpc",
        metadata={"group_id": "sg-no-vpc", "vpc_id": "vpc-nonexistent"},
    )
    rds_unsupported = _create_resource_row(
        db,
        intel_account,
        ResourceType.RDS_INSTANCE.value,
        "rds-subnet-grp",
        status="available",
        metadata={
            "vpc_id": "vpc-active",
            "db_subnet_group": {"name": "my-db-subgrp", "vpc_id": "vpc-active"},
            "security_group_ids": [],
        },
    )
    vpc_active = _create_resource_row(
        db, intel_account, ResourceType.VPC.value, "vpc-active", status="available"
    )
    s3_standalone = _create_resource_row(
        db, intel_account, ResourceType.S3_BUCKET.value, "my-standalone-bucket", status="active"
    )
    # Link RDS -> vpc-active so RDS isn't flagged missing VPC
    db.add(
        CloudResourceRelationship(
            cloud_account_id=intel_account.id,
            workspace_id=intel_account.workspace_id,
            source_resource_id=rds_unsupported.id,
            target_resource_id=vpc_active.id,
            relationship_type=RelationshipType.BELONGS_TO_VPC.value,
        )
    )
    db.commit()

    graph = load_account_graph(db, intel_account.id, intel_account.workspace_id)
    report = OrphanAnalyzer.analyze(graph)

    assert report.dangling_reference_count >= 1
    assert any(
        f.resource.id == subnet_dangling.id
        and f.classification == "dangling_reference"
        and f.evidence.get("referenced_target_id") == "vpc-deleted"
        and f.evidence.get("target_status_in_db") == "soft_deleted"
        for f in report.findings
    )
    assert report.missing_relationship_count >= 2
    assert any(
        f.resource.id == ec2_missing.id and f.classification == "missing_relationship"
        for f in report.findings
    )
    assert any(
        f.resource.id == sg_no_vpc.id and f.classification == "missing_relationship"
        for f in report.findings
    )
    assert any(
        f.resource.id == rds_unsupported.id
        and f.classification == "unsupported_relationship"
        and f.severity == "informational"
        for f in report.findings
    )
    assert report.standalone_count == 2  # vpc-active + s3-standalone
    assert any(f.resource.id == s3_standalone.id and f.classification == "standalone" for f in report.findings)


# ==============================================================================
# 3. CONNECTIVITY DIAGNOSTICS TESTS
# ==============================================================================

def test_connectivity_diagnostics_valid_inconsistent_and_disclaimer(db, intel_account):
    """Verify association checks, EC2-Subnet-VPC mismatch detection, missing associations, and disclaimer."""
    _mark_sync_completed(db, intel_account, sync_type="full")

    vpc_a = _create_resource_row(db, intel_account, ResourceType.VPC.value, "vpc-a")
    vpc_b = _create_resource_row(db, intel_account, ResourceType.VPC.value, "vpc-b")
    subnet_in_b = _create_resource_row(
        db, intel_account, ResourceType.SUBNET.value, "subnet-in-b", metadata={"vpc_id": "vpc-b"}
    )
    # EC2 claims vpc-a and subnet-in-b (whose VPC is vpc-b) -> inconsistent!
    ec2_mismatch = _create_resource_row(
        db,
        intel_account,
        ResourceType.EC2_INSTANCE.value,
        "i-mismatch",
        status="running",
        metadata={"vpc_id": "vpc-a", "subnet_id": "subnet-in-b", "security_group_ids": ["sg-missing"]},
    )
    db.add_all([
        CloudResourceRelationship(
            cloud_account_id=intel_account.id,
            workspace_id=intel_account.workspace_id,
            source_resource_id=subnet_in_b.id,
            target_resource_id=vpc_b.id,
            relationship_type=RelationshipType.BELONGS_TO_VPC.value,
        ),
        CloudResourceRelationship(
            cloud_account_id=intel_account.id,
            workspace_id=intel_account.workspace_id,
            source_resource_id=ec2_mismatch.id,
            target_resource_id=vpc_a.id,
            relationship_type=RelationshipType.BELONGS_TO_VPC.value,
        ),
        CloudResourceRelationship(
            cloud_account_id=intel_account.id,
            workspace_id=intel_account.workspace_id,
            source_resource_id=ec2_mismatch.id,
            target_resource_id=subnet_in_b.id,
            relationship_type=RelationshipType.IN_SUBNET.value,
        ),
    ])
    db.commit()

    graph = load_account_graph(db, intel_account.id, intel_account.workspace_id)
    report = ConnectivityAnalyzer.analyze(graph)

    assert "do not verify live packet-level reachability" in report.disclaimer
    assert report.healthy_associations >= 2  # Subnet->VPC and EC2->Subnet edge exist
    assert report.inconsistent_associations == 1
    assert report.missing_associations >= 1  # SG sg-missing missing

    inconsistent = next(c for c in report.checks if c.status == "inconsistent")
    assert inconsistent.severity == InsightSeverity.MEDIUM.value
    assert inconsistent.evidence["ec2_vpc_id"] == "vpc-a"
    assert inconsistent.evidence["subnet_vpc_id"] == "vpc-b"


# ==============================================================================
# 4. SECURITY GROUP EXPOSURE ANALYSIS TESTS
# ==============================================================================

def test_security_group_exposure_rules_and_associated_resources(db, intel_account, mock_sts):
    """
    Test:
    - 0.0.0.0/0 all traffic (-1) + ::/0 -> critical (attached)
    - ::/0 IPv6 unrestricted + RDP (3389) -> critical (attached)
    - Broad port span (>=100) from 0.0.0.0/0 -> high (attached)
    - Restricted internal CIDR (10.10.0.0/16) -> 0 exposure findings
    - Missing ingress_rules with ingress_rule_count > 0 -> informational missing_rule_data
    - Associated EC2 workloads populated
    """
    rules_critical_ipv6_mgmt = [
        {
            "ip_protocol": "-1",
            "from_port": None,
            "to_port": None,
            "cidr_ipv4": ["0.0.0.0/0"],
            "cidr_ipv6": ["::/0"],
            "referenced_group_ids": [],
            "prefix_list_ids": [],
        },
        {
            "ip_protocol": "tcp",
            "from_port": 3389,
            "to_port": 3389,
            "cidr_ipv4": [],
            "cidr_ipv6": ["::/0"],
            "referenced_group_ids": [],
            "prefix_list_ids": [],
        },
        {
            "ip_protocol": "tcp",
            "from_port": 8000,
            "to_port": 8500,
            "cidr_ipv4": ["0.0.0.0/0"],
            "cidr_ipv6": [],
            "referenced_group_ids": [],
            "prefix_list_ids": [],
        },
    ]
    sg_missing_meta = {
        "provider": "aws",
        "resource_type": ResourceType.SECURITY_GROUP.value,
        "provider_resource_id": "sg-legacy-nometa",
        "name": "sg-legacy-nometa",
        "region": "us-east-1",
        "status": "active",
        "tags": {},
        "metadata": {
            "group_id": "sg-legacy-nometa",
            "vpc_id": "vpc-100",
            "ingress_rule_count": 2,
            "egress_rule_count": 1,
            # ingress_rules intentionally omitted to simulate legacy snapshot
        },
    }
    sg_restricted = _sg_item(
        "sg-private-only",
        vpc_id="vpc-100",
        ingress_rules=[
            {
                "ip_protocol": "tcp",
                "from_port": 22,
                "to_port": 22,
                "cidr_ipv4": ["10.10.0.0/16"],
                "cidr_ipv6": [],
                "referenced_group_ids": [],
                "prefix_list_ids": [],
            }
        ],
    )
    vpc_bundle = _seed_sg_only_vpc_bundle(
        [
            _sg_item("sg-exposed", vpc_id="vpc-100", ingress_rules=rules_critical_ipv6_mgmt),
            sg_missing_meta,
            sg_restricted,
        ]
    )

    engine = ResourceSyncEngine(db)
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=[make_ec2_item("i-exposed-ec2", sg_ids=("sg-exposed",))]), \
         patch("app.services.resource_sync.S3Discovery.discover", return_value=[]), \
         patch("app.services.resource_sync.VPCDiscovery.discover", return_value=vpc_bundle), \
         patch("app.services.resource_sync.RDSDiscovery.discover", return_value=[]):
        engine.sync_account(intel_account.id, intel_account.workspace_id, sync_type=SyncType.FULL)

    graph = load_account_graph(db, intel_account.id, intel_account.workspace_id)
    exposure = ExposureAnalyzer.analyze(graph)

    assert "does not confirm network reachability" in exposure.disclaimer
    assert exposure.total_security_groups_evaluated == 3

    sg_ids_with_findings = {f.security_group.provider_resource_id for f in exposure.findings}
    assert "sg-exposed" in sg_ids_with_findings
    assert "sg-legacy-nometa" in sg_ids_with_findings
    assert "sg-private-only" not in sg_ids_with_findings  # Restricted CIDR produces zero findings

    finding_types = {f.finding_type for f in exposure.findings if f.security_group.provider_resource_id == "sg-exposed"}
    assert "unrestricted_all_traffic" in finding_types
    assert "exposed_management_port" in finding_types
    assert "broad_public_port_range" in finding_types

    all_traffic_finding = next(f for f in exposure.findings if f.finding_type == "unrestricted_all_traffic")
    assert all_traffic_finding.severity == InsightSeverity.CRITICAL.value
    assert "::/0" in all_traffic_finding.rule_evidence["public_cidrs"]
    assert all_traffic_finding.rule_evidence["has_ipv6_unrestricted"] is True
    assert any(r.provider_resource_id == "i-exposed-ec2" for r in all_traffic_finding.associated_resources)

    missing_finding = next(f for f in exposure.findings if f.finding_type == "missing_rule_data")
    assert missing_finding.severity == InsightSeverity.INFORMATIONAL.value


# ==============================================================================
# 5. BLAST-RADIUS ANALYSIS TESTS
# ==============================================================================

def test_blast_radius_depth_filter_cycles_and_isolation(
    db, intel_account, second_intel_account, mock_sts
):
    """Verify direct vs indirect blast radius, depth capping, relationship filtering, and account isolation."""
    _seed_full_topology_inventory(db, intel_account, mock_sts)
    # Seed an unrelated VPC in second_intel_account to verify strict isolation
    _create_resource_row(db, second_intel_account, ResourceType.VPC.value, "vpc-other-acct")
    db.commit()

    graph = load_account_graph(db, intel_account.id, intel_account.workspace_id)
    sg_web = next(r for r in graph.resources if r.provider_resource_id == "sg-web")

    # Depth 1 from sg-web: i-app-01 (incoming uses_security_group), vpc-100 (outgoing belongs_to_vpc)
    br_d1 = BlastRadiusAnalyzer.analyze(graph, sg_web.id, max_depth=1)
    assert "structural infrastructure dependency proximity" in br_d1.disclaimer
    assert "rather than proven operational outage scope" in br_d1.disclaimer
    assert br_d1.direct_impact_count == 2
    assert br_d1.indirect_impact_count == 0
    assert {n.resource.provider_resource_id for n in br_d1.affected_resources} == {"i-app-01", "vpc-100"}

    # Depth 2 from sg-web: picks up subnet-100, sg-db, rds-main via vpc-100; ignores intel-bucket & second_intel_account
    br_d2 = BlastRadiusAnalyzer.analyze(graph, sg_web.id, max_depth=2)
    assert br_d2.direct_impact_count == 2
    assert br_d2.indirect_impact_count == 3
    all_affected_pids = {n.resource.provider_resource_id for n in br_d2.affected_resources}
    assert "rds-main" in all_affected_pids
    assert "vpc-other-acct" not in all_affected_pids

    # Filter by relationship_type="uses_security_group" -> only i-app-01
    br_filtered = BlastRadiusAnalyzer.analyze(
        graph, sg_web.id, max_depth=3, relationship_type=RelationshipType.USES_SECURITY_GROUP.value
    )
    assert br_filtered.total_potentially_affected == 1
    assert br_filtered.affected_resources[0].resource.provider_resource_id == "i-app-01"


# ==============================================================================
# 6. INSIGHT RULE ENGINE, PERSISTENCE, DEDUPLICATION & SYNC INTEGRATION
# ==============================================================================

def test_insight_lifecycle_dedup_resolution_and_partial_failure_preservation(
    db, intel_account, mock_sts
):
    """
    Verify:
    - Sync automatically persists deduplicated CloudInfrastructureInsight records
    - Repeated sync updates existing insights without duplicate rows (uq_account_insight_key)
    - Partial sync failure on VPC preserves prior SG exposure insights instead of falsely resolving them
    - Successful remediation sync resolves the SG exposure insight with resolved_at timestamp
    """
    # 1. Initial Full Sync with exposed SSH SG attached to EC2
    job1 = _seed_full_topology_inventory(db, intel_account, mock_sts)
    assert job1.status == SyncStatus.COMPLETED.value

    active_insights = db.query(CloudInfrastructureInsight).filter(
        CloudInfrastructureInsight.cloud_account_id == intel_account.id,
        CloudInfrastructureInsight.status == InsightStatus.ACTIVE.value,
    ).all()
    assert len(active_insights) >= 1
    sg_insight = next(i for i in active_insights if i.category == InsightCategory.EXPOSURE.value)
    assert sg_insight.severity == InsightSeverity.CRITICAL.value
    assert "22" in str(sg_insight.evidence)
    first_detected = sg_insight.first_detected_at

    # 2. Repeated Full Sync with same infrastructure -> idempotent, count unchanged, DB unique constraint honored
    count_before = db.query(CloudInfrastructureInsight).filter(
        CloudInfrastructureInsight.cloud_account_id == intel_account.id
    ).count()
    _seed_full_topology_inventory(db, intel_account, mock_sts)
    count_after = db.query(CloudInfrastructureInsight).filter(
        CloudInfrastructureInsight.cloud_account_id == intel_account.id
    ).count()
    assert count_after == count_before
    db.refresh(sg_insight)
    assert sg_insight.first_detected_at == first_detected
    assert sg_insight.status == InsightStatus.ACTIVE.value

    # Verify DB-level unique constraint blocks duplicate insight_key
    dup = CloudInfrastructureInsight(
        cloud_account_id=intel_account.id,
        workspace_id=intel_account.workspace_id,
        resource_id=sg_insight.resource_id,
        insight_key=sg_insight.insight_key,
        category=sg_insight.category,
        severity=sg_insight.severity,
        status=InsightStatus.ACTIVE.value,
        title="Duplicate",
        description="Duplicate",
        evidence={},
        recommendation="None",
    )
    db.add(dup)
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()

    # 3. Partial Failure on VPC scope -> prior SG exposure insight stays ACTIVE
    engine = ResourceSyncEngine(db)
    with patch("app.services.resource_sync.EC2Discovery.discover", return_value=[make_ec2_item("i-app-01", sg_ids=("sg-web",))]), \
         patch("app.services.resource_sync.S3Discovery.discover", return_value=[make_s3_item("intel-bucket")]), \
         patch("app.services.resource_sync.VPCDiscovery.discover", side_effect=RuntimeError("VPC throttled")), \
         patch("app.services.resource_sync.RDSDiscovery.discover", return_value=[make_rds_item("rds-main", sg_ids=("sg-db",))]):
        partial_job = engine.sync_account(intel_account.id, intel_account.workspace_id, sync_type=SyncType.FULL)
    assert partial_job.status == SyncStatus.PARTIAL_FAILURE.value

    refreshed_partial = db.get(CloudInfrastructureInsight, sg_insight.id)
    assert refreshed_partial.status == InsightStatus.ACTIVE.value
    assert refreshed_partial.resolved_at is None

    # 4. Remediate sg-web to restricted CIDR 10.0.0.0/8 and re-sync -> insight auto-resolves
    remediated_rules = [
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
    _seed_full_topology_inventory(db, intel_account, mock_sts, sg_rules=remediated_rules)
    refreshed_resolved = db.get(CloudInfrastructureInsight, sg_insight.id)
    assert refreshed_resolved.status == InsightStatus.RESOLVED.value
    assert refreshed_resolved.resolved_at is not None


def test_insight_sync_rolls_back_on_lease_loss(db, intel_account):
    """Verify stale worker lease loss during InfrastructureAnalyzer execution rolls back resources, relationships, and insights."""
    engine = ResourceSyncEngine(db)
    job = engine.create_sync_job(intel_account.id, intel_account.workspace_id, sync_type=SyncType.VPC)
    claimed = db.query(CloudSyncJob).filter(CloudSyncJob.id == job.id).first()
    claimed.status = SyncStatus.RUNNING.value
    claimed.worker_id = "worker-stale-3c2"
    claimed.lease_token = str(uuid.uuid4())
    db.commit()

    fenced_engine = ResourceSyncEngine(db, worker_id="worker-stale-3c2", lease_token=claimed.lease_token)
    sg_bad = _sg_item("sg-lease", ingress_rules=[{"ip_protocol": "-1", "cidr_ipv4": ["0.0.0.0/0"]}])
    vpc_bundle = _seed_sg_only_vpc_bundle([sg_bad])
    scopes = [
        DiscoveryScopeResult("vpc", ResourceType.VPC.value, "us-east-1", True, [vpc_bundle[0]]),
        DiscoveryScopeResult("vpc", ResourceType.SUBNET.value, "us-east-1", True, [vpc_bundle[1]]),
        DiscoveryScopeResult("vpc", ResourceType.SECURITY_GROUP.value, "us-east-1", True, [sg_bad]),
    ]

    original_verify = fenced_engine._verify_lease_ownership
    call_idx = 0

    def _fail_at_intelligence(target_job_id, lock_row=False):
        nonlocal call_idx
        call_idx += 1
        # Entry lock + 3x(upsert+reconcile)=7 checks -> fail inside InfrastructureAnalyzer before job update
        if call_idx >= 9:
            fenced_engine.db.rollback()
            raise LeaseLostError("Lease stolen right before intelligence persistence")
        return original_verify(target_job_id, lock_row=lock_row)

    with patch.object(fenced_engine, "_verify_lease_ownership", side_effect=_fail_at_intelligence):
        with pytest.raises(LeaseLostError):
            fenced_engine._finalize_sync(job, intel_account, scopes)

    assert db.query(CloudResource).filter(CloudResource.cloud_account_id == intel_account.id).count() == 0
    assert db.query(CloudInfrastructureInsight).filter(
        CloudInfrastructureInsight.cloud_account_id == intel_account.id
    ).count() == 0


# ==============================================================================
# 7. API ENDPOINTS, RBAC, TENANT ISOLATION, SECURITY & REDIS CACHING
# ==============================================================================

def test_intelligence_apis_rbac_filtering_and_secret_masking(
    client, db, test_user, other_user, intel_account, mock_sts
):
    """Exercise all Phase 3C.2 HTTP endpoints, RBAC permissions, pagination/filtering, and secret masking."""
    _seed_full_topology_inventory(db, intel_account, mock_sts)

    sg_res = db.query(CloudResource).filter(
        CloudResource.cloud_account_id == intel_account.id,
        CloudResource.provider_resource_id == "sg-web",
    ).first()
    insight = db.query(CloudInfrastructureInsight).filter(
        CloudInfrastructureInsight.cloud_account_id == intel_account.id,
        CloudInfrastructureInsight.status == InsightStatus.ACTIVE.value,
    ).first()
    assert insight is not None

    # 1. Unauthenticated -> 401
    assert client.get(f"/api/v1/cloud/accounts/{intel_account.id}/exposure").status_code == 401

    # 2. Non-member -> 403 across endpoints
    for url in (
        f"/api/v1/cloud/intelligence/insights?workspace_id={intel_account.workspace_id}",
        f"/api/v1/cloud/intelligence/insights/{insight.id}",
        f"/api/v1/cloud/accounts/{intel_account.id}/insights",
        f"/api/v1/cloud/resources/{sg_res.id}/insights",
        f"/api/v1/cloud/intelligence/topology?workspace_id={intel_account.workspace_id}",
        f"/api/v1/cloud/accounts/{intel_account.id}/topology",
        f"/api/v1/cloud/resources/{sg_res.id}/topology",
        f"/api/v1/cloud/accounts/{intel_account.id}/orphans",
        f"/api/v1/cloud/accounts/{intel_account.id}/connectivity",
        f"/api/v1/cloud/accounts/{intel_account.id}/exposure",
        f"/api/v1/cloud/resources/{sg_res.id}/blast-radius",
    ):
        assert client.get(url, headers=other_user["headers"]).status_code == 403
    assert client.post(
        f"/api/v1/cloud/accounts/{intel_account.id}/intelligence/analyze",
        headers=other_user["headers"],
    ).status_code == 403

    # 3. Grant developer role -> GET succeeds (200), POST manual analyze blocked (403)
    db.execute(
        text("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (:ws, :uid, 'developer')"),
        {"ws": intel_account.workspace_id, "uid": other_user["id"]},
    )
    db.commit()

    assert client.post(
        f"/api/v1/cloud/accounts/{intel_account.id}/intelligence/analyze",
        headers=other_user["headers"],
    ).status_code == 403

    read_urls = [
        f"/api/v1/cloud/intelligence/insights?workspace_id={intel_account.workspace_id}&severity=critical&category=exposure&page=1&limit=10",
        f"/api/v1/cloud/intelligence/insights/{insight.id}",
        f"/api/v1/cloud/accounts/{intel_account.id}/insights?status=active",
        f"/api/v1/cloud/resources/{sg_res.id}/insights",
        f"/api/v1/cloud/intelligence/topology?workspace_id={intel_account.workspace_id}",
        f"/api/v1/cloud/accounts/{intel_account.id}/topology",
        f"/api/v1/cloud/resources/{sg_res.id}/topology?depth=2&direction=all",
        f"/api/v1/cloud/accounts/{intel_account.id}/orphans",
        f"/api/v1/cloud/accounts/{intel_account.id}/connectivity",
        f"/api/v1/cloud/accounts/{intel_account.id}/exposure",
        f"/api/v1/cloud/resources/{sg_res.id}/blast-radius?max_depth=3",
    ]
    for url in read_urls:
        resp = client.get(url, headers=other_user["headers"])
        assert resp.status_code == 200, f"Unexpected {resp.status_code} for {url}: {resp.text}"
        body = resp.text
        assert "super-secret-external-id-3c2" not in body
        assert "role_arn" not in body
        assert "external_id" not in body

    # 4. Owner can trigger POST analyze -> 200
    run_resp = client.post(
        f"/api/v1/cloud/accounts/{intel_account.id}/intelligence/analyze",
        headers=test_user["headers"],
    )
    assert run_resp.status_code == 200
    assert run_resp.json()["total_active_insights"] >= 1

    # 5. Depth validation (>5 -> 422), invalid severity -> 422, missing insight -> 404
    assert client.get(
        f"/api/v1/cloud/resources/{sg_res.id}/topology?depth=9",
        headers=test_user["headers"],
    ).status_code == 422
    assert client.get(
        f"/api/v1/cloud/resources/{sg_res.id}/blast-radius?max_depth=12",
        headers=test_user["headers"],
    ).status_code == 422
    assert client.get(
        f"/api/v1/cloud/accounts/{intel_account.id}/insights?severity=invalid",
        headers=test_user["headers"],
    ).status_code == 422
    assert client.get(
        f"/api/v1/cloud/intelligence/insights/{uuid.uuid4()}",
        headers=test_user["headers"],
    ).status_code == 404

    # 6. Cross-workspace account probing prevented (404)
    ws_b = uuid.uuid4()
    db.execute(
        text("INSERT INTO workspaces (id, owner_id, name, environment, is_active) VALUES (:id, :uid, 'ProbeWS', 'dev', TRUE)"),
        {"id": ws_b, "uid": other_user["id"]},
    )
    db.execute(
        text("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (:ws, :uid, 'owner')"),
        {"ws": ws_b, "uid": other_user["id"]},
    )
    db.commit()
    assert client.get(
        f"/api/v1/cloud/intelligence/insights?workspace_id={ws_b}&cloud_account_id={intel_account.id}",
        headers=other_user["headers"],
    ).status_code == 404


def test_intelligence_redis_caching_invalidation_and_offline_fallback(
    client, db, test_user, intel_account, mock_sts, fake_redis
):
    """Verify Redis hit/miss, bypass_cache, generation invalidation on analyze/sync, and Redis-offline fallback."""
    _seed_full_topology_inventory(db, intel_account, mock_sts)

    url = f"/api/v1/cloud/accounts/{intel_account.id}/exposure"

    # 1. Cache miss populates FakeRedis
    initial_keys = set(fake_redis.data.keys())
    r1 = client.get(url, headers=test_user["headers"])
    assert r1.status_code == 200
    assert r1.json()["total_findings"] >= 1
    assert len(set(fake_redis.data.keys()) - initial_keys) >= 1

    # 2. Mutate SG directly in DB without invalidation -> cached value still returned on hit
    db.execute(
        text("UPDATE cloud_resources SET metadata = '{}'::jsonb WHERE cloud_account_id = :aid AND resource_type = 'security_group'"),
        {"aid": intel_account.id},
    )
    db.commit()
    r_hit = client.get(url, headers=test_user["headers"])
    assert r_hit.status_code == 200
    assert r_hit.json()["total_findings"] >= 1

    # 3. bypass_cache=true reads live PostgreSQL (0 findings now)
    r_bypass = client.get(f"{url}?bypass_cache=true", headers=test_user["headers"])
    assert r_bypass.status_code == 200
    assert r_bypass.json()["total_findings"] == 0

    # 4. Trigger analyze bumps generation so normal GET sees fresh PG state
    assert client.post(
        f"/api/v1/cloud/accounts/{intel_account.id}/intelligence/analyze",
        headers=test_user["headers"],
    ).status_code == 200
    r_fresh = client.get(url, headers=test_user["headers"])
    assert r_fresh.status_code == 200
    assert r_fresh.json()["total_findings"] == 0

    # 5. Redis unavailable -> seamless PostgreSQL fallback
    cache_manager._client = None
    cache_manager._is_connected = False
    r_offline = client.get(
        f"/api/v1/cloud/accounts/{intel_account.id}/topology",
        headers=test_user["headers"],
    )
    assert r_offline.status_code == 200
    assert r_offline.json()["total_active_resources"] == 7
