"""
CloudPilot — Shared Graph Loader & Helpers for Infrastructure Intelligence (Phase 3C.2).

Provides efficient, O(V + E) bulk loading of active account resources, relationships,
soft-deleted provider IDs, and completed sync service history without N+1 queries.
"""

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from app.models.cloud_resource import (
    CloudResource,
    CloudResourceRelationship,
    CloudSyncJob,
    SyncStatus,
)
from app.schemas.cloud_resource import ConnectedResourceNodeSchema

MAX_TRAVERSAL_DEPTH = 5
DEFAULT_TOPOLOGY_DEPTH = 2
DEFAULT_BLAST_RADIUS_DEPTH = 3


def get_resource_metadata(res: CloudResource) -> Dict[str, Any]:
    """Safely extracts service-specific metadata dictionary from a CloudResource ORM row."""
    meta = getattr(res, "resource_metadata", None)
    if meta is None:
        meta = getattr(res, "metadata_", {})
    return meta if isinstance(meta, dict) else {}


def to_node_schema(res: CloudResource) -> ConnectedResourceNodeSchema:
    """Converts a CloudResource ORM row into a sanitized ConnectedResourceNodeSchema."""
    return ConnectedResourceNodeSchema.model_validate(res)


@dataclass
class AccountGraphData:
    """In-memory scoped infrastructure graph for a single cloud account and workspace."""

    cloud_account_id: uuid.UUID
    workspace_id: uuid.UUID
    resources: List[CloudResource] = field(default_factory=list)
    resource_by_id: Dict[uuid.UUID, CloudResource] = field(default_factory=dict)
    deleted_by_type_pid: Dict[Tuple[str, str], CloudResource] = field(default_factory=dict)
    relationships: List[CloudResourceRelationship] = field(default_factory=list)
    outgoing: Dict[uuid.UUID, List[CloudResourceRelationship]] = field(default_factory=lambda: defaultdict(list))
    incoming: Dict[uuid.UUID, List[CloudResourceRelationship]] = field(default_factory=lambda: defaultdict(list))
    discovered_types: Set[str] = field(default_factory=set)
    completed_sync_services: Set[str] = field(default_factory=set)

    def has_vpc_discovery_context(self) -> bool:
        """
        Returns True if VPC/Subnet/SG discovery has occurred or any VPC/Subnet/SG
        resources exist in this account, allowing accurate distinction between missing
        relationships and incomplete discovery.
        """
        if "full" in self.completed_sync_services or "vpc" in self.completed_sync_services:
            return True
        return bool({"vpc", "subnet", "security_group"} & self.discovered_types)

    def has_workload_discovery_context(self) -> bool:
        """Returns True if EC2 or RDS discovery has occurred or any compute/DB resources exist."""
        if "full" in self.completed_sync_services or "ec2" in self.completed_sync_services or "rds" in self.completed_sync_services:
            return True
        return bool({"ec2_instance", "rds_instance"} & self.discovered_types)


def load_account_graph(
    db: Session,
    cloud_account_id: uuid.UUID,
    workspace_id: uuid.UUID,
    extra_completed_sync_types: Optional[Set[str]] = None,
) -> AccountGraphData:
    """
    Bulk loads active resources, soft-deleted resource references, active relationships,
    and completed sync job types for a single authorized (cloud_account_id, workspace_id).
    Zero N+1 queries.
    """
    graph = AccountGraphData(
        cloud_account_id=cloud_account_id,
        workspace_id=workspace_id,
    )

    all_resources: List[CloudResource] = (
        db.query(CloudResource)
        .filter(
            CloudResource.cloud_account_id == cloud_account_id,
            CloudResource.workspace_id == workspace_id,
        )
        .all()
    )

    for res in all_resources:
        graph.discovered_types.add(res.resource_type)
        if res.is_deleted:
            graph.deleted_by_type_pid[(res.resource_type, res.provider_resource_id)] = res
        else:
            graph.resources.append(res)
            graph.resource_by_id[res.id] = res

    raw_rels: List[CloudResourceRelationship] = (
        db.query(CloudResourceRelationship)
        .filter(
            CloudResourceRelationship.cloud_account_id == cloud_account_id,
            CloudResourceRelationship.workspace_id == workspace_id,
        )
        .all()
    )

    for rel in raw_rels:
        # Only expose edges connecting two active resources
        if rel.source_resource_id in graph.resource_by_id and rel.target_resource_id in graph.resource_by_id:
            graph.relationships.append(rel)
            graph.outgoing[rel.source_resource_id].append(rel)
            graph.incoming[rel.target_resource_id].append(rel)

    completed_sync_rows = (
        db.query(CloudSyncJob.sync_type)
        .filter(
            CloudSyncJob.cloud_account_id == cloud_account_id,
            CloudSyncJob.workspace_id == workspace_id,
            CloudSyncJob.status.in_([SyncStatus.COMPLETED.value, SyncStatus.PARTIAL_FAILURE.value]),
        )
        .distinct()
        .all()
    )
    graph.completed_sync_services = {row[0] for row in completed_sync_rows if row[0]}
    if extra_completed_sync_types:
        graph.completed_sync_services |= extra_completed_sync_types

    return graph
