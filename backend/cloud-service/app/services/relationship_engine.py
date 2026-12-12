"""
CloudPilot — Resource Relationship Extraction & Synchronization Engine (Phase 3C.1).

Responsibilities:
1. Extracts deterministic infrastructure relationships strictly from actual discovered
   AWS CloudResource metadata fields without fabricating unsupported links.
2. Synchronizes directed CloudResourceRelationship records inside the exact same
   transactional boundary and lease-fencing guard as resource upserts & reconciliation.
3. Enforces partial-failure safety: failed discovery scopes never delete valid
   relationships belonging to untouched resources or regions.
4. Cleans up relationships attached to soft-deleted resources and restores them
   when resources reappear in subsequent successful syncs.
"""

import uuid
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.cloud_account import CloudAccount
from app.models.cloud_resource import (
    CloudResource,
    CloudResourceRelationship,
    RelationshipType,
    ResourceType,
)

logger = get_logger("cloudpilot.relationship_engine")


# Candidate relationships explicitly unsupported by current Phase 3B.3 discovery output
UNSUPPORTED_RELATIONSHIP_SPECS: Dict[str, str] = {
    "route_table->vpc": (
        "VPCDiscovery fetches describe_route_tables IDs into vpc.metadata['route_tables'], "
        "but route tables are not normalized or persisted as CloudResource records."
    ),
    "route_table->subnet": (
        "Route tables are not persisted as CloudResource records and subnet associations "
        "are not extracted in VPCDiscovery."
    ),
    "internet_gateway->vpc": (
        "VPCDiscovery fetches describe_internet_gateways IDs into vpc.metadata['internet_gateways'], "
        "but internet gateways are not normalized or persisted as CloudResource records."
    ),
    "rds_instance->db_subnet_group": (
        "ResourceType has no DB_SUBNET_GROUP type and RDSDiscovery does not normalize "
        "DB subnet groups as standalone CloudResource records."
    ),
    "db_subnet_group->subnet": (
        "DB subnet groups are not persisted as CloudResource records and normalize_rds_instance "
        "does not extract DBSubnetGroup.Subnets[].SubnetIdentifier."
    ),
}


class RelationshipExtractor:
    """
    Pure, stateless extractor deriving directed (target_resource_type, target_provider_id, relationship_type)
    tuples strictly from persisted CloudResource.metadata dictionaries.
    """

    @staticmethod
    def extract_target_refs(
        resource_type: str,
        metadata: Optional[Dict[str, Any]],
    ) -> List[Tuple[str, str, str]]:
        """
        Extracts deduplicated (target_resource_type, target_provider_resource_id, relationship_type)
        tuples backed by discovered AWS metadata for the given resource_type.
        """
        if not metadata or not isinstance(metadata, dict):
            return []

        raw_refs: List[Tuple[str, str, str]] = []

        if resource_type == ResourceType.EC2_INSTANCE.value:
            subnet_id = metadata.get("subnet_id")
            if isinstance(subnet_id, str) and subnet_id.strip():
                raw_refs.append((
                    ResourceType.SUBNET.value,
                    subnet_id.strip(),
                    RelationshipType.IN_SUBNET.value,
                ))

            vpc_id = metadata.get("vpc_id")
            if isinstance(vpc_id, str) and vpc_id.strip():
                raw_refs.append((
                    ResourceType.VPC.value,
                    vpc_id.strip(),
                    RelationshipType.BELONGS_TO_VPC.value,
                ))

            sgs = metadata.get("security_groups") or []
            if isinstance(sgs, list):
                for sg in sgs:
                    sg_id = sg.get("group_id") if isinstance(sg, dict) else (sg if isinstance(sg, str) else None)
                    if isinstance(sg_id, str) and sg_id.strip():
                        raw_refs.append((
                            ResourceType.SECURITY_GROUP.value,
                            sg_id.strip(),
                            RelationshipType.USES_SECURITY_GROUP.value,
                        ))

        elif resource_type in (ResourceType.SUBNET.value, ResourceType.SECURITY_GROUP.value):
            vpc_id = metadata.get("vpc_id")
            if isinstance(vpc_id, str) and vpc_id.strip():
                raw_refs.append((
                    ResourceType.VPC.value,
                    vpc_id.strip(),
                    RelationshipType.BELONGS_TO_VPC.value,
                ))

        elif resource_type == ResourceType.RDS_INSTANCE.value:
            subnet_group = metadata.get("db_subnet_group")
            if isinstance(subnet_group, dict):
                vpc_id = subnet_group.get("vpc_id")
                if isinstance(vpc_id, str) and vpc_id.strip():
                    raw_refs.append((
                        ResourceType.VPC.value,
                        vpc_id.strip(),
                        RelationshipType.BELONGS_TO_VPC.value,
                    ))

            vpc_sgs = metadata.get("vpc_security_groups") or []
            if isinstance(vpc_sgs, list):
                for sg in vpc_sgs:
                    sg_id = sg.get("group_id") if isinstance(sg, dict) else (sg if isinstance(sg, str) else None)
                    if isinstance(sg_id, str) and sg_id.strip():
                        raw_refs.append((
                            ResourceType.SECURITY_GROUP.value,
                            sg_id.strip(),
                            RelationshipType.USES_SECURITY_GROUP.value,
                        ))

        # S3 buckets and unsupported types yield zero fabricated relationships
        # Deduplicate while preserving deterministic order
        seen: Set[Tuple[str, str, str]] = set()
        deduped: List[Tuple[str, str, str]] = []
        for ref in raw_refs:
            if ref not in seen:
                seen.add(ref)
                deduped.append(ref)
        return deduped


class RelationshipEngine:
    """
    Reconciles CloudResourceRelationship edges inside an active database transaction.
    Guarantees scoped partial-failure safety, deduplication, and lease-fencing compatibility.
    """

    @staticmethod
    def sync_relationships_for_scopes(
        db: Session,
        account: CloudAccount,
        successful_scopes: Set[Tuple[str, str]],
        timestamp: datetime,
        verify_lease_fn: Optional[Callable[[], None]] = None,
    ) -> Dict[str, int]:
        """
        Synchronizes relationships for a cloud account inside the caller's uncommitted transaction.

        Args:
            db: Active SQLAlchemy session holding the sync persistence transaction.
            account: Target CloudAccount ORM object.
            successful_scopes: Set of (resource_type, region) scopes that succeeded in this run.
            timestamp: Sync timestamp.
            verify_lease_fn: Optional callback invoked before relationship mutations to enforce fencing.

        Returns:
            Dict with keys {"created": int, "deleted": int, "total_active": int}.
        """
        if not successful_scopes:
            return {"created": 0, "deleted": 0, "total_active": 0}

        if verify_lease_fn:
            verify_lease_fn()

        # 1. Remove relationships referencing soft-deleted resources in this account
        deleted_resources_subq = select(CloudResource.id).where(
            CloudResource.cloud_account_id == account.id,
            CloudResource.is_deleted == True,
        )
        dead_deleted = (
            db.query(CloudResourceRelationship)
            .filter(
                CloudResourceRelationship.cloud_account_id == account.id,
                or_(
                    CloudResourceRelationship.source_resource_id.in_(deleted_resources_subq),
                    CloudResourceRelationship.target_resource_id.in_(deleted_resources_subq),
                ),
            )
            .delete(synchronize_session=False)
        )

        # 2. Bulk-load all active resources for this account in a single query
        active_resources: List[CloudResource] = (
            db.query(CloudResource)
            .filter(
                CloudResource.cloud_account_id == account.id,
                CloudResource.is_deleted == False,
            )
            .all()
        )

        # Lookup table: (resource_type, provider_resource_id) -> CloudResource
        resource_lookup: Dict[Tuple[str, str], CloudResource] = {
            (r.resource_type, r.provider_resource_id): r for r in active_resources
        }

        synced_sources: List[CloudResource] = []
        unsynced_sources: List[CloudResource] = []
        for res in active_resources:
            if (res.resource_type, res.region) in successful_scopes:
                synced_sources.append(res)
            else:
                unsynced_sources.append(res)

        def _resolve_edges(sources: Iterable[CloudResource], target_scope_filter: Optional[Set[Tuple[str, str]]] = None) -> Set[Tuple[uuid.UUID, uuid.UUID, str]]:
            edges: Set[Tuple[uuid.UUID, uuid.UUID, str]] = set()
            for src in sources:
                meta = getattr(src, "resource_metadata", None)
                if meta is None:
                    meta = getattr(src, "metadata_", {}) or {}
                refs = RelationshipExtractor.extract_target_refs(src.resource_type, meta)
                for target_type, target_provider_id, rel_type in refs:
                    target = resource_lookup.get((target_type, target_provider_id))
                    if not target:
                        continue
                    if target.id == src.id:
                        continue
                    # Enforce regional consistency where both resources carry specific regions
                    if src.region and target.region and src.region != "global" and target.region != "global":
                        if src.region != target.region:
                            continue
                    # Enforce account & workspace match explicitly
                    if target.cloud_account_id != account.id or target.workspace_id != account.workspace_id:
                        continue
                    if target_scope_filter is not None and (target.resource_type, target.region) not in target_scope_filter:
                        continue
                    edges.add((src.id, target.id, rel_type))
            return edges

        # Full reconciliation set for resources whose scopes succeeded
        desired_synced_edges = _resolve_edges(synced_sources)
        # Additive-only edges from existing active resources toward newly synced targets
        desired_additive_edges = _resolve_edges(unsynced_sources, target_scope_filter=successful_scopes)

        # Load existing relationships for this account once to diff cleanly
        existing_rows = (
            db.query(
                CloudResourceRelationship.id,
                CloudResourceRelationship.source_resource_id,
                CloudResourceRelationship.target_resource_id,
                CloudResourceRelationship.relationship_type,
            )
            .filter(CloudResourceRelationship.cloud_account_id == account.id)
            .all()
        )
        existing_edge_set: Set[Tuple[uuid.UUID, uuid.UUID, str]] = {
            (row[1], row[2], row[3]) for row in existing_rows
        }

        synced_source_ids: Set[uuid.UUID] = {r.id for r in synced_sources}

        # 3. Reconcile obsolete outgoing edges strictly for sources in successful_scopes
        obsolete_rel_ids = [
            row[0]
            for row in existing_rows
            if row[1] in synced_source_ids and (row[1], row[2], row[3]) not in desired_synced_edges
        ]

        if verify_lease_fn:
            verify_lease_fn()

        stale_deleted = 0
        if obsolete_rel_ids:
            stale_deleted = (
                db.query(CloudResourceRelationship)
                .filter(
                    CloudResourceRelationship.cloud_account_id == account.id,
                    CloudResourceRelationship.id.in_(obsolete_rel_ids),
                )
                .delete(synchronize_session=False)
            )

        # 4. Bulk insert missing relationships (deduplicated via ON CONFLICT DO NOTHING)
        all_desired_to_insert = desired_synced_edges | desired_additive_edges
        missing_edges = [
            edge for edge in all_desired_to_insert if edge not in existing_edge_set
        ]

        created_count = len(missing_edges)
        if missing_edges:
            records = [
                {
                    "id": uuid.uuid4(),
                    "cloud_account_id": account.id,
                    "workspace_id": account.workspace_id,
                    "source_resource_id": src_id,
                    "target_resource_id": tgt_id,
                    "relationship_type": rel_type,
                    "created_at": timestamp,
                    "updated_at": timestamp,
                }
                for (src_id, tgt_id, rel_type) in missing_edges
            ]
            stmt = pg_insert(CloudResourceRelationship.__table__).values(records)
            stmt = stmt.on_conflict_do_nothing(constraint="uq_resource_relationship")
            db.execute(stmt)

        db.flush()

        total_deleted = int(dead_deleted or 0) + int(stale_deleted or 0)
        total_active = len(existing_edge_set) - int(stale_deleted or 0) + created_count

        logger.info(
            f"Reconciled relationships for account {account.id}: "
            f"{created_count} created, {total_deleted} deleted, {total_active} total active.",
            extra={
                "operation": "relationships_sync",
                "cloud_account_id": str(account.id),
                "workspace_id": str(account.workspace_id),
                "component": "discovery_engine",
            },
        )

        return {
            "created": created_count,
            "deleted": total_deleted,
            "total_active": max(0, total_active),
        }
