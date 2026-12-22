"""
CloudPilot — Orphan Resource Analyzer (Phase 3C.2).

Identifies potentially orphaned or disconnected AWS resources while strictly
distinguishing:
- Genuinely missing relationships
- References to soft-deleted / missing records (dangling references)
- Incomplete discovery (dependent service scope not yet synced)
- Relationships unsupported by current Phase 3C.1 discovery metadata
- Intentionally standalone resources (e.g., S3 buckets)
"""

from typing import Dict, List, Optional, Tuple

from app.models.cloud_resource import (
    CloudResource,
    InsightSeverity,
    RelationshipType,
    ResourceType,
)
from app.schemas.cloud_resource import OrphanAnalysisResponse, OrphanFindingSchema
from app.services.intelligence.common import (
    AccountGraphData,
    get_resource_metadata,
    to_node_schema,
)
from app.services.relationship_engine import UNSUPPORTED_RELATIONSHIP_SPECS


class OrphanAnalyzer:
    """
    Deterministic analyzer detecting orphaned, isolated, or incomplete-discovery resources.
    """

    @staticmethod
    def _evaluate_missing_target(
        graph: AccountGraphData,
        src: CloudResource,
        expected_rel: str,
        target_type: str,
        target_provider_id: Optional[str],
        discovery_context_present: bool,
    ) -> OrphanFindingSchema:
        node = to_node_schema(src)
        deleted_target = (
            graph.deleted_by_type_pid.get((target_type, target_provider_id))
            if target_provider_id
            else None
        )

        if deleted_target is not None:
            return OrphanFindingSchema(
                resource=node,
                classification="dangling_reference",
                severity=InsightSeverity.MEDIUM.value,
                expected_relationship=expected_rel,
                missing_target_type=target_type,
                reason=(
                    f"{src.resource_type} '{src.provider_resource_id}' metadata references "
                    f"{target_type} '{target_provider_id}', which is soft-deleted in CloudPilot."
                ),
                evidence={
                    "referenced_target_type": target_type,
                    "referenced_target_id": target_provider_id,
                    "target_status_in_db": "soft_deleted",
                },
                recommendation=(
                    f"Run a full synchronization for this account to reconcile stale metadata or "
                    f"verify whether {target_type} '{target_provider_id}' was deleted in AWS."
                ),
            )

        if not discovery_context_present:
            return OrphanFindingSchema(
                resource=node,
                classification="incomplete_discovery",
                severity=InsightSeverity.INFORMATIONAL.value,
                expected_relationship=expected_rel,
                missing_target_type=target_type,
                reason=(
                    f"{src.resource_type} '{src.provider_resource_id}' lacks an active {expected_rel} "
                    f"link to {target_type}, likely because {target_type} discovery has not completed yet."
                ),
                evidence={
                    "referenced_target_type": target_type,
                    "referenced_target_id": target_provider_id,
                    "completed_sync_services": sorted(graph.completed_sync_services),
                },
                recommendation=(
                    f"Trigger a full or '{target_type}'-including sync (sync_type='full' or 'vpc') "
                    f"before treating this resource as orphaned."
                ),
            )

        return OrphanFindingSchema(
            resource=node,
            classification="missing_relationship",
            severity=InsightSeverity.MEDIUM.value,
            expected_relationship=expected_rel,
            missing_target_type=target_type,
            reason=(
                f"{src.resource_type} '{src.provider_resource_id}' has no active {expected_rel} "
                f"relationship to {target_type} even though discovery data for that scope is present."
            ),
            evidence={
                "referenced_target_type": target_type,
                "referenced_target_id": target_provider_id,
                "completed_sync_services": sorted(graph.completed_sync_services),
            },
            recommendation=(
                f"Verify the {target_type} configuration for {src.provider_resource_id} in AWS region "
                f"'{src.region}' and re-run synchronization."
            ),
        )

    @staticmethod
    def analyze(graph: AccountGraphData) -> OrphanAnalysisResponse:
        findings: List[OrphanFindingSchema] = []
        has_vpc_ctx = graph.has_vpc_discovery_context()
        has_workload_ctx = graph.has_workload_discovery_context()

        for res in graph.resources:
            meta = get_resource_metadata(res)
            outgoing_rels = graph.outgoing.get(res.id, [])
            incoming_rels = graph.incoming.get(res.id, [])
            out_types = {r.relationship_type for r in outgoing_rels}

            if res.resource_type == ResourceType.EC2_INSTANCE.value:
                # Skip terminated EC2 instances from missing-network alerts
                if (res.status or "").lower() == "terminated":
                    findings.append(
                        OrphanFindingSchema(
                            resource=to_node_schema(res),
                            classification="standalone",
                            severity=InsightSeverity.INFORMATIONAL.value,
                            reason=f"Terminated EC2 instance '{res.provider_resource_id}' naturally lacks active network attachments.",
                            evidence={"state": res.status},
                            recommendation="No action required unless instance cleanup is desired.",
                        )
                    )
                    continue

                if RelationshipType.IN_SUBNET.value not in out_types:
                    findings.append(
                        OrphanAnalyzer._evaluate_missing_target(
                            graph=graph,
                            src=res,
                            expected_rel=RelationshipType.IN_SUBNET.value,
                            target_type=ResourceType.SUBNET.value,
                            target_provider_id=meta.get("subnet_id"),
                            discovery_context_present=has_vpc_ctx,
                        )
                    )

                if RelationshipType.BELONGS_TO_VPC.value not in out_types:
                    findings.append(
                        OrphanAnalyzer._evaluate_missing_target(
                            graph=graph,
                            src=res,
                            expected_rel=RelationshipType.BELONGS_TO_VPC.value,
                            target_type=ResourceType.VPC.value,
                            target_provider_id=meta.get("vpc_id"),
                            discovery_context_present=has_vpc_ctx,
                        )
                    )

            elif res.resource_type == ResourceType.SUBNET.value:
                if RelationshipType.BELONGS_TO_VPC.value not in out_types:
                    findings.append(
                        OrphanAnalyzer._evaluate_missing_target(
                            graph=graph,
                            src=res,
                            expected_rel=RelationshipType.BELONGS_TO_VPC.value,
                            target_type=ResourceType.VPC.value,
                            target_provider_id=meta.get("vpc_id"),
                            discovery_context_present=has_vpc_ctx,
                        )
                    )

            elif res.resource_type == ResourceType.SECURITY_GROUP.value:
                if RelationshipType.BELONGS_TO_VPC.value not in out_types and meta.get("vpc_id"):
                    findings.append(
                        OrphanAnalyzer._evaluate_missing_target(
                            graph=graph,
                            src=res,
                            expected_rel=RelationshipType.BELONGS_TO_VPC.value,
                            target_type=ResourceType.VPC.value,
                            target_provider_id=meta.get("vpc_id"),
                            discovery_context_present=has_vpc_ctx,
                        )
                    )

                # Unattached security group check (excluding default SG unless unused)
                sg_attachments = [
                    r for r in incoming_rels if r.relationship_type == RelationshipType.USES_SECURITY_GROUP.value
                ]
                if not sg_attachments:
                    if not has_workload_ctx:
                        findings.append(
                            OrphanFindingSchema(
                                resource=to_node_schema(res),
                                classification="incomplete_discovery",
                                severity=InsightSeverity.INFORMATIONAL.value,
                                expected_relationship=RelationshipType.USES_SECURITY_GROUP.value,
                                reason=(
                                    f"Security group '{res.provider_resource_id}' has no attached EC2/RDS "
                                    "resources in CloudPilot yet, and workload discovery has not completed."
                                ),
                                evidence={"completed_sync_services": sorted(graph.completed_sync_services)},
                                recommendation="Run EC2 and RDS discovery to evaluate security group attachment usage.",
                            )
                        )
                    else:
                        findings.append(
                            OrphanFindingSchema(
                                resource=to_node_schema(res),
                                classification="standalone",
                                severity=InsightSeverity.LOW.value,
                                reason=(
                                    f"Security group '{res.provider_resource_id}' is not associated with any "
                                    "discovered active EC2 or RDS instance."
                                ),
                                evidence={"group_name": meta.get("group_name"), "attached_count": 0},
                                recommendation="Review whether this unused security group can be retired.",
                            )
                        )

            elif res.resource_type == ResourceType.RDS_INSTANCE.value:
                if RelationshipType.BELONGS_TO_VPC.value not in out_types:
                    subnet_grp = meta.get("db_subnet_group") or {}
                    vpc_id = subnet_grp.get("vpc_id") if isinstance(subnet_grp, dict) else None
                    findings.append(
                        OrphanAnalyzer._evaluate_missing_target(
                            graph=graph,
                            src=res,
                            expected_rel=RelationshipType.BELONGS_TO_VPC.value,
                            target_type=ResourceType.VPC.value,
                            target_provider_id=vpc_id,
                            discovery_context_present=has_vpc_ctx,
                        )
                    )
                # Note unsupported DB Subnet Group entity accurately without flagging error
                if isinstance(meta.get("db_subnet_group"), dict) and meta["db_subnet_group"].get("name"):
                    findings.append(
                        OrphanFindingSchema(
                            resource=to_node_schema(res),
                            classification="unsupported_relationship",
                            severity=InsightSeverity.INFORMATIONAL.value,
                            expected_relationship="rds_instance->db_subnet_group",
                            missing_target_type="db_subnet_group",
                            reason=UNSUPPORTED_RELATIONSHIP_SPECS["rds_instance->db_subnet_group"],
                            evidence={"db_subnet_group_name": meta["db_subnet_group"].get("name")},
                            recommendation="Informational only: DB subnet group nodes are outside current Phase 3C.1 discovery scope.",
                        )
                    )

            elif res.resource_type == ResourceType.S3_BUCKET.value:
                findings.append(
                    OrphanFindingSchema(
                        resource=to_node_schema(res),
                        classification="standalone",
                        severity=InsightSeverity.INFORMATIONAL.value,
                        reason=f"S3 bucket '{res.provider_resource_id}' is an object storage service and is intentionally standalone without VPC attachments.",
                        evidence={"region": res.region},
                        recommendation="No network relationship action required.",
                    )
                )

            elif res.resource_type == ResourceType.VPC.value:
                if not incoming_rels and has_vpc_ctx:
                    findings.append(
                        OrphanFindingSchema(
                            resource=to_node_schema(res),
                            classification="standalone",
                            severity=InsightSeverity.LOW.value,
                            reason=f"VPC '{res.provider_resource_id}' has zero discovered subnets, security groups, or workloads attached.",
                            evidence={
                                "cidr_block": meta.get("cidr_block"),
                                "is_default": meta.get("is_default", False),
                            },
                            recommendation="Confirm whether this VPC is intentionally empty or unused.",
                        )
                    )

        findings.sort(key=lambda f: (f.severity, f.classification, f.resource.provider_resource_id))

        return OrphanAnalysisResponse(
            cloud_account_id=graph.cloud_account_id,
            workspace_id=graph.workspace_id,
            total_resources_evaluated=len(graph.resources),
            missing_relationship_count=sum(1 for f in findings if f.classification == "missing_relationship"),
            incomplete_discovery_count=sum(1 for f in findings if f.classification == "incomplete_discovery"),
            dangling_reference_count=sum(1 for f in findings if f.classification == "dangling_reference"),
            standalone_count=sum(1 for f in findings if f.classification == "standalone"),
            findings=findings,
        )
