"""
CloudPilot — Infrastructure Connectivity Diagnostics Analyzer (Phase 3C.2).

Evaluates association integrity and metadata consistency across EC2, Subnet, VPC,
Security Group, and RDS resources using Phase 3C.1 relationships.
Explicitly distinguishes structural infrastructure associations from live packet connectivity.
"""

from typing import Dict, List

from app.models.cloud_resource import (
    InsightSeverity,
    RelationshipType,
    ResourceType,
)
from app.schemas.cloud_resource import ConnectivityCheckSchema, ConnectivityDiagnosticsResponse
from app.services.intelligence.common import (
    AccountGraphData,
    get_resource_metadata,
    to_node_schema,
)

CONNECTIVITY_DISCLAIMER = (
    "CloudPilot infrastructure connectivity diagnostics validate discovered resource "
    "relationships and metadata consistency. They do not verify live packet-level reachability, "
    "route table rules, network ACLs, or DNS resolution."
)


class ConnectivityAnalyzer:
    """
    Deterministic diagnostics checking infrastructure association completeness and consistency.
    """

    @staticmethod
    def analyze(graph: AccountGraphData) -> ConnectivityDiagnosticsResponse:
        checks: List[ConnectivityCheckSchema] = []
        has_vpc_ctx = graph.has_vpc_discovery_context()

        for res in graph.resources:
            meta = get_resource_metadata(res)
            node = to_node_schema(res)
            outgoing = graph.outgoing.get(res.id, [])

            if res.resource_type == ResourceType.EC2_INSTANCE.value:
                if (res.status or "").lower() == "terminated":
                    continue

                subnet_edges = [r for r in outgoing if r.relationship_type == RelationshipType.IN_SUBNET.value]
                vpc_edges = [r for r in outgoing if r.relationship_type == RelationshipType.BELONGS_TO_VPC.value]
                sg_edges = [r for r in outgoing if r.relationship_type == RelationshipType.USES_SECURITY_GROUP.value]

                # 1. EC2 -> Subnet association check
                if subnet_edges:
                    subnet_res = graph.resource_by_id.get(subnet_edges[0].target_resource_id)
                    subnet_meta = get_resource_metadata(subnet_res) if subnet_res else {}
                    checks.append(
                        ConnectivityCheckSchema(
                            resource=node,
                            check_type="ec2_to_subnet",
                            status="associated",
                            severity=InsightSeverity.INFORMATIONAL.value,
                            description=f"EC2 instance '{res.provider_resource_id}' is associated with subnet '{subnet_res.provider_resource_id}'.",
                            evidence={"subnet_id": subnet_res.provider_resource_id if subnet_res else None},
                            recommendation="No action required.",
                        )
                    )
                    # Verify Subnet -> VPC consistency with EC2 vpc_id
                    ec2_vpc_id = meta.get("vpc_id")
                    subnet_vpc_id = subnet_meta.get("vpc_id")
                    if ec2_vpc_id and subnet_vpc_id and ec2_vpc_id != subnet_vpc_id:
                        checks.append(
                            ConnectivityCheckSchema(
                                resource=node,
                                check_type="ec2_subnet_vpc_consistency",
                                status="inconsistent",
                                severity=InsightSeverity.MEDIUM.value,
                                description=(
                                    f"Inconsistent VPC metadata: EC2 '{res.provider_resource_id}' reports vpc_id='{ec2_vpc_id}' "
                                    f"while its connected subnet '{subnet_res.provider_resource_id}' reports vpc_id='{subnet_vpc_id}'."
                                ),
                                evidence={
                                    "ec2_vpc_id": ec2_vpc_id,
                                    "subnet_vpc_id": subnet_vpc_id,
                                    "subnet_id": subnet_res.provider_resource_id,
                                },
                                recommendation="Re-run full synchronization to refresh EC2 and VPC metadata from AWS.",
                            )
                        )
                else:
                    checks.append(
                        ConnectivityCheckSchema(
                            resource=node,
                            check_type="ec2_to_subnet",
                            status="missing_association" if has_vpc_ctx else "incomplete_discovery",
                            severity=InsightSeverity.MEDIUM.value if has_vpc_ctx else InsightSeverity.INFORMATIONAL.value,
                            description=(
                                f"EC2 instance '{res.provider_resource_id}' has no active subnet relationship "
                                f"(metadata subnet_id={meta.get('subnet_id')})."
                            ),
                            evidence={"metadata_subnet_id": meta.get("subnet_id"), "has_vpc_discovery": has_vpc_ctx},
                            recommendation=(
                                "Verify the subnet exists in AWS and run full sync."
                                if has_vpc_ctx
                                else "Run VPC/Subnet discovery (sync_type='full' or 'vpc') to resolve this association."
                            ),
                        )
                    )

                # 2. EC2 -> Security Group association check
                declared_sgs = [
                    sg.get("group_id")
                    for sg in (meta.get("security_groups") or [])
                    if isinstance(sg, dict) and sg.get("group_id")
                ]
                resolved_sg_ids = {
                    graph.resource_by_id[e.target_resource_id].provider_resource_id
                    for e in sg_edges
                    if e.target_resource_id in graph.resource_by_id
                }
                missing_sgs = [sg_id for sg_id in declared_sgs if sg_id not in resolved_sg_ids]
                if not declared_sgs:
                    checks.append(
                        ConnectivityCheckSchema(
                            resource=node,
                            check_type="ec2_security_groups",
                            status="missing_association",
                            severity=InsightSeverity.LOW.value,
                            description=f"EC2 instance '{res.provider_resource_id}' metadata lists zero security groups.",
                            evidence={"declared_security_groups": []},
                            recommendation="Verify security group attachment in AWS.",
                        )
                    )
                elif missing_sgs:
                    checks.append(
                        ConnectivityCheckSchema(
                            resource=node,
                            check_type="ec2_security_groups",
                            status="inconsistent" if has_vpc_ctx else "incomplete_discovery",
                            severity=InsightSeverity.MEDIUM.value if has_vpc_ctx else InsightSeverity.INFORMATIONAL.value,
                            description=(
                                f"EC2 instance '{res.provider_resource_id}' references security group(s) "
                                f"{missing_sgs} that are absent or soft-deleted in CloudPilot."
                            ),
                            evidence={"missing_security_groups": missing_sgs, "resolved_security_groups": sorted(resolved_sg_ids)},
                            recommendation="Run VPC synchronization to discover or reconcile missing security groups.",
                        )
                    )
                else:
                    checks.append(
                        ConnectivityCheckSchema(
                            resource=node,
                            check_type="ec2_security_groups",
                            status="associated",
                            severity=InsightSeverity.INFORMATIONAL.value,
                            description=f"EC2 instance '{res.provider_resource_id}' has {len(resolved_sg_ids)} resolved security group association(s).",
                            evidence={"resolved_security_groups": sorted(resolved_sg_ids)},
                            recommendation="No action required.",
                        )
                    )

            elif res.resource_type == ResourceType.SUBNET.value:
                vpc_edges = [r for r in outgoing if r.relationship_type == RelationshipType.BELONGS_TO_VPC.value]
                if vpc_edges:
                    vpc_res = graph.resource_by_id.get(vpc_edges[0].target_resource_id)
                    checks.append(
                        ConnectivityCheckSchema(
                            resource=node,
                            check_type="subnet_to_vpc",
                            status="associated",
                            severity=InsightSeverity.INFORMATIONAL.value,
                            description=f"Subnet '{res.provider_resource_id}' belongs to VPC '{vpc_res.provider_resource_id}'.",
                            evidence={"vpc_id": vpc_res.provider_resource_id if vpc_res else None},
                            recommendation="No action required.",
                        )
                    )
                else:
                    checks.append(
                        ConnectivityCheckSchema(
                            resource=node,
                            check_type="subnet_to_vpc",
                            status="missing_association",
                            severity=InsightSeverity.MEDIUM.value,
                            description=f"Subnet '{res.provider_resource_id}' lacks an active VPC association.",
                            evidence={"metadata_vpc_id": meta.get("vpc_id")},
                            recommendation="Run VPC discovery to verify parent VPC state.",
                        )
                    )

            elif res.resource_type == ResourceType.RDS_INSTANCE.value:
                vpc_edges = [r for r in outgoing if r.relationship_type == RelationshipType.BELONGS_TO_VPC.value]
                if vpc_edges:
                    vpc_res = graph.resource_by_id.get(vpc_edges[0].target_resource_id)
                    checks.append(
                        ConnectivityCheckSchema(
                            resource=node,
                            check_type="rds_to_vpc",
                            status="associated",
                            severity=InsightSeverity.INFORMATIONAL.value,
                            description=f"RDS instance '{res.provider_resource_id}' is associated with VPC '{vpc_res.provider_resource_id}'.",
                            evidence={"vpc_id": vpc_res.provider_resource_id if vpc_res else None},
                            recommendation="No action required.",
                        )
                    )
                else:
                    checks.append(
                        ConnectivityCheckSchema(
                            resource=node,
                            check_type="rds_to_vpc",
                            status="missing_association" if has_vpc_ctx else "incomplete_discovery",
                            severity=InsightSeverity.MEDIUM.value if has_vpc_ctx else InsightSeverity.INFORMATIONAL.value,
                            description=f"RDS instance '{res.provider_resource_id}' has no resolved VPC association.",
                            evidence={"db_subnet_group": meta.get("db_subnet_group")},
                            recommendation="Run VPC synchronization or verify RDS DB subnet group VPC placement.",
                        )
                    )

        return ConnectivityDiagnosticsResponse(
            cloud_account_id=graph.cloud_account_id,
            workspace_id=graph.workspace_id,
            disclaimer=CONNECTIVITY_DISCLAIMER,
            total_checks=len(checks),
            healthy_associations=sum(1 for c in checks if c.status == "associated"),
            missing_associations=sum(1 for c in checks if c.status == "missing_association"),
            inconsistent_associations=sum(1 for c in checks if c.status == "inconsistent"),
            incomplete_discovery_count=sum(1 for c in checks if c.status == "incomplete_discovery"),
            checks=checks,
        )
