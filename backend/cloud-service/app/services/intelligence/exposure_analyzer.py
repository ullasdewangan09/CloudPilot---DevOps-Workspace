"""
CloudPilot — Security Group Exposure Analyzer (Phase 3C.2).

Evaluates normalized AWS Security Group ingress rule metadata deterministically to surface
unrestricted IPv4/IPv6 rules, exposed management/database ports, broad port spans,
associated compute/RDS workloads, and missing rule-level metadata.

Strictly non-destructive: never modifies AWS infrastructure and never claims exploitability.
"""

from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from app.models.cloud_resource import (
    InsightSeverity,
    RelationshipType,
    ResourceType,
)
from app.schemas.cloud_resource import (
    ConnectedResourceNodeSchema,
    ExposureAnalysisResponse,
    ExposureFindingSchema,
)
from app.services.intelligence.common import (
    AccountGraphData,
    get_resource_metadata,
    to_node_schema,
)

EXPOSURE_DISCLAIMER = (
    "Security group exposure analysis evaluates normalized ingress rules and resource "
    "associations in CloudPilot. It does not confirm network reachability, NACL filtering, "
    "route table exposure, or runtime exploitability."
)

SENSITIVE_MANAGEMENT_PORTS: Dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}

WEB_PORTS = {80, 443}
BROAD_PORT_SPAN_THRESHOLD = 100


def _rule_port_bounds(rule: Dict[str, Any]) -> Tuple[Optional[int], Optional[int]]:
    proto = str(rule.get("ip_protocol", "-1")).lower()
    if proto == "-1":
        return 0, 65535
    fp = rule.get("from_port")
    tp = rule.get("to_port")
    try:
        fp_int = int(fp) if fp is not None else None
        tp_int = int(tp) if tp is not None else fp_int
        return fp_int, tp_int
    except (TypeError, ValueError):
        return None, None


def _matched_sensitive_ports(from_port: Optional[int], to_port: Optional[int]) -> List[Tuple[int, str]]:
    if from_port is None or to_port is None:
        return []
    low = min(from_port, to_port)
    high = max(from_port, to_port)
    return [
        (port, svc)
        for port, svc in sorted(SENSITIVE_MANAGEMENT_PORTS.items())
        if low <= port <= high
    ]


class ExposureAnalyzer:
    """
    Deterministic Security Group exposure rule evaluator.
    """

    @staticmethod
    def analyze(graph: AccountGraphData) -> ExposureAnalysisResponse:
        findings: List[ExposureFindingSchema] = []
        security_groups = [
            r for r in graph.resources if r.resource_type == ResourceType.SECURITY_GROUP.value
        ]

        for sg in security_groups:
            meta = get_resource_metadata(sg)
            sg_node = to_node_schema(sg)

            # Resolve associated EC2/RDS resources connected via USES_SECURITY_GROUP
            associated_nodes: List[ConnectedResourceNodeSchema] = []
            seen_assoc_ids = set()
            for rel in graph.incoming.get(sg.id, []):
                if rel.relationship_type == RelationshipType.USES_SECURITY_GROUP.value:
                    peer = graph.resource_by_id.get(rel.source_resource_id)
                    if peer and peer.id not in seen_assoc_ids:
                        seen_assoc_ids.add(peer.id)
                        associated_nodes.append(to_node_schema(peer))

            ingress_rules = meta.get("ingress_rules")
            ingress_count = int(meta.get("ingress_rule_count") or 0)

            # Handle Security Groups discovered before rule-level normalization or missing rules
            if ingress_rules is None:
                if ingress_count > 0:
                    findings.append(
                        ExposureFindingSchema(
                            security_group=sg_node,
                            finding_type="missing_rule_data",
                            severity=InsightSeverity.INFORMATIONAL.value,
                            title=f"Security group '{sg.provider_resource_id}' missing detailed ingress rules",
                            description=(
                                f"Security group '{sg.provider_resource_id}' records {ingress_count} ingress rule(s) "
                                "without normalized CIDR/port details."
                            ),
                            rule_evidence={
                                "ingress_rule_count": ingress_count,
                                "associated_resource_count": len(associated_nodes),
                            },
                            associated_resources=associated_nodes,
                            reasoning="Rule-level inspection requires normalized ingress_rules metadata.",
                            recommendation="Re-run VPC discovery synchronization to populate rule-level ingress details.",
                        )
                    )
                continue

            if not isinstance(ingress_rules, list):
                continue

            for idx, rule in enumerate(ingress_rules):
                if not isinstance(rule, dict):
                    continue

                proto = str(rule.get("ip_protocol", "-1")).lower()
                from_port, to_port = _rule_port_bounds(rule)
                cidr_v4 = [c for c in (rule.get("cidr_ipv4") or []) if isinstance(c, str)]
                cidr_v6 = [c for c in (rule.get("cidr_ipv6") or []) if isinstance(c, str)]

                has_public_v4 = "0.0.0.0/0" in cidr_v4
                has_public_v6 = "::/0" in cidr_v6
                public_cidrs = []
                if has_public_v4:
                    public_cidrs.append("0.0.0.0/0")
                if has_public_v6:
                    public_cidrs.append("::/0")

                if not public_cidrs:
                    # Strictly restricted CIDR (e.g., 10.0.0.0/16 or 203.0.113.5/32) — do not report public exposure
                    continue

                is_attached = len(associated_nodes) > 0
                is_all_traffic = proto == "-1" or (from_port == 0 and to_port == 65535)
                sensitive_ports = _matched_sensitive_ports(from_port, to_port)
                port_span = (max(from_port, to_port) - min(from_port, to_port) + 1) if (from_port is not None and to_port is not None) else 0
                is_web_only = (
                    not is_all_traffic
                    and from_port is not None
                    and to_port is not None
                    and from_port == to_port
                    and from_port in WEB_PORTS
                )

                # Classification & Severity Assignment (transparent deterministic rules)
                if is_all_traffic:
                    finding_type = "unrestricted_all_traffic"
                    severity = InsightSeverity.CRITICAL.value if is_attached else InsightSeverity.HIGH.value
                    title = f"Unrestricted all-traffic ingress on '{sg.provider_resource_id}'"
                    reasoning = (
                        f"Rule allows all protocols/ports from {', '.join(public_cidrs)}"
                        + (f" and is attached to {len(associated_nodes)} active resource(s)." if is_attached else " (currently unattached).")
                    )
                    recommendation = "Restrict ingress CIDR blocks to trusted networks and specify explicit required ports."
                elif sensitive_ports and port_span < BROAD_PORT_SPAN_THRESHOLD:
                    port_desc = ", ".join(f"{p} ({svc})" for p, svc in sensitive_ports)
                    finding_type = "exposed_management_port"
                    severity = InsightSeverity.CRITICAL.value if is_attached else InsightSeverity.HIGH.value
                    title = f"Unrestricted management/DB port exposure on '{sg.provider_resource_id}' ({port_desc})"
                    reasoning = (
                        f"Rule permits {', '.join(public_cidrs)} access to sensitive port(s) {port_desc}"
                        + (f" with {len(associated_nodes)} attached resource(s)." if is_attached else " (currently unattached).")
                    )
                    recommendation = f"Restrict ingress on {port_desc} to VPN/bastion/corporate CIDR ranges instead of {', '.join(public_cidrs)}."
                elif port_span >= BROAD_PORT_SPAN_THRESHOLD:
                    finding_type = "broad_public_port_range"
                    severity = InsightSeverity.HIGH.value if is_attached else InsightSeverity.MEDIUM.value
                    title = f"Broad public port range ({from_port}-{to_port}) on '{sg.provider_resource_id}'"
                    reasoning = (
                        f"Rule permits {', '.join(public_cidrs)} across {port_span} ports ({from_port}-{to_port})"
                        + (f" affecting {len(associated_nodes)} attached resource(s)." if is_attached else ".")
                    )
                    recommendation="Narrow the port range strictly to required application ports and restrict source CIDRs where feasible."
                elif is_web_only:
                    finding_type = "public_web_ingress"
                    severity = InsightSeverity.MEDIUM.value if is_attached else InsightSeverity.LOW.value
                    title = f"Public web ingress (port {from_port}) on '{sg.provider_resource_id}'"
                    reasoning = f"Rule permits public web traffic ({', '.join(public_cidrs)}) on port {from_port}."
                    recommendation="Confirm public access is intentional (e.g., load balancer/public endpoint) and prefer TLS (443) or private target groups where applicable."
                else:
                    finding_type = "public_custom_ingress"
                    severity = InsightSeverity.MEDIUM.value if is_attached else InsightSeverity.LOW.value
                    title = f"Public ingress (port {from_port}-{to_port}) on '{sg.provider_resource_id}'"
                    reasoning = f"Rule permits {', '.join(public_cidrs)} access on protocol '{proto}' port(s) {from_port}-{to_port}."
                    recommendation="Restrict source CIDRs to known consumers if public access is unnecessary."

                findings.append(
                    ExposureFindingSchema(
                        security_group=sg_node,
                        finding_type=finding_type,
                        severity=severity,
                        title=title,
                        description=(
                            f"Security group '{sg.provider_resource_id}' allows inbound {proto} traffic "
                            f"on port(s) {from_port}-{to_port} from {', '.join(public_cidrs)}."
                        ),
                        rule_evidence={
                            "rule_index": idx,
                            "ip_protocol": proto,
                            "from_port": from_port,
                            "to_port": to_port,
                            "public_cidrs": public_cidrs,
                            "has_ipv4_unrestricted": has_public_v4,
                            "has_ipv6_unrestricted": has_public_v6,
                            "matched_sensitive_ports": [
                                {"port": p, "service": svc} for p, svc in sensitive_ports
                            ],
                            "shared_across_multiple_resources": len(associated_nodes) >= 2,
                            "associated_resource_count": len(associated_nodes),
                        },
                        associated_resources=associated_nodes,
                        reasoning=reasoning,
                        recommendation=recommendation,
                    )
                )

        sev_counts = Counter(f.severity for f in findings)
        return ExposureAnalysisResponse(
            cloud_account_id=graph.cloud_account_id,
            workspace_id=graph.workspace_id,
            disclaimer=EXPOSURE_DISCLAIMER,
            total_security_groups_evaluated=len(security_groups),
            total_findings=len(findings),
            findings_by_severity=dict(sev_counts),
            findings=findings,
        )
