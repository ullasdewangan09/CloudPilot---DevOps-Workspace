"""
CloudPilot — Infrastructure Topology Analyzer (Phase 3C.2).

Provides bounded, cycle-safe graph traversal over persisted CloudResourceRelationship
edges along with account-level and workspace-level infrastructure topology summaries.
"""

import uuid
from collections import Counter, deque
from typing import Dict, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from app.models.cloud_account import CloudAccount
from app.schemas.cloud_resource import (
    AccountTopologySummaryResponse,
    ResourceTopologyResponse,
    TopologyEdgeSchema,
    TopologyNodeSchema,
    WorkspaceTopologySummaryResponse,
)
from app.services.intelligence.common import (
    AccountGraphData,
    DEFAULT_TOPOLOGY_DEPTH,
    MAX_TRAVERSAL_DEPTH,
    load_account_graph,
    to_node_schema,
)


class TopologyAnalyzer:
    """
    Bounded BFS graph analyzer for AWS resource relationship topologies.
    Guarantees loop termination, strict depth limits, and tenant/account isolation.
    """

    @staticmethod
    def analyze_resource_topology(
        graph: AccountGraphData,
        root_resource_id: uuid.UUID,
        depth: int = DEFAULT_TOPOLOGY_DEPTH,
        direction: str = "all",
        relationship_type: Optional[str] = None,
    ) -> ResourceTopologyResponse:
        """
        Traverses connected resources up to `depth` hops from `root_resource_id`.
        """
        bounded_depth = max(1, min(int(depth), MAX_TRAVERSAL_DEPTH))
        norm_dir = (direction or "all").lower().strip()
        rel_filter = relationship_type.lower().strip() if relationship_type and relationship_type.strip() else None

        visited_depths: Dict[uuid.UUID, int] = {root_resource_id: 0}
        collected_edges: Dict[uuid.UUID, TopologyEdgeSchema] = {}
        queue: deque[Tuple[uuid.UUID, int]] = deque([(root_resource_id, 0)])

        while queue:
            curr_id, curr_depth = queue.popleft()
            if curr_depth >= bounded_depth:
                continue

            candidate_edges = []
            if norm_dir in ("all", "outgoing"):
                candidate_edges.extend(graph.outgoing.get(curr_id, []))
            if norm_dir in ("all", "incoming"):
                candidate_edges.extend(graph.incoming.get(curr_id, []))

            for rel in candidate_edges:
                if rel_filter and rel.relationship_type != rel_filter:
                    continue

                peer_id = rel.target_resource_id if rel.source_resource_id == curr_id else rel.source_resource_id
                if peer_id not in graph.resource_by_id:
                    continue

                collected_edges[rel.id] = TopologyEdgeSchema(
                    relationship_id=rel.id,
                    source_resource_id=rel.source_resource_id,
                    target_resource_id=rel.target_resource_id,
                    relationship_type=rel.relationship_type,
                )

                if peer_id not in visited_depths:
                    visited_depths[peer_id] = curr_depth + 1
                    queue.append((peer_id, curr_depth + 1))

        # Sort nodes deterministically by depth then resource_type then provider_resource_id
        nodes: List[TopologyNodeSchema] = []
        dep_summary: Counter = Counter()

        for node_id, node_depth in visited_depths.items():
            res = graph.resource_by_id.get(node_id)
            if not res:
                continue
            nodes.append(
                TopologyNodeSchema(
                    resource=to_node_schema(res),
                    depth=node_depth,
                )
            )
            if node_id != root_resource_id:
                dep_summary[res.resource_type] += 1

        nodes.sort(key=lambda n: (n.depth, n.resource.resource_type, n.resource.provider_resource_id))
        edges = sorted(
            collected_edges.values(),
            key=lambda e: (str(e.source_resource_id), str(e.target_resource_id), e.relationship_type),
        )

        return ResourceTopologyResponse(
            root_resource_id=root_resource_id,
            cloud_account_id=graph.cloud_account_id,
            workspace_id=graph.workspace_id,
            max_depth=bounded_depth,
            direction=norm_dir,
            total_connected_resources=max(0, len(nodes) - 1),
            total_edges=len(edges),
            nodes=nodes,
            edges=edges,
            dependency_summary=dict(dep_summary),
        )

    @staticmethod
    def summarize_account_topology(graph: AccountGraphData) -> AccountTopologySummaryResponse:
        """Builds an infrastructure connectivity summary for a single cloud account."""
        connected_ids: Set[uuid.UUID] = set()
        by_rel_type: Counter = Counter()
        for rel in graph.relationships:
            connected_ids.add(rel.source_resource_id)
            connected_ids.add(rel.target_resource_id)
            by_rel_type[rel.relationship_type] += 1

        by_res_type: Counter = Counter(r.resource_type for r in graph.resources)
        total_active = len(graph.resources)
        connected_count = len(connected_ids)

        return AccountTopologySummaryResponse(
            cloud_account_id=graph.cloud_account_id,
            workspace_id=graph.workspace_id,
            total_active_resources=total_active,
            total_relationships=len(graph.relationships),
            connected_resources=connected_count,
            isolated_resources=max(0, total_active - connected_count),
            by_resource_type=dict(by_res_type),
            by_relationship_type=dict(by_rel_type),
        )

    @staticmethod
    def summarize_workspace_topology(
        db: Session,
        workspace_id: uuid.UUID,
        active_accounts: List[CloudAccount],
    ) -> WorkspaceTopologySummaryResponse:
        """Aggregates topology metrics across all active cloud accounts in a workspace."""
        account_summaries: List[AccountTopologySummaryResponse] = []
        total_res = 0
        total_rels = 0
        total_connected = 0
        total_isolated = 0
        agg_res_types: Counter = Counter()
        agg_rel_types: Counter = Counter()

        for account in active_accounts:
            graph = load_account_graph(db, account.id, workspace_id)
            acct_summary = TopologyAnalyzer.summarize_account_topology(graph)
            account_summaries.append(acct_summary)
            total_res += acct_summary.total_active_resources
            total_rels += acct_summary.total_relationships
            total_connected += acct_summary.connected_resources
            total_isolated += acct_summary.isolated_resources
            agg_res_types.update(acct_summary.by_resource_type)
            agg_rel_types.update(acct_summary.by_relationship_type)

        return WorkspaceTopologySummaryResponse(
            workspace_id=workspace_id,
            total_accounts=len(active_accounts),
            total_active_resources=total_res,
            total_relationships=total_rels,
            connected_resources=total_connected,
            isolated_resources=total_isolated,
            by_resource_type=dict(agg_res_types),
            by_relationship_type=dict(agg_rel_types),
            accounts=account_summaries,
        )
