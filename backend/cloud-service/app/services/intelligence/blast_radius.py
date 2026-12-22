"""
CloudPilot — Bounded Infrastructure Blast-Radius Analyzer (Phase 3C.2).

Traverses the Phase 3C.1 relationship graph within a strict depth limit and single
cloud account/workspace boundary to identify resources potentially affected by a
selected resource's failure, compromise, or misconfiguration.
"""

import uuid
from collections import Counter, defaultdict, deque
from typing import Dict, List, Optional, Set, Tuple

from app.schemas.cloud_resource import BlastRadiusNodeSchema, BlastRadiusResponse
from app.services.intelligence.common import (
    AccountGraphData,
    DEFAULT_BLAST_RADIUS_DEPTH,
    MAX_TRAVERSAL_DEPTH,
    to_node_schema,
)

BLAST_RADIUS_DISCLAIMER = (
    "Blast-radius analysis reflects structural infrastructure dependency proximity derived "
    "from discovered AWS relationships. It identifies potentially impacted resources rather "
    "than proven operational outage scope."
)


class BlastRadiusAnalyzer:
    """
    Bounded BFS impact analyzer operating strictly within a single AccountGraphData.
    Immune to circular relationships and enforces configurable max_depth <= 5.
    """

    @staticmethod
    def analyze(
        graph: AccountGraphData,
        root_resource_id: uuid.UUID,
        max_depth: int = DEFAULT_BLAST_RADIUS_DEPTH,
        relationship_type: Optional[str] = None,
    ) -> BlastRadiusResponse:
        root_res = graph.resource_by_id[root_resource_id]
        bounded_depth = max(1, min(int(max_depth), MAX_TRAVERSAL_DEPTH))
        rel_filter = relationship_type.lower().strip() if relationship_type and relationship_type.strip() else None

        visited_depths: Dict[uuid.UUID, int] = {root_resource_id: 0}
        via_rel_types: Dict[uuid.UUID, Set[str]] = defaultdict(set)
        queue: deque[Tuple[uuid.UUID, int]] = deque([(root_resource_id, 0)])

        while queue:
            curr_id, curr_depth = queue.popleft()
            if curr_depth >= bounded_depth:
                continue

            # Traverse both incoming dependents and outgoing dependencies within the account graph
            candidate_edges = graph.outgoing.get(curr_id, []) + graph.incoming.get(curr_id, [])
            for rel in candidate_edges:
                if rel_filter and rel.relationship_type != rel_filter:
                    continue

                peer_id = rel.target_resource_id if rel.source_resource_id == curr_id else rel.source_resource_id
                if peer_id not in graph.resource_by_id or peer_id == root_resource_id:
                    continue

                via_rel_types[peer_id].add(rel.relationship_type)
                if peer_id not in visited_depths:
                    visited_depths[peer_id] = curr_depth + 1
                    queue.append((peer_id, curr_depth + 1))

        affected_nodes: List[BlastRadiusNodeSchema] = []
        by_res_type: Counter = Counter()
        by_depth: Counter = Counter()
        direct_count = 0
        indirect_count = 0

        for node_id, depth_val in visited_depths.items():
            if node_id == root_resource_id:
                continue
            res = graph.resource_by_id[node_id]
            scope = "direct" if depth_val == 1 else "indirect"
            if scope == "direct":
                direct_count += 1
            else:
                indirect_count += 1
            by_res_type[res.resource_type] += 1
            by_depth[str(depth_val)] += 1
            affected_nodes.append(
                BlastRadiusNodeSchema(
                    resource=to_node_schema(res),
                    depth=depth_val,
                    impact_scope=scope,
                    via_relationship_types=sorted(via_rel_types.get(node_id, set())),
                )
            )

        affected_nodes.sort(key=lambda n: (n.depth, n.resource.resource_type, n.resource.provider_resource_id))

        return BlastRadiusResponse(
            root_resource=to_node_schema(root_res),
            cloud_account_id=graph.cloud_account_id,
            workspace_id=graph.workspace_id,
            max_depth=bounded_depth,
            relationship_type_filter=rel_filter,
            disclaimer=BLAST_RADIUS_DISCLAIMER,
            direct_impact_count=direct_count,
            indirect_impact_count=indirect_count,
            total_potentially_affected=len(affected_nodes),
            affected_by_resource_type=dict(by_res_type),
            affected_by_depth=dict(by_depth),
            affected_resources=affected_nodes,
        )
