"""
Super-graph construction for Customer Journey Mapping.

Stitches individual ContactFlowGraphs together at transfer/module-invoke
boundaries to form a single instance-wide directed graph.
"""

import logging
from typing import Dict, List, Set

from ..models import ContactFlowGraph
from .models import JourneyNode, SuperGraph, TierAssignment
from .transfer_targets import CROSS_FLOW_ACTIONS, resolve_transfer_target

logger = logging.getLogger("journey.super_graph")


def build_super_graph(
    parsed_flows: Dict[str, ContactFlowGraph],
    tier_assignments: List[TierAssignment],
) -> SuperGraph:
    """
    Build a super-graph by connecting tier 1 flow graphs at transfer edges.

    Tier 1 flows are reachable from discovered entry points on any supported
    channel. Tier 2 flows have observed traffic outside that reachability
    closure and do not supply starting points for enumeration.

    Args:
        parsed_flows: All parsed flow graphs indexed by flow_id.
        tier_assignments: Tier classification (only tier 1 is stitched).

    Returns:
        SuperGraph with all nodes, edges, and entry points.
    """
    graph = SuperGraph()
    in_scope_ids = {t.flow_id for t in tier_assignments if t.tier.startswith("tier1")}

    visited: Set[str] = set()
    for flow_id in in_scope_ids:
        if flow_id in parsed_flows:
            _add_flow_to_graph(graph, parsed_flows[flow_id], parsed_flows, visited)

    logger.info(
        f"Super-graph built: {len(graph.nodes)} nodes, "
        f"{sum(len(v) for v in graph.adjacency.values())} edges, "
        f"{len(graph.dynamic_references)} dynamic refs"
    )
    return graph


def _add_flow_to_graph(
    graph: SuperGraph,
    flow: ContactFlowGraph,
    all_flows: Dict[str, ContactFlowGraph],
    visited: Set[str],
) -> None:
    """
    Add a flow and its reachable sub-flows to the super-graph.

    Uses visited set to break circular cross-flow references.
    """
    pending_flows = [flow]
    cross_flow_edges: List[tuple[str, str]] = []

    while pending_flows:
        current_flow = pending_flows.pop()
        if current_flow.flow_id in visited:
            continue
        visited.add(current_flow.flow_id)

        # Add all actions as JourneyNodes.
        for action in current_flow.actions.values():
            node = JourneyNode(
                flow_id=current_flow.flow_id,
                flow_name=current_flow.flow_name,
                action_id=action.action_id,
                action_type=action.action_type,
                parameters=action.parameters,
            )
            graph.nodes[node.key] = node

        # Record entry point.
        if current_flow.entry_point_id:
            entry_key = f"{current_flow.flow_id}::{current_flow.entry_point_id}"
            graph.entry_points[current_flow.flow_id] = entry_key

        # Add intra-flow edges.
        for action in current_flow.actions.values():
            source_key = f"{current_flow.flow_id}::{action.action_id}"
            error_targets = {transition.target_action_id for transition in action.error_transitions}
            for transition in action.all_transitions:
                target_id = transition.target_action_id
                target_key = f"{current_flow.flow_id}::{target_id}"
                if transition.transition_type == "default":
                    graph.nodes[source_key].default_transition_target = target_key
                if target_id in current_flow.actions:
                    graph.adjacency.setdefault(source_key, []).append(target_key)
                    if transition.transition_type == "error":
                        graph.error_adjacency.setdefault(source_key, []).append(target_key)
                    if (
                        action.action_type == "CreateCallbackContact"
                        and transition.transition_type == "default"
                        and target_id not in error_targets
                    ):
                        graph.nodes[source_key].callback_successor = target_key

        # Resolve cross-flow edges. Reachable target flows are added to the
        # explicit stack; links are attached after traversal so every target
        # entry point has been registered before it is referenced.
        for action in current_flow.actions.values():
            if action.action_type not in CROSS_FLOW_ACTIONS:
                continue

            target_flow_id = resolve_transfer_target(action, all_flows)

            if target_flow_id is None:
                graph.dynamic_references.append(
                    {
                        "source_flow": current_flow.flow_id,
                        "source_action": action.action_id,
                        "action_type": action.action_type,
                        "reason": "dynamic — target varies at runtime",
                    }
                )
                continue

            cross_flow_edges.append((f"{current_flow.flow_id}::{action.action_id}", target_flow_id))
            if target_flow_id not in visited:
                pending_flows.append(all_flows[target_flow_id])

    for source_key, target_flow_id in cross_flow_edges:
        target_entry = graph.entry_points.get(target_flow_id)
        if target_entry:
            graph.adjacency.setdefault(source_key, []).append(target_entry)
