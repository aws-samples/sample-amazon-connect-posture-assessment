"""Parse contact-flow content and record the scope of findings based on it."""

from dataclasses import dataclass, field
from typing import Any

from ..models import CheckStatus, ContactFlow, ContactFlowGraph, Finding
from ..parsers import ContactFlowParser
from .base import BaseCheck, CheckContext

_PARSER = ContactFlowParser()


def parse_flow(flow: ContactFlow, *, require_entry: bool = False) -> ContactFlowGraph | None:
    content = flow.content
    if not isinstance(content, dict):
        return None
    actions = content.get("Actions")
    if not isinstance(actions, list) or not actions:
        return None
    try:
        graph = _PARSER.parse(content)
    except (AttributeError, TypeError, ValueError):
        return None
    # The permissive parser can drop missing or duplicate action identifiers.
    if len(graph.actions) != len(actions) or any(
        not isinstance(action.action_id, str)
        or not isinstance(action.action_type, str)
        or not action.action_type
        or not isinstance(action.parameters, dict)
        for action in graph.actions.values()
    ):
        return None
    if require_entry and (
        not isinstance(graph.entry_point_id, str) or graph.entry_point_id not in graph.actions
    ):
        return None
    return graph


def static_lambda_reference(parameters: dict[str, Any]) -> str | None:
    """Resolve a static Lambda ARN or name from supported Connect export shapes."""
    value = parameters.get("FunctionArn", parameters.get("LambdaFunctionARN"))
    while isinstance(value, dict):
        if value.get("Type") in ("Attribute", "UserDefined", "System"):
            return None
        value = value.get("Value", value.get("StaticValue"))

    if not isinstance(value, str):
        return None
    reference = value.strip()
    if not reference or reference.startswith(("$.", "$[")):
        return None
    return reference


@dataclass
class FlowParseCoverage:
    flows_analyzed: int = 0
    unanalyzed_flows: list[dict[str, str]] = field(default_factory=list)

    def parse(self, flow: ContactFlow, *, require_entry: bool = False) -> ContactFlowGraph | None:
        graph = parse_flow(flow, require_entry=require_entry)
        if graph is None:
            reason = "flow content parse failed" if flow.content else "flow content unavailable"
            self.unanalyzed_flows.append({"flow": flow.name, "flow_id": flow.id, "reason": reason})
        else:
            self.flows_analyzed += 1
        return graph

    def evidence(self) -> dict[str, Any]:
        return {
            "flows_discovered": self.flows_analyzed + len(self.unanalyzed_flows),
            "flows_analyzed": self.flows_analyzed,
            "flows_unanalyzed": len(self.unanalyzed_flows),
            "unanalyzed_flows": self.unanalyzed_flows,
            "analysis_complete": not self.unanalyzed_flows,
        }

    def note(self) -> str:
        if not self.unanalyzed_flows:
            return ""
        return f" Contact flow analysis was incomplete for {len(self.unanalyzed_flows)} flow(s)."

    def skipped_finding(
        self, check: BaseCheck, context: CheckContext, evidence: dict[str, Any]
    ) -> Finding:
        return check.create_finding(
            status=CheckStatus.SKIPPED,
            resource_id=context.instance.instance_id,
            resource_type="ContactFlow",
            description=(
                "Skipped: contact flow content could not be parsed for "
                f"{len(self.unanalyzed_flows)} of "
                f"{self.flows_analyzed + len(self.unanalyzed_flows)} discovered flow(s)."
            ),
            evidence=evidence,
            context=context,
        )
