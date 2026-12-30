"""Resolve authored cross-flow references against the parsed flow inventory."""

import re
from collections.abc import Mapping

from ..models import ContactFlowGraph, FlowAction

CROSS_FLOW_ACTIONS = frozenset({"TransferToFlow", "TransferContactToFlow", "InvokeFlowModule"})

_CONTACT_FLOW_ARN = re.compile(
    r"arn:aws[-a-z0-9]*:connect:[-a-z0-9]+:[0-9]+:instance/[-a-zA-Z0-9]+/"
    r"contact-flow/([-a-zA-Z0-9]+)"
)


def resolve_transfer_target(
    action: FlowAction, parsed_flows: Mapping[str, ContactFlowGraph]
) -> str | None:
    """Return the inventory key of a known static target."""
    params = action.parameters or {}
    flow_ref = params.get("ContactFlowId")
    if isinstance(flow_ref, dict):
        if flow_ref.get("Type") in ("Attribute", "UserDefined", "System"):
            return None
        flow_ref = flow_ref.get("Value")

    if isinstance(flow_ref, str):
        if flow_ref in parsed_flows:
            return flow_ref
        match = _CONTACT_FLOW_ARN.fullmatch(flow_ref)
        if match and match[1] in parsed_flows:
            return match[1]

    for key in ("FlowModuleId", "ContactFlowModuleId"):
        module_ref = params.get(key)
        if isinstance(module_ref, str) and module_ref in parsed_flows:
            return module_ref
    return None
