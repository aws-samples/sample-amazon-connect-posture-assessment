"""
Tests for journey.path_enumerator.enumerate_journeys.

Regression coverage for two bugs found in review:

1. Paths that hit max_depth were dropped entirely (`continue` with
   nothing recorded). Any flow deep/branchy enough to need the depth cap
   produced ZERO journeys for that branch — a false negative, since
   security/containment/dead-end checks downstream never saw that path
   at all. Fixed to record a "truncated" terminal path instead of
   silently discarding it.

2. A cross-flow action (TransferToFlow/TransferContactToFlow/
   InvokeFlowModule) with no outgoing super-graph edge was labeled
   terminal_type="disconnect", reason="dead_end" — but no edge exists
   there specifically BECAUSE super_graph.build_super_graph couldn't
   statically resolve a dynamic/attribute-based transfer target, not
   because the caller's journey actually dead-ends. That fabricated a
   real "journey-res-001 Dead-End Caller Path" HIGH finding for what is
   often just normal dynamic routing. Fixed to label these
   "unresolved_transfer" instead of "disconnect"/"dead_end".
"""

import pytest

from amazon_connect_assessment.journey.journey_scorer import score_journeys
from amazon_connect_assessment.journey.models import (
    JourneyNode,
    PhoneNumberEntry,
    SuperGraph,
    TierAssignment,
)
from amazon_connect_assessment.journey.path_enumerator import (
    MAX_PATH_DEPTH,
    enumerate_journeys,
    enumerate_journeys_with_completeness,
)
from amazon_connect_assessment.journey.renderer import flow_to_diagram_payload
from amazon_connect_assessment.journey.super_graph import build_super_graph
from amazon_connect_assessment.parsers import ContactFlowParser


def _node(flow_id, action_id, action_type, parameters=None) -> JourneyNode:
    return JourneyNode(
        flow_id=flow_id,
        flow_name=f"flow-{flow_id}",
        action_id=action_id,
        action_type=action_type,
        parameters=parameters or {},
    )


def _phone_entry(number, flow_id):
    return PhoneNumberEntry(
        phone_number=number,
        number_type="DID",
        country_code="US",
        contact_flow_id=flow_id,
    )


@pytest.mark.parametrize(
    ("action_type", "queue_id"),
    [
        ("TransferContactToQueue", None),
        ("DequeueContactAndTransferToQueue", "12345678-1234-5678-9012-123456789012"),
    ],
    ids=["initial-queue", "queue-to-queue"],
)
def test_queue_transfer_enumerates_success_and_both_fallbacks(action_type, queue_id):
    flow = ContactFlowParser().parse(
        {
            "Identifier": "f1",
            "Name": "Support",
            "StartAction": "queue",
            "Actions": [
                {
                    "Identifier": "queue",
                    "Type": action_type,
                    "Parameters": {"QueueId": queue_id} if queue_id else {},
                    "Transitions": {
                        "NextAction": "",
                        "Errors": [
                            {"NextAction": "overflow", "ErrorType": "QueueAtCapacity"},
                            {"NextAction": "end", "ErrorType": "NoMatchingError"},
                        ],
                    },
                },
                {
                    "Identifier": "overflow",
                    "Type": "MessageParticipant",
                    "Transitions": {"NextAction": "end"},
                },
                {"Identifier": "end", "Type": "DisconnectParticipant"},
            ],
        }
    )
    graph = build_super_graph({"f1": flow}, [TierAssignment("f1", "Support", "tier1_did", "test")])
    entries = [_phone_entry("+18005551212", "f1")]

    journeys, complete, limitations = enumerate_journeys_with_completeness(graph, entries)
    assert {
        (path.terminal_type, tuple(node.action_id for node in path.nodes)) for path in journeys
    } == {
        ("agent_queue", ("queue",)),
        ("disconnect", ("queue", "end")),
        ("disconnect", ("queue", "overflow", "end")),
    }
    (queued,) = [path for path in journeys if path.terminal_type == "agent_queue"]
    assert queued.terminal_details["queue"] == (queue_id or "unknown")
    assert complete and not limitations

    journeys, complete, limitations = enumerate_journeys_with_completeness(
        graph, entries, max_paths=1
    )
    assert [path.terminal_type for path in journeys] == ["agent_queue"]
    assert not complete
    assert limitations == ["per-entry path limit 1 reached"]


def test_shared_successor_is_enumerated_once_per_preceding_path():
    flow = ContactFlowParser().parse(
        {
            "Identifier": "f1",
            "Name": "Support",
            "StartAction": "branch",
            "Actions": [
                {
                    "Identifier": "branch",
                    "Type": "Compare",
                    "Parameters": {"ComparisonValue": "$.Attributes.skipMessage"},
                    "Transitions": {
                        "NextAction": "message",
                        "Conditions": [
                            {
                                "NextAction": "end",
                                "Condition": {"Operator": "Equals", "Operands": ["skip"]},
                            }
                        ],
                    },
                },
                {
                    "Identifier": "message",
                    "Type": "MessageParticipant",
                    "Parameters": {"Text": "Thank you for calling support."},
                    "Transitions": {
                        "NextAction": "end",
                        "Errors": [{"NextAction": "end", "ErrorType": "NoMatchingError"}],
                    },
                },
                {"Identifier": "end", "Type": "DisconnectParticipant"},
            ],
        }
    )
    graph = build_super_graph({"f1": flow}, [TierAssignment("f1", "Support", "tier1_did", "test")])

    journeys, complete, limitations = enumerate_journeys_with_completeness(
        graph, [_phone_entry("+18005551212", "f1")], max_paths=2
    )

    assert sorted(tuple(node.action_id for node in path.nodes) for path in journeys) == [
        ("branch", "end"),
        ("branch", "message", "end"),
    ]
    assert complete and not limitations


@pytest.mark.parametrize(
    ("action_type", "destination_key", "resume_value", "resumes"),
    [
        ("TransferParticipantToThirdParty", "ThirdPartyPhoneNumber", "True", True),
        ("TransferParticipantToThirdParty", "ThirdPartyPhoneNumber", None, True),
        ("TransferParticipantToThirdParty", "ThirdPartyPhoneNumber", "False", False),
        ("TransferContactToPhoneNumber", "PhoneNumber", "True", True),
        ("TransferToPhoneNumber", "PhoneNumber", None, False),
    ],
)
def test_phone_transfer_preserves_error_branches_and_honors_resume_mode(
    action_type, destination_key, resume_value, resumes
):
    destination = "+12065550100"
    parameters = {destination_key: destination}
    if resume_value is not None:
        parameters["ContinueFlowExecution"] = resume_value
    errors = [{"NextAction": "error", "ErrorType": "NoMatchingError"}]
    if resumes:
        errors.extend(
            [
                {"NextAction": "failure", "ErrorType": "CallFailed"},
                {"NextAction": "timeout", "ErrorType": "ConnectionTimeLimitExceeded"},
            ]
        )
    flow = ContactFlowParser().parse(
        {
            "Identifier": "f1",
            "Name": "Partner support",
            "StartAction": "transfer",
            "Actions": [
                {
                    "Identifier": "transfer",
                    "Type": action_type,
                    "Parameters": parameters,
                    "Transitions": {"NextAction": "resume", "Errors": errors},
                },
                {"Identifier": "resume", "Type": "TransferContactToQueue"},
                {"Identifier": "error", "Type": "DisconnectParticipant"},
                {"Identifier": "timeout", "Type": "DisconnectParticipant"},
                {"Identifier": "failure", "Type": "DisconnectParticipant"},
            ],
        }
    )
    graph = build_super_graph(
        {"f1": flow}, [TierAssignment("f1", flow.flow_name, "tier1_did", "test")]
    )
    journeys, complete, limitations = enumerate_journeys_with_completeness(
        graph, [_phone_entry("+18005551212", "f1")]
    )
    by_action = {path.nodes[-1].action_id: path for path in journeys}

    assert complete and not limitations
    assert by_action["error"].terminal_type == "disconnect"
    assert by_action["transfer"].terminal_type == "external_transfer"
    assert by_action["transfer"].terminal_details["phone_number"] == destination
    if resumes:
        assert set(by_action) == {"transfer", "resume", "error", "timeout", "failure"}
        assert by_action["resume"].terminal_type == "agent_queue"
    else:
        assert set(by_action) == {"transfer", "error"}


@pytest.mark.parametrize(
    ("next_action", "errors", "expected"),
    [
        ("end", True, {"end": ("disconnect", True), "fallback": ("agent_queue", False)}),
        (None, True, {"schedule": ("callback", True), "fallback": ("agent_queue", False)}),
        (None, False, {"schedule": ("callback", True)}),
        ("unavailable", True, {"fallback": ("agent_queue", False)}),
    ],
    ids=["continuation", "terminal-with-fallback", "terminal", "unavailable-continuation"],
)
def test_callback_creation_and_number_setting_have_distinct_outcomes(next_action, errors, expected):
    flow = ContactFlowParser().parse(
        {
            "Identifier": "f1",
            "Name": "Support callback",
            "StartAction": "set-number",
            "Actions": [
                {
                    "Identifier": "set-number",
                    "Type": "UpdateContactCallbackNumber",
                    "Parameters": {"CallbackNumber": "$.CustomerEndpoint.Address"},
                    "Transitions": {"NextAction": "schedule"},
                },
                {
                    "Identifier": "schedule",
                    "Type": "CreateCallbackContact",
                    "Parameters": {
                        "InitialCallDelaySeconds": 10,
                        "MaximumConnectionAttempts": 1,
                        "RetryDelaySeconds": 30,
                    },
                    "Transitions": {
                        **({"NextAction": next_action} if next_action else {}),
                        "Errors": [{"NextAction": "fallback", "ErrorType": "NoMatchingError"}]
                        if errors
                        else [],
                    },
                },
                {"Identifier": "end", "Type": "DisconnectParticipant"},
                {"Identifier": "fallback", "Type": "TransferContactToQueue"},
            ],
        }
    )
    graph = build_super_graph({"f1": flow}, [TierAssignment("f1", "Support", "tier1_did", "test")])
    journeys, complete, limitations = enumerate_journeys_with_completeness(
        graph, [_phone_entry("+18005551212", "f1")]
    )
    scores = score_journeys(journeys, {})

    assert {
        path.nodes[-1].action_id: (
            path.terminal_type,
            scores[path.path_hash].has_callback_offering,
        )
        for path in journeys
    } == expected
    assert not any(path.terminal_details.get("reason") == "dead_end" for path in journeys)
    if next_action == "unavailable":
        assert not complete
        assert limitations == ["callback creation has no readable continuation"]
    else:
        assert complete and not limitations
    diagram_html, _ = flow_to_diagram_payload(flow)
    assert "Requests a callback" in diagram_html


class TestDeepPathTruncation:
    def test_path_exceeding_max_depth_is_recorded_not_dropped(self):
        """
        Build a straight-line chain of MessageParticipant nodes longer
        than max_depth, with no terminal action anywhere in the chain.
        Before the fix this produced ZERO journeys. After the fix it
        must produce exactly one journey with terminal_type="truncated".
        """
        graph = SuperGraph()
        chain_length = 10
        for i in range(chain_length):
            key = f"f1::a{i}"
            graph.nodes[key] = _node("f1", f"a{i}", "MessageParticipant")
            if i > 0:
                graph.adjacency.setdefault(f"f1::a{i - 1}", []).append(key)
        graph.entry_points["f1"] = "f1::a0"

        entries = [_phone_entry("+18005551212", "f1")]
        journeys = enumerate_journeys(graph, entries, max_depth=5)

        assert len(journeys) == 1
        assert journeys[0].terminal_type == "truncated"
        assert journeys[0].terminal_details["reason"] == "max_depth_exceeded"
        # Recorded path length should be capped near the depth bound, not
        # the full 10-node chain.
        assert len(journeys[0].nodes) <= 6

    def test_default_max_depth_constant_unchanged(self):
        # Sanity check that the public constant is still 50 — a
        # regression here would silently change behavior across the
        # whole journey mapping pipeline.
        assert MAX_PATH_DEPTH == 50

    def test_short_path_under_depth_limit_is_unaffected(self):
        graph = SuperGraph()
        graph.nodes["f1::a0"] = _node("f1", "a0", "MessageParticipant")
        graph.nodes["f1::a1"] = _node("f1", "a1", "DisconnectParticipant")
        graph.adjacency["f1::a0"] = ["f1::a1"]
        graph.entry_points["f1"] = "f1::a0"

        entries = [_phone_entry("+18005551212", "f1")]
        journeys = enumerate_journeys(graph, entries, max_depth=50)

        assert len(journeys) == 1
        assert journeys[0].terminal_type == "disconnect"
        assert journeys[0].terminal_details.get("reason") != "max_depth_exceeded"


class TestUnresolvedTransferNotMislabeledAsDeadEnd:
    def test_cross_flow_action_with_no_edge_is_unresolved_not_dead_end(self):
        """
        A TransferToFlow node with no outgoing super-graph edge (because
        the target was a dynamic attribute reference super_graph
        couldn't resolve) must be labeled "unresolved_transfer", never
        "disconnect"/"dead_end".
        """
        graph = SuperGraph()
        graph.nodes["f1::a0"] = _node(
            "f1", "a0", "TransferToFlow", parameters={"ContactFlowId": "$.Attributes.NextFlow"}
        )
        # Deliberately no adjacency entry for f1::a0 — this is the
        # "couldn't resolve" case.
        graph.entry_points["f1"] = "f1::a0"

        entries = [_phone_entry("+18005551212", "f1")]
        journeys = enumerate_journeys(graph, entries)

        assert len(journeys) == 1
        assert journeys[0].terminal_type == "unresolved_transfer"
        assert journeys[0].terminal_type != "disconnect"
        assert journeys[0].terminal_details["reason"] == "dynamic_transfer_target"

    def test_transfer_contact_to_flow_also_treated_as_unresolved(self):
        graph = SuperGraph()
        graph.nodes["f1::a0"] = _node("f1", "a0", "TransferContactToFlow")
        graph.entry_points["f1"] = "f1::a0"

        entries = [_phone_entry("+18005551212", "f1")]
        journeys = enumerate_journeys(graph, entries)

        assert journeys[0].terminal_type == "unresolved_transfer"

    def test_invoke_flow_module_also_treated_as_unresolved(self):
        graph = SuperGraph()
        graph.nodes["f1::a0"] = _node("f1", "a0", "InvokeFlowModule")
        graph.entry_points["f1"] = "f1::a0"

        entries = [_phone_entry("+18005551212", "f1")]
        journeys = enumerate_journeys(graph, entries)

        assert journeys[0].terminal_type == "unresolved_transfer"

    def test_genuine_dead_end_is_still_labeled_disconnect(self):
        """
        A non-cross-flow action with no outgoing edge and no recognized
        terminal type IS a real dead end and must keep the
        disconnect/dead_end label — the fix narrows the exception to
        cross-flow actions only, it doesn't remove dead-end detection
        entirely.
        """
        graph = SuperGraph()
        graph.nodes["f1::a0"] = _node("f1", "a0", "SetContactAttributes")
        graph.entry_points["f1"] = "f1::a0"

        entries = [_phone_entry("+18005551212", "f1")]
        journeys = enumerate_journeys(graph, entries)

        assert journeys[0].terminal_type == "disconnect"
        assert journeys[0].terminal_details["reason"] == "dead_end"

    def test_unresolved_transfer_paths_are_excluded_from_dead_end_scoring(self):
        # journey_scorer's dead-end deficiency check filters on
        # terminal_type == "disconnect" AND reason == "dead_end" — an
        # "unresolved_transfer" path must not match that filter.
        from amazon_connect_assessment.journey.journey_scorer import score_journeys

        graph = SuperGraph()
        graph.nodes["f1::a0"] = _node("f1", "a0", "TransferToFlow")
        graph.entry_points["f1"] = "f1::a0"
        entries = [_phone_entry("+18005551212", "f1")]
        journeys = enumerate_journeys(graph, entries)

        scores = score_journeys(journeys, config={})
        j = journeys[0]
        score = scores[j.path_hash]
        assert "⚠️ Dead-end disconnect" not in score.deficiencies


def test_journey_enumerator_cycle_with_exit_keeps_complete_result_expected_result():
    # Arrange
    graph = SuperGraph(
        nodes={
            "f1::a": _node("f1", "a", "MessageParticipant"),
            "f1::b": _node("f1", "b", "MessageParticipant"),
            "f1::exit": _node("f1", "exit", "DisconnectParticipant"),
        },
        adjacency={"f1::a": ["f1::b"], "f1::b": ["f1::a", "f1::exit"]},
        entry_points={"f1": "f1::a"},
    )

    # Act
    journeys, complete, limitations = enumerate_journeys_with_completeness(
        graph, [_phone_entry("+18005551212", "f1")]
    )

    # Assert
    assert complete is True
    assert [journey.terminal_type for journey in journeys] == ["disconnect"]
    assert limitations == [
        "loop-back edges pruned: 1; cycles were present but ordinary node revisits were not "
        "enumerated"
    ]


def test_journey_enumerator_cycle_with_defect_preserves_dead_end_expected_result():
    # Arrange
    graph = SuperGraph(
        nodes={
            "f1::a": _node("f1", "a", "MessageParticipant"),
            "f1::b": _node("f1", "b", "MessageParticipant"),
            "f1::defect": _node("f1", "defect", "SetContactAttributes"),
        },
        adjacency={"f1::a": ["f1::b"], "f1::b": ["f1::a", "f1::defect"]},
        entry_points={"f1": "f1::a"},
    )

    # Act
    journeys, complete, limitations = enumerate_journeys_with_completeness(
        graph, [_phone_entry("+18005551212", "f1")]
    )

    # Assert
    assert complete is True
    assert journeys[0].terminal_type == "disconnect"
    assert journeys[0].terminal_details["reason"] == "dead_end"
    assert limitations[0].startswith("loop-back edges pruned: 1")


def test_journey_enumerator_missing_entry_point_marks_incomplete_expected_result():
    # Arrange
    graph = SuperGraph()
    entries = [_phone_entry("+18005551212", "missing-flow")]

    # Act
    journeys, complete, limitations = enumerate_journeys_with_completeness(graph, entries)

    # Assert
    assert journeys == []
    assert complete is False
    assert limitations == ["contact flow missing-flow is missing a graph entry point"]


def test_journey_enumerator_unresolved_transfer_marks_incomplete_expected_result():
    # Arrange
    graph = SuperGraph(
        nodes={"f1::a": _node("f1", "a", "TransferToFlow")},
        entry_points={"f1": "f1::a"},
    )

    # Act
    journeys, complete, limitations = enumerate_journeys_with_completeness(
        graph, [_phone_entry("+18005551212", "f1")]
    )

    # Assert
    assert journeys[0].terminal_type == "unresolved_transfer"
    assert complete is False
    assert limitations == ["unresolved dynamic transfer target"]
