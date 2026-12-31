"""
Tests for cost optimization checks (Tasks 8, 9, 10 / Requirements 13-16, 28-32, 40-41).
"""

import pytest

import amazon_connect_assessment.checks.cost_intelligence_checks as cost_intelligence_checks
from amazon_connect_assessment.aws_client_factory import AWSClientFactory
from amazon_connect_assessment.checks.cost_containment_checks import (
    IVRToAgentDataContinuityCheck,
    QueueWaitTimeCheck,
    RepeatContactFCRCheck,
    SelfServiceContainmentCheck,
    register_cost_containment_checks,
)
from amazon_connect_assessment.checks.cost_intelligence_checks import (
    HoursOfOperationMismatchCheck,
    PremiumFeaturesCostCheck,
    UnusedPhoneNumbersCheck,
    UsageMetricsCheck,
    register_cost_intelligence_checks,
)
from amazon_connect_assessment.checks.registration import register_all_checks
from amazon_connect_assessment.checks.registry import CheckRegistry
from amazon_connect_assessment.cost.cost_estimator import (
    estimate_containment_savings,
    estimate_inbound_hold_telephony_cost,
    estimate_unused_numbers_cost,
)
from amazon_connect_assessment.models import CheckStatus, ContactFlow, FindingDisposition
from amazon_connect_assessment.score_policy import compute_scored_control_counts
from tests.conftest import build_action, build_contact_flow


def _wire(factory):
    factory.is_access_denied = AWSClientFactory.is_access_denied


def _instance_with_flow(instance, flow_json, name="TestFlow"):
    instance.contact_flows = [
        ContactFlow(
            id="f1",
            arn="arn:...:flow/f1",
            name=name,
            type="CONTACT_FLOW",
            state="ACTIVE",
            content=flow_json,
        )
    ]
    return instance


# --- Task 8: cost intelligence checks ---


def test_cost_inventory_direct_constructors_use_informational_disposition():
    # Arrange
    check_types = [
        UnusedPhoneNumbersCheck,
        PremiumFeaturesCostCheck,
        HoursOfOperationMismatchCheck,
    ]

    # Act
    dispositions = [check_type().disposition for check_type in check_types]

    # Assert
    assert dispositions == [FindingDisposition.INFORMATIONAL] * len(check_types)


def test_usage_metrics_check_uses_manual_review_disposition():
    assert UsageMetricsCheck().disposition == FindingDisposition.MANUAL_REVIEW


@pytest.mark.parametrize(
    ("check_id", "metric"),
    [
        ("cost-occupancy-001", "AGENT_OCCUPANCY"),
        ("cost-acw-001", "AVG_AFTER_CONTACT_WORK_TIME"),
    ],
)
def test_historical_staffing_guidance_is_skipped_and_non_scoring(
    make_check_context, check_id, metric
):
    registry = CheckRegistry()
    register_all_checks(registry, check_ids={check_id}, skip_flow_analysis=True)
    context = make_check_context(aws_client_factory=object())

    finding = registry.get_check(check_id).safe_execute(context)

    assert finding.status is CheckStatus.SKIPPED
    assert finding.disposition is FindingDisposition.INFORMATIONAL
    assert compute_scored_control_counts([finding]) == (0, 0)
    assert finding.evidence["metric"] == metric
    assert finding.evidence["recommendation"]


@pytest.mark.parametrize(
    "check_type, expected_operation",
    [
        (UsageMetricsCheck, "cloudwatch:GetMetricStatistics"),
        (UnusedPhoneNumbersCheck, "connect:ListPhoneNumbersV2"),
        (HoursOfOperationMismatchCheck, "connect:ListHoursOfOperations"),
    ],
)
def test_cost_inventory_non_access_api_error_returns_skipped(
    check_type, expected_operation, make_check_context, mock_aws_client_factory
):
    # Arrange
    _wire(mock_aws_client_factory)
    mock_aws_client_factory.call_api_with_resilience.side_effect = RuntimeError(
        "transient read failure"
    )

    # Act
    finding = check_type().execute(make_check_context())

    # Assert
    assert finding.status == CheckStatus.SKIPPED
    assert finding.evidence["analysis_complete"] is False
    assert finding.evidence["operation"] == expected_operation
    assert finding.evidence["error_type"] == "RuntimeError"
    assert finding.evidence["error_code"] is None


@pytest.mark.parametrize(
    "check_type, response_key, item, count_key",
    [
        (
            UnusedPhoneNumbersCheck,
            "ListPhoneNumbersSummaryList",
            {"PhoneNumberCountryCode": "US", "PhoneNumberType": "DID"},
            "phone_count",
        ),
        (
            HoursOfOperationMismatchCheck,
            "HoursOfOperationSummaryList",
            {"Name": "Weekend"},
            "hours_of_operation_count",
        ),
    ],
)
def test_cost_inventory_collects_subsequent_pages(
    check_type, response_key, item, count_key, make_check_context, mock_aws_client_factory
):
    _wire(mock_aws_client_factory)
    mock_aws_client_factory.call_api_with_resilience.side_effect = [
        {response_key: [], "NextToken": "next"},
        {response_key: [item]},
    ]

    finding = check_type().execute(make_check_context())

    assert finding.status == CheckStatus.PASS
    assert finding.evidence[count_key] == 1
    assert mock_aws_client_factory.call_api_with_resilience.call_args.kwargs["NextToken"] == "next"


def test_phone_holding_cost_prices_only_us_did(make_check_context, mock_aws_client_factory):
    _wire(mock_aws_client_factory)
    mock_aws_client_factory.call_api_with_resilience.return_value = {
        "ListPhoneNumbersSummaryList": [
            {"PhoneNumberCountryCode": "US", "PhoneNumberType": "DID"},
            {"PhoneNumberCountryCode": "US", "PhoneNumberType": "TOLL_FREE"},
            {"PhoneNumberCountryCode": "GB", "PhoneNumberType": "DID"},
            {},
        ]
    }

    finding = UnusedPhoneNumbersCheck().execute(make_check_context())

    assert finding.evidence["phone_count"] == 4
    assert finding.evidence["unpriced_number_count"] == 3
    assert finding.evidence["reference_monthly_holding_cost_usd"] == 0.90


class TestUsageMetricsCheck:
    def test_no_datapoints_fails(self, make_check_context, mock_aws_client_factory):
        _wire(mock_aws_client_factory)
        mock_aws_client_factory.call_api_with_resilience.return_value = {"Datapoints": []}
        finding = UsageMetricsCheck().execute(make_check_context())
        assert finding.status == CheckStatus.FAIL
        assert "unused" in finding.description.lower()

    def test_datapoints_present_passes(self, make_check_context, mock_aws_client_factory):
        _wire(mock_aws_client_factory)
        mock_aws_client_factory.call_api_with_resilience.return_value = {
            "Datapoints": [{"Maximum": 10, "Average": 5}]
        }
        finding = UsageMetricsCheck().execute(make_check_context())
        assert finding.status == CheckStatus.PASS

    def test_zero_peak_requires_review(self, make_check_context, mock_aws_client_factory):
        _wire(mock_aws_client_factory)
        mock_aws_client_factory.call_api_with_resilience.return_value = {
            "Datapoints": [{"Maximum": 0, "Average": 0}]
        }

        finding = UsageMetricsCheck().execute(make_check_context())

        assert finding.status == CheckStatus.FAIL
        assert finding.evidence["peak_concurrent"] == 0
        assert "zero peak voice concurrency" in finding.description

    def test_query_carries_the_metric_group_dimension(
        self, make_check_context, mock_aws_client_factory
    ):
        # CloudWatch keys ConcurrentCalls on InstanceId *and* MetricGroup, and
        # matches a metric only on its full dimension set. Querying InstanceId
        # alone matches nothing and returns no datapoints, which this check would
        # misread as "unused" on every active instance — the regression pinned
        # here is the missing MetricGroup=VoiceCalls dimension.
        _wire(mock_aws_client_factory)
        mock_aws_client_factory.call_api_with_resilience.return_value = {
            "Datapoints": [{"Maximum": 10, "Average": 5}]
        }
        UsageMetricsCheck().execute(make_check_context())
        dimensions = mock_aws_client_factory.call_api_with_resilience.call_args.kwargs["Dimensions"]
        assert {"Name": "MetricGroup", "Value": "VoiceCalls"} in dimensions
        assert any(d["Name"] == "InstanceId" for d in dimensions)


class TestPremiumFeaturesCostCheck:
    def test_premium_feature_enablement_inventory_passes_expected_result(
        self, make_check_context, mock_aws_client_factory
    ):
        # Arrange
        _wire(mock_aws_client_factory)
        mock_aws_client_factory.call_api_with_resilience.return_value = {
            "Attribute": {"Value": "true"}
        }

        # Act
        finding = PremiumFeaturesCostCheck().execute(make_check_context())

        # Assert
        assert finding.status == CheckStatus.PASS
        assert finding.evidence["features_enabled"] == ["CONTACT_LENS"]
        assert "enablement alone does not create charges" in finding.description.lower()

    def test_partial_premium_feature_read_is_skipped_expected_result(
        self, make_check_context, mock_aws_client_factory, monkeypatch
    ):
        # Arrange
        _wire(mock_aws_client_factory)
        monkeypatch.setitem(
            cost_intelligence_checks._PREMIUM_FEATURES,
            "TEST_FEATURE",
            {"label": "Test feature", "billing": "for test usage"},
        )

        def _attribute_read(client, operation, service, **kwargs):
            if kwargs["AttributeType"] == "CONTACT_LENS":
                return {"Attribute": {"Value": "true"}}
            raise RuntimeError("transient read failure")

        mock_aws_client_factory.call_api_with_resilience.side_effect = _attribute_read

        # Act
        finding = PremiumFeaturesCostCheck().execute(make_check_context())

        # Assert
        assert finding.status == CheckStatus.SKIPPED
        assert finding.evidence["features_enabled"] == ["CONTACT_LENS"]
        assert finding.evidence["features_undetermined"] == ["TEST_FEATURE"]
        assert finding.evidence["analysis_complete"] is False

    def test_no_features_passes(self, make_check_context, mock_aws_client_factory):
        _wire(mock_aws_client_factory)
        mock_aws_client_factory.call_api_with_resilience.return_value = {
            "Attribute": {"Value": "false"}
        }
        finding = PremiumFeaturesCostCheck().execute(make_check_context())
        assert finding.status == CheckStatus.PASS

    def test_only_probes_contact_lens_not_wisdom_or_cases(
        self, make_check_context, mock_aws_client_factory
    ):
        """
        Regression test: WISDOM and CASES are not valid AttributeType
        enum members for connect:DescribeInstanceAttribute — only
        CONTACT_LENS is real. The check used to probe all three; the two
        invalid ones always raised, got swallowed by a bare `except
        Exception`, and permanently reported as "disabled" regardless of
        actual state. Assert the check only ever calls
        DescribeInstanceAttribute with AttributeType=CONTACT_LENS.
        """
        _wire(mock_aws_client_factory)
        seen_attribute_types = []

        def _side_effect(client, op_name, service, **kwargs):
            if op_name == "describe_instance_attribute":
                seen_attribute_types.append(kwargs.get("AttributeType"))
            return {"Attribute": {"Value": "false"}}

        mock_aws_client_factory.call_api_with_resilience.side_effect = _side_effect
        PremiumFeaturesCostCheck().execute(make_check_context())

        assert seen_attribute_types == ["CONTACT_LENS"]
        assert "WISDOM" not in seen_attribute_types
        assert "CASES" not in seen_attribute_types

    def test_access_denied_produces_skipped_not_false_pass(
        self, make_check_context, mock_aws_client_factory
    ):
        """
        Regression test: a bare `except Exception` mapped AccessDenied on
        DescribeInstanceAttribute to "feature disabled" and returned
        PASS — indistinguishable from a genuinely-disabled feature, and
        contradicting the module's own SKIPPED-on-AccessDenied
        degradation contract used by every other check.
        """
        from botocore.exceptions import ClientError

        _wire(mock_aws_client_factory)
        mock_aws_client_factory.call_api_with_resilience.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "no"}},
            "DescribeInstanceAttribute",
        )
        finding = PremiumFeaturesCostCheck().execute(make_check_context())
        assert finding.status == CheckStatus.SKIPPED
        assert finding.status != CheckStatus.PASS


# --- Task 9: cost containment checks ---


class TestSelfServiceContainmentCheck:
    @pytest.mark.parametrize(
        ("actions", "expected_status"),
        [
            ([], CheckStatus.SKIPPED),
            ([build_action("a1", "DisconnectParticipant", {})], CheckStatus.SKIPPED),
            ([build_action("a1", "TransferToQueue", {"QueueId": "q1"})], CheckStatus.FAIL),
        ],
    )
    def test_unreadable_flow_is_excluded_from_coverage(
        self, make_check_context, sample_connect_instance, actions, expected_status
    ):
        inst = _instance_with_flow(sample_connect_instance, {"Actions": 42})
        if actions:
            inst.contact_flows.append(
                ContactFlow(
                    id="readable",
                    arn="arn:...:flow/readable",
                    name="Readable flow",
                    type="CONTACT_FLOW",
                    state="ACTIVE",
                    content=build_contact_flow(actions),
                )
            )

        finding = SelfServiceContainmentCheck().execute(make_check_context(instance=inst))

        assert finding.status is expected_status
        assert finding.evidence["flows_analyzed"] == int(bool(actions))
        assert finding.evidence["flows_unanalyzed"] == 1
        assert finding.evidence["analysis_complete"] is False

    def test_direct_queue_no_automation_fails(self, make_check_context, sample_connect_instance):
        flow = build_contact_flow([build_action("a1", "TransferToQueue", {"QueueId": "q1"})])
        inst = _instance_with_flow(sample_connect_instance, flow)
        finding = SelfServiceContainmentCheck().execute(make_check_context(instance=inst))
        assert finding.status == CheckStatus.FAIL

    def test_lex_before_queue_passes(self, make_check_context, sample_connect_instance):
        flow = build_contact_flow(
            [
                build_action("a1", "ConnectToLexBot", {"BotName": "faq"}, next_action="a2"),
                build_action("a2", "TransferToQueue", {"QueueId": "q1"}),
            ]
        )
        inst = _instance_with_flow(sample_connect_instance, flow)
        finding = SelfServiceContainmentCheck().execute(make_check_context(instance=inst))
        assert finding.status == CheckStatus.PASS


class TestQueueWaitTimeCheck:
    @pytest.mark.parametrize("has_readable_flow", [False, True])
    def test_unreadable_flows_make_queue_callback_coverage_incomplete(
        self, make_check_context, sample_connect_instance, has_readable_flow
    ):
        inst = _instance_with_flow(sample_connect_instance, {"Actions": 42})
        if has_readable_flow:
            inst.contact_flows.append(
                ContactFlow(
                    id="readable",
                    arn="arn:...:flow/readable",
                    name="Readable flow",
                    type="CONTACT_FLOW",
                    state="ACTIVE",
                    content=build_contact_flow([build_action("a1", "DisconnectParticipant", {})]),
                )
            )

        finding = QueueWaitTimeCheck().execute(make_check_context(instance=inst))

        assert finding.status is CheckStatus.SKIPPED
        assert finding.evidence["flows_unanalyzed"] == 1

    def test_readable_flow_with_no_queue_transfer_is_not_applicable(
        self, make_check_context, sample_connect_instance
    ):
        flow = build_contact_flow([build_action("a1", "DisconnectParticipant", {})])
        inst = _instance_with_flow(sample_connect_instance, flow)

        finding = QueueWaitTimeCheck().execute(make_check_context(instance=inst))

        assert finding.status is CheckStatus.NOT_APPLICABLE

    def test_queue_without_callback_fails(self, make_check_context, sample_connect_instance):
        flow = build_contact_flow([build_action("a1", "TransferToQueue", {"QueueId": "q1"})])
        inst = _instance_with_flow(sample_connect_instance, flow)
        finding = QueueWaitTimeCheck().execute(make_check_context(instance=inst))
        assert finding.status == CheckStatus.FAIL

    def test_queue_with_callback_passes(self, make_check_context, sample_connect_instance):
        flow = build_contact_flow(
            [
                build_action("a1", "CreateCallbackContact", {}, next_action="a2"),
                build_action("a2", "TransferContactToQueue", {"QueueId": "q1"}),
            ]
        )
        inst = _instance_with_flow(sample_connect_instance, flow)
        finding = QueueWaitTimeCheck().execute(make_check_context(instance=inst))
        assert finding.status == CheckStatus.PASS

    def test_queue_callback_review_skips_a_flow_with_an_unreadable_entry(
        self, make_check_context, sample_connect_instance
    ):
        flow = build_contact_flow(
            [
                build_action("a1", "CreateCallbackContact", {}, next_action="a2"),
                build_action("a2", "TransferContactToQueue", {"QueueId": "q1"}),
            ]
        )
        flow["StartAction"] = "missing"
        inst = _instance_with_flow(sample_connect_instance, flow)

        finding = QueueWaitTimeCheck().execute(make_check_context(instance=inst))

        assert finding.status == CheckStatus.SKIPPED
        assert finding.evidence["flows_unanalyzed"] == 1

    def test_setting_callback_number_without_creating_callback_requires_review(
        self, make_check_context, sample_connect_instance
    ):
        flow = build_contact_flow(
            [
                build_action("a1", "SetCallbackNumber", {}, next_action="a2"),
                build_action("a2", "DequeueContactAndTransferToQueue", {"QueueId": "q1"}),
                build_action("unreachable", "CreateCallbackContact", {}),
            ]
        )
        inst = _instance_with_flow(sample_connect_instance, flow)

        finding = QueueWaitTimeCheck().execute(make_check_context(instance=inst))

        assert finding.status == CheckStatus.FAIL
        assert finding.evidence["flows_missing_callback"] == 1


class TestRepeatContactFCRCheck:
    def test_no_detection_fails(self, make_check_context, sample_connect_instance):
        flow = build_contact_flow([build_action("a1", "MessageParticipant", {"Text": "hello"})])
        inst = _instance_with_flow(sample_connect_instance, flow)
        finding = RepeatContactFCRCheck().execute(make_check_context(instance=inst))
        assert finding.status == CheckStatus.FAIL

    def test_returning_caller_detection_passes(self, make_check_context, sample_connect_instance):
        flow = build_contact_flow(
            [
                build_action(
                    "a1",
                    "InvokeLambdaFunction",
                    {"FunctionArn": "arn:...:crm-returning-caller-lookup"},
                )
            ]
        )
        inst = _instance_with_flow(sample_connect_instance, flow)
        finding = RepeatContactFCRCheck().execute(make_check_context(instance=inst))
        assert finding.status == CheckStatus.PASS


class TestIVRToAgentDataContinuityCheck:
    @pytest.mark.parametrize("start_action", [None, "missing"])
    def test_skips_when_flow_has_no_valid_start_action(
        self, make_check_context, sample_connect_instance, start_action
    ):
        flow = build_contact_flow([build_action("a1", "TransferToQueue", {"QueueId": "q1"})])
        if start_action is None:
            del flow["StartAction"]
        else:
            flow["StartAction"] = start_action
        inst = _instance_with_flow(sample_connect_instance, flow)

        finding = IVRToAgentDataContinuityCheck().execute(make_check_context(instance=inst))

        assert finding.status is CheckStatus.SKIPPED
        assert finding.evidence["flows_analyzed"] == 0
        assert finding.evidence["flows_unanalyzed"] == 1

    def test_skips_when_flow_contents_are_unavailable(
        self, make_check_context, sample_connect_instance
    ):
        inst = _instance_with_flow(sample_connect_instance, {})

        finding = IVRToAgentDataContinuityCheck().execute(make_check_context(instance=inst))

        assert finding.status == CheckStatus.SKIPPED
        assert finding.evidence["flows_analyzed"] == 0
        assert finding.evidence["flows_unanalyzed"] == 1

    def test_inputs_not_persisted_fails(self, make_check_context, sample_connect_instance):
        flow = build_contact_flow(
            [
                build_action("a1", "GetParticipantInput", {}, next_action="a2"),
                build_action(
                    "a2",
                    "InvokeLambdaFunction",
                    {"FunctionArn": "arn:...:fn"},
                    next_action="a3",
                ),
                build_action("a3", "ConnectToLexBot", {"BotName": "x"}, next_action="a4"),
                build_action("a4", "TransferToQueue", {"QueueId": "q1"}),
            ]
        )
        inst = _instance_with_flow(sample_connect_instance, flow)
        finding = IVRToAgentDataContinuityCheck().execute(make_check_context(instance=inst))
        assert finding.status == CheckStatus.FAIL

    def test_data_persisted_passes(self, make_check_context, sample_connect_instance):
        flow = build_contact_flow(
            [
                build_action("a1", "GetParticipantInput", {}, next_action="a2"),
                build_action(
                    "a2",
                    "InvokeLambdaFunction",
                    {"FunctionArn": "arn:...:fn"},
                    next_action="a3",
                ),
                build_action(
                    "a3",
                    "UpdateContactAttributes",
                    {"Attributes": {"Reason": "x", "AcctNum": "y"}},
                    next_action="a4",
                ),
                build_action("a4", "ConnectToLexBot", {"BotName": "x"}, next_action="a5"),
                build_action("a5", "TransferToQueue", {"QueueId": "q1"}),
            ]
        )
        inst = _instance_with_flow(sample_connect_instance, flow)
        finding = IVRToAgentDataContinuityCheck().execute(make_check_context(instance=inst))
        assert finding.status == CheckStatus.PASS


# --- Task 10: cost estimator ---


class TestCostEstimator:
    def test_unused_numbers_estimate(self):
        est = estimate_unused_numbers_cost(5, "US")
        assert est.monthly_estimate_usd == 4.50  # 5 * 0.03 * 30
        assert est.confidence == "approximate"
        assert "DID" in est.calculation_basis

    def test_containment_with_volume(self):
        est = estimate_containment_savings(10000, 0.0)  # 0% containment
        assert est.monthly_estimate_usd == 60000.0  # 10000 * 6.0
        assert "deflectable" in est.calculation_basis

    def test_containment_without_volume(self):
        est = estimate_containment_savings(0, 0.5)
        assert est.confidence == "unable_to_calculate"
        assert est.monthly_estimate_usd is None

    def test_inbound_hold_telephony_cost(self):
        est = estimate_inbound_hold_telephony_cost(4.0, 1000)
        # 1000 * 4 * 0.0022 = 8.80
        assert est.monthly_estimate_usd == 8.80

    def test_inbound_hold_telephony_cost_missing_data(self):
        est = estimate_inbound_hold_telephony_cost(0, 0)
        assert est.confidence == "unable_to_calculate"


# --- Registration ---


def test_register_cost_intelligence_checks():
    registry = CheckRegistry()
    register_cost_intelligence_checks(registry)
    ids = {c.check_id for c in registry.get_all_checks()}
    assert {
        "cost-usage-metrics-001",
        "cost-unused-numbers-001",
        "cost-premium-features-001",
        "cost-hours-mismatch-001",
    } <= ids


def test_register_cost_containment_checks():
    registry = CheckRegistry()
    register_cost_containment_checks(registry)
    ids = {c.check_id for c in registry.get_all_checks()}
    assert {
        "cost-wait-time-001",
        "cost-occupancy-001",
        "cost-fcr-001",
        "cost-acw-001",
        "cost-data-continuity-001",
    } <= ids
    assert "cost-containment-001" not in ids
