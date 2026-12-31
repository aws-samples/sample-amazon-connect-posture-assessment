"""
Coverage test for ParallelAssessmentEngine.run_assessment() pipeline.

Mocks discover_instances and analyze_instance to exercise the full parallel
check-execution, batch processing, progress tracking, and result-generation
paths without hitting real AWS.
"""

import json
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch

import pytest
from botocore.exceptions import ClientError

from amazon_connect_assessment.analyzers.base import BaseAnalyzer
from amazon_connect_assessment.analyzers.contact_flow_analyzer import ContactFlowAnalyzer
from amazon_connect_assessment.analyzers.integration_analyzer import IntegrationAnalyzer
from amazon_connect_assessment.analyzers.security_profile_analyzer import SecurityProfileAnalyzer
from amazon_connect_assessment.checks.registration import register_all_checks
from amazon_connect_assessment.checks.registry import CheckRegistry
from amazon_connect_assessment.engine import AssessmentEngine
from amazon_connect_assessment.models import CheckStatus, ConnectInstance
from amazon_connect_assessment.parallel_engine import (
    ParallelAssessmentEngine,
    create_optimized_engine,
)
from amazon_connect_assessment.report.asff_export import export_asff
from tests.conftest import build_action, build_contact_flow


def _make_instances(n=2):
    return [
        ConnectInstance(
            instance_id=f"inst-{i}",
            instance_arn=f"arn:aws:connect:us-east-1:123456789012:instance/inst-{i}",
            identity_management_type="CONNECT_MANAGED",
            inbound_calls_enabled=True,
            outbound_calls_enabled=True,
            status="ACTIVE",
        )
        for i in range(n)
    ]


def _factory():
    factory = Mock()
    factory.is_access_denied = lambda e: False
    factory.get_connect_client.return_value = Mock()
    factory.get_cloudwatch_client.return_value = Mock()
    factory.get_s3_client.return_value = Mock()
    factory.get_client.return_value = Mock()
    factory.call_api_with_resilience.return_value = {
        "Attribute": {"Value": "false"},
        "TrafficDistributionGroupSummaryList": [],
        "ListPhoneNumbersSummaryList": [],
        "MetricAlarms": [],
        "trailList": [],
        "Datapoints": [],
        "HoursOfOperationSummaryList": [],
        "Origins": [],
        "StorageConfigs": [],
        "SecurityProfileSummaryList": [],
    }
    factory.describe_alarms_resilient.return_value = {"MetricAlarms": []}
    factory.describe_trails_resilient.return_value = {"trailList": []}
    factory.list_approved_origins_resilient.return_value = {"Origins": []}
    factory.list_instance_storage_configs_resilient.return_value = {"StorageConfigs": []}
    factory.list_security_profiles_resilient.return_value = {"SecurityProfileSummaryList": []}
    factory.list_role_policies_resilient.return_value = {"PolicyNames": []}
    factory.list_attached_role_policies_resilient.return_value = {"AttachedPolicies": []}
    factory.list_connect_instances_resilient.return_value = {"InstanceSummaryList": []}
    return factory


@pytest.mark.parametrize("engine_type", [AssessmentEngine, ParallelAssessmentEngine])
@pytest.mark.parametrize(
    ("client_region", "instance_arn", "expected_region"),
    [
        ("us-west-2", None, "us-west-2"),
        ("us-west-2", "", "us-west-2"),
        (None, "arn:aws:connect:us-east-1:123456789012:instance/inst-0", "us-east-1"),
    ],
)
def test_assessment_records_resolved_region_in_result_and_metadata(
    engine_type, client_region, instance_arn, expected_region, tmp_path
):
    factory = _factory()
    factory.region = client_region
    instances = []
    if instance_arn is not None:
        instances = _make_instances(1)
        instances[0].instance_arn = instance_arn
    engine = engine_type(
        factory,
        config={"aws": {"account_id": "123456789012", "region": None}, "skip_flow_analysis": True},
        checkpoint_dir=str(tmp_path),
    )
    engine.enable_checkpoints(False)
    register_all_checks(
        engine.check_registry, check_ids={"security-iam-001"}, skip_flow_analysis=True
    )

    with patch.object(engine, "discover_instances", return_value=instances):
        result = engine.run_assessment()

    assert result.region == expected_region
    assert result.metadata.aws_region == expected_region
    assert result.execution_errors == []
    payload = json.loads(Path(export_asff(result, str(tmp_path))).read_text(encoding="utf-8"))
    if instances:
        (finding,) = payload["Findings"]
        assert finding["ProductArn"] == (
            f"arn:aws:securityhub:{expected_region}:123456789012:product/123456789012/default"
        )
    else:
        assert payload == {"Findings": []}


@pytest.mark.parametrize("skip_flow_analysis", [False, True])
def test_empty_assessment_metadata_matches_across_engines(skip_flow_analysis):
    results = []
    for engine_type in (AssessmentEngine, ParallelAssessmentEngine):
        factory = _factory()
        factory.region = "us-east-1"
        factory.validate_credentials.return_value.is_valid = True
        factory.validate_credentials.return_value.account_id = "123456789012"
        engine = engine_type(factory, config={"skip_flow_analysis": skip_flow_analysis})
        engine.enable_checkpoints(False)
        results.append(engine.run_assessment())

    for result in results:
        assert result.account_id == result.metadata.aws_account_id == "123456789012"
        assert result.region == result.metadata.aws_region == "us-east-1"
        assert not result.findings and not result.instances and not result.journey_map_entries
        assert result.journey_map_status["reason"] == (
            "skipped_by_config" if skip_flow_analysis else "no_instances"
        )
    assert results[0].summary == results[1].summary
    assert results[0].journey_map_status == results[1].journey_map_status


@pytest.mark.parametrize("engine_type", [AssessmentEngine, ParallelAssessmentEngine])
@pytest.mark.parametrize(
    ("analyzer_type", "operation", "flag", "inventory"),
    [
        (
            SecurityProfileAnalyzer,
            "list_security_profiles",
            "security_profile_inventory_incomplete",
            "security profiles",
        ),
    ],
    ids=["security-profiles"],
)
def test_failed_inventory_page_skips_cost_check_until_inventory_can_be_read(
    engine_type, analyzer_type, operation, flag, inventory
):
    instance = _make_instances(1)[0]
    factory = _factory()
    default_response = factory.call_api_with_resilience.return_value
    second_page = Mock(side_effect=[RuntimeError("inventory page denied"), {}])

    def call_api(client, operation_name, service_name, **kwargs):
        if operation_name == operation:
            if kwargs.get("NextToken") == "page-2":
                return second_page()
            return {"NextToken": "page-2"}
        return default_response

    factory.call_api_with_resilience.side_effect = call_api
    engine = engine_type(factory, config={"skip_flow_analysis": True})
    engine.enable_checkpoints(False)
    engine.add_analyzer(analyzer_type(factory))
    register_all_checks(engine.check_registry, check_ids={"cost-inefficient-001"})

    with patch.object(engine, "discover_instances", return_value=[instance]):
        result = engine.run_assessment()

        (finding,) = result.findings
        assert finding.status == CheckStatus.SKIPPED
        assert finding.evidence["evidence_complete"] is False
        assert finding.evidence["incomplete_inventories"] == [inventory]
        assert getattr(instance, flag) is True
        assert any("inventory page denied" in error for error in result.execution_errors)

        retry = engine.run_assessment()

    (finding,) = retry.findings
    assert finding.status == CheckStatus.PASS
    assert getattr(instance, flag) is False
    assert retry.execution_errors == []
    assert second_page.call_count == 2


@pytest.mark.parametrize("engine_type", [AssessmentEngine, ParallelAssessmentEngine])
def test_failed_integration_page_is_flagged_without_skipping_cost_check(engine_type):
    # Integrations only feed cost-inefficient-001 evidence, never its verdict,
    # so an incomplete integration inventory is reported rather than skipped.
    instance = _make_instances(1)[0]
    factory = _factory()
    default_response = factory.call_api_with_resilience.return_value

    def call_api(client, operation_name, service_name, **kwargs):
        if operation_name == "list_lambda_functions":
            if kwargs.get("NextToken") == "page-2":
                raise RuntimeError("inventory page denied")
            return {"NextToken": "page-2"}
        return default_response

    factory.call_api_with_resilience.side_effect = call_api
    engine = engine_type(factory, config={"skip_flow_analysis": True})
    engine.enable_checkpoints(False)
    engine.add_analyzer(IntegrationAnalyzer(factory))
    register_all_checks(engine.check_registry, check_ids={"cost-inefficient-001"})

    with patch.object(engine, "discover_instances", return_value=[instance]):
        result = engine.run_assessment()

    (finding,) = result.findings
    assert finding.status == CheckStatus.PASS
    assert finding.evidence["integration_inventory_complete"] is False
    assert instance.integration_inventory_incomplete is True
    assert any("inventory page denied" in error for error in result.execution_errors)


class TestParallelEngineRunAssessment:
    def test_analysis_error_is_retained_when_another_instance_succeeds(self):
        failed, healthy = _make_instances()
        failure_recorded = Event()
        healthy_finished = Event()

        class Analyzer(BaseAnalyzer):
            def analyze(self, instance):
                if instance is failed:
                    raise RuntimeError("analysis failed")
                return instance

            def safe_analyze(self, instance):
                if instance is failed:
                    result = super().safe_analyze(instance)
                    failure_recorded.set()
                    assert healthy_finished.wait(timeout=5)
                    return result
                assert failure_recorded.wait(timeout=5)
                result = super().safe_analyze(instance)
                healthy_finished.set()
                return result

        factory = _factory()
        engine = ParallelAssessmentEngine(factory, max_workers=2)
        engine.add_analyzer(Analyzer(factory))
        assert len(engine._analyze_instances_parallel([failed, healthy])) == 2
        assert engine.get_execution_errors() == ["Analyzer failed for inst-0: analysis failed"]

    def test_checkpoint_restart_reanalyzes_instances_with_the_original_id(self, tmp_path):
        factory = _factory()
        engine = ParallelAssessmentEngine(factory, checkpoint_dir=str(tmp_path), max_workers=2)
        instances = _make_instances(1)
        with (
            patch.object(engine, "discover_instances", return_value=instances),
            patch.object(engine, "_analyze_instances_parallel", side_effect=KeyboardInterrupt),
            pytest.raises(KeyboardInterrupt),
        ):
            engine.run_assessment()

        assessment_id = engine._assessment_id
        engine._save_checkpoint({"phase": "checks_in_progress", "checked_instances": 1})
        resumed = ParallelAssessmentEngine(factory, checkpoint_dir=str(tmp_path), max_workers=2)
        assert resumed.has_checkpoint(assessment_id)
        with (
            patch.object(resumed, "discover_instances", return_value=instances),
            patch.object(
                resumed, "_analyze_instances_parallel", wraps=resumed._analyze_instances_parallel
            ) as analyze,
        ):
            result = resumed.resume_assessment(assessment_id)

        analyze.assert_called_once_with(instances)
        assert result.assessment_id == assessment_id
        assert not resumed.has_checkpoint(assessment_id)

    @pytest.mark.parametrize("engine_type", [AssessmentEngine, ParallelAssessmentEngine])
    @pytest.mark.parametrize("denied_operation", [None, "ListContactFlows", "DescribeContactFlow"])
    def test_flow_check_distinguishes_discovery_failure_from_empty_inventory(
        self, engine_type, denied_operation
    ):
        instance = _make_instances(1)[0]
        factory = _factory()
        if denied_operation:
            responses = []
            if denied_operation == "DescribeContactFlow":
                responses.append(
                    {"ContactFlowSummaryList": [{"Id": "f1", "Arn": "arn:flow", "Name": "Flow"}]}
                )
            responses.append(ClientError({"Error": {"Code": "AccessDenied"}}, denied_operation))
            factory.call_api_with_resilience.side_effect = responses
        engine = engine_type(factory)
        engine.enable_checkpoints(False)
        engine.add_analyzer(ContactFlowAnalyzer(factory))
        register_all_checks(engine.check_registry, check_ids={"res-flow-loops-001"})

        with patch.object(engine, "discover_instances", return_value=[instance]):
            result = engine.run_assessment()

        (finding,) = result.findings
        assert finding.instance_id == instance.instance_id
        if denied_operation:
            assert finding.status == CheckStatus.SKIPPED
            assert finding.evidence["evidence_complete"] is False
            assert any(denied_operation in error for error in result.execution_errors)
        else:
            assert finding.status == CheckStatus.PASS
            assert not result.execution_errors

    @pytest.mark.parametrize("engine_type", [AssessmentEngine, ParallelAssessmentEngine])
    @pytest.mark.parametrize("readable_flow", [False, True])
    @pytest.mark.parametrize("unreadable_content", [None, "", "{", '{"Actions": 42}', "{}"])
    def test_incomplete_flow_parse_skips_unsubstantiated_outcomes(
        self, engine_type, readable_flow, unreadable_content
    ):
        instance = _make_instances(1)[0]
        factory = _factory()
        summaries = [{"Id": "unreadable", "Arn": "arn:flow:unreadable", "Name": "Unreadable"}]
        unreadable_details = {} if unreadable_content is None else {"Content": unreadable_content}
        responses = [{"ContactFlow": unreadable_details}]
        if readable_flow:
            summaries.append({"Id": "readable", "Arn": "arn:flow:readable", "Name": "Readable"})
            content = build_contact_flow([build_action("a1", "DisconnectParticipant")])
            responses.append({"ContactFlow": {"Content": json.dumps(content)}})
        factory.call_api_with_resilience.side_effect = [
            {"ContactFlowSummaryList": summaries},
            *responses,
        ]
        coverage_check_ids = {
            "sec-toll-fraud-001",
            "sec-sensitive-data-001",
            "sec-pii-prompts-001",
            "sec-lambda-validation-001",
            "sec-excessive-agency-001",
            "res-flow-loops-001",
            "cost-fcr-001",
        }
        check_ids = coverage_check_ids | {
            "sec-prompt-inject-001",
            "cost-wait-time-001",
            "res-lambda-dependency-001",
            "ops-acxd-handoff-001",
        }
        engine = engine_type(factory)
        engine.enable_checkpoints(False)
        engine.add_analyzer(ContactFlowAnalyzer(factory))
        register_all_checks(engine.check_registry, check_ids=check_ids)

        with patch.object(engine, "discover_instances", return_value=[instance]):
            result = engine.run_assessment()

        assert {finding.check_id for finding in result.findings} == check_ids
        assert all(finding.status is CheckStatus.SKIPPED for finding in result.findings)
        assert not result.execution_errors
        assert not instance.contact_flow_inventory_incomplete
        assert result.summary.scored_control_denominator == 0
        for finding in result.findings:
            if finding.check_id in coverage_check_ids:
                assert finding.evidence["flows_discovered"] == len(summaries)
                assert finding.evidence["flows_analyzed"] == int(readable_flow)
                assert finding.evidence["flows_unanalyzed"] == 1
                assert finding.evidence["analysis_complete"] is False
                assert finding.evidence["unanalyzed_flows"][0]["flow_id"] == "unreadable"

    @pytest.mark.parametrize("engine_type", [AssessmentEngine, ParallelAssessmentEngine])
    @pytest.mark.parametrize("risky_policy", [False, True])
    def test_partial_parse_keeps_observed_findings_and_returning_caller_count(
        self, engine_type, risky_policy
    ):
        instance = _make_instances(1)[0]
        factory = _factory()
        content = build_contact_flow(
            [
                build_action(
                    "cycle",
                    "InvokeLambdaFunction",
                    {
                        "LambdaFunctionARN": {
                            "StaticValue": "arn:aws:lambda:us-east-1:123456789012:function:lookup"
                        }
                    },
                    next_action="cycle",
                ),
                build_action("hint", "MessageParticipant", {"Text": "Welcome returning caller"}),
            ]
        )
        factory.call_api_with_resilience.side_effect = [
            {
                "ContactFlowSummaryList": [
                    {"Id": "unreadable", "Arn": "arn:flow:unreadable", "Name": "Unreadable"},
                    {"Id": "readable", "Arn": "arn:flow:readable", "Name": "Readable"},
                ]
            },
            {"ContactFlow": {"Content": "{"}},
            {"ContactFlow": {"Content": json.dumps(content)}},
        ]
        factory.get_lambda_function_resilient.return_value = {
            "Configuration": {"Role": "arn:aws:iam::123456789012:role/TestRole"}
        }
        factory.list_role_policies_resilient.return_value = {"PolicyNames": ["test-policy"]}
        factory.get_role_policy_resilient.return_value = {
            "PolicyDocument": {
                "Statement": {
                    "Effect": "Allow",
                    "Action": "iam:CreateUser" if risky_policy else "logs:CreateLogStream",
                    "Resource": "*",
                }
            }
        }
        engine = engine_type(factory)
        engine.enable_checkpoints(False)
        engine.add_analyzer(ContactFlowAnalyzer(factory))
        register_all_checks(
            engine.check_registry,
            check_ids={"res-flow-loops-001", "cost-fcr-001", "sec-excessive-agency-001"},
        )

        with patch.object(engine, "discover_instances", return_value=[instance]):
            result = engine.run_assessment()

        findings = {finding.check_id: finding for finding in result.findings}
        loop = findings["res-flow-loops-001"]
        assert loop.status is CheckStatus.FAIL
        assert loop.evidence["flows_with_unbounded_loops"] == 1
        assert loop.evidence["analysis_complete"] is False
        fcr = findings["cost-fcr-001"]
        assert fcr.status is CheckStatus.SKIPPED
        assert fcr.evidence["flows_with_returning_caller_detection"] == 1
        agency = findings["sec-excessive-agency-001"]
        assert agency.status is (CheckStatus.FAIL if risky_policy else CheckStatus.SKIPPED)
        assert agency.evidence["inspection_complete"] is False
        assert agency.evidence["evaluated_identity_policies"][0]["policy_name"] == "test-policy"
        assert result.summary.scored_control_denominator == 1 + int(risky_policy)
        assert result.summary.scored_control_numerator == 0
        assert not result.execution_errors

    def test_discovery_does_not_log_zero_progress_denominator(self, caplog):
        factory = _factory()
        engine = ParallelAssessmentEngine(factory, max_workers=2, batch_size=5)
        engine.enable_checkpoints(False)
        registry = CheckRegistry()
        register_all_checks(registry, skip_flow_analysis=True)
        engine.check_registry = registry

        with caplog.at_level("INFO", logger="assessment_engine"):
            with patch.object(engine, "discover_instances", return_value=_make_instances(1)):
                with patch.object(engine, "analyze_instance", side_effect=lambda i: i):
                    engine.run_assessment()

        assert "Step 1/0" not in caplog.text
        assert "Workflow step 2/" in caplog.text

    def test_run_assessment_end_to_end(self):
        """Full pipeline: discover → analyze → check → result."""
        factory = _factory()
        instances = _make_instances(2)

        engine = ParallelAssessmentEngine(
            factory,
            config={"account_id": "123456789012", "region": "us-east-1"},
            max_workers=2,
            batch_size=5,
        )
        engine.enable_checkpoints(False)

        # Register all checks.
        registry = CheckRegistry()
        register_all_checks(registry, skip_flow_analysis=True)
        engine.check_registry = registry

        # Mock discovery and analysis to return our test instances.
        with patch.object(engine, "discover_instances", return_value=instances):
            with patch.object(engine, "analyze_instance", side_effect=lambda i: i):
                result = engine.run_assessment()

        assert result.assessment_id
        assert len(result.instances) == 2
        assert result.summary.total_checks > 0
        assert result.account_id == "123456789012"
        assert result.region == "us-east-1"

    def test_empty_instance_list(self):
        """Pipeline with no instances returns empty result."""
        factory = _factory()
        engine = ParallelAssessmentEngine(factory, max_workers=2)
        engine.enable_checkpoints(False)
        engine.check_registry = CheckRegistry()

        with patch.object(engine, "discover_instances", return_value=[]):
            result = engine.run_assessment()

        assert result.summary.total_checks == 0
        assert result.instances == []
        assert result.journey_map_status["reason"] == "no_instances"

    def test_performance_stats_populated(self):
        """Performance stats are filled after a run."""
        factory = _factory()
        instances = _make_instances(1)
        engine = ParallelAssessmentEngine(factory, max_workers=2, batch_size=5)
        engine.enable_checkpoints(False)
        registry = CheckRegistry()
        register_all_checks(registry, skip_flow_analysis=True)
        engine.check_registry = registry

        with patch.object(engine, "discover_instances", return_value=instances):
            with patch.object(engine, "analyze_instance", side_effect=lambda i: i):
                engine.run_assessment()

        stats = engine.get_performance_stats()
        assert stats["parallel_execution_stats"]["total_checks"] > 0
        assert stats["max_workers"] == 2
        assert 0 < stats["parallel_execution_stats"]["fastest_check"]
        assert engine._current_step == engine._total_steps

    def test_progress_counters_reset_between_runs(self):
        # Regression test: _completed_checks / _total_checks_planned used
        # to persist across calls to run_assessment() on the same engine
        # instance. Re-running with fewer planned checks (e.g. a smaller
        # instance list) would leave _completed_checks from the previous,
        # larger run in place, making progress percentages exceed 100% or
        # be computed against a stale denominator.
        factory = _factory()
        engine = ParallelAssessmentEngine(factory, max_workers=2, batch_size=5)
        engine.enable_checkpoints(False)
        registry = CheckRegistry()
        register_all_checks(registry, skip_flow_analysis=True)
        engine.check_registry = registry

        with patch.object(engine, "discover_instances", return_value=_make_instances(3)):
            with patch.object(engine, "analyze_instance", side_effect=lambda i: i):
                engine.run_assessment()

        first_run_completed = engine._completed_checks
        first_run_planned = engine._total_checks_planned
        assert first_run_completed == first_run_planned
        assert first_run_completed > 0

        # Re-run with a fresh assessment id but a smaller instance list.
        engine._assessment_id = None
        with patch.object(engine, "discover_instances", return_value=_make_instances(1)):
            with patch.object(engine, "analyze_instance", side_effect=lambda i: i):
                engine.run_assessment()

        # Second run's completed count must reflect only the second run,
        # not the first run's leftover count plus the second run's checks.
        assert engine._completed_checks == engine._total_checks_planned
        assert engine._total_checks_planned < first_run_planned

    def test_optimize_for_instance_count(self):
        factory = _factory()
        engine = create_optimized_engine(factory, config={}, instance_count_hint=50)
        # Register checks so optimize has a nonzero task count.
        registry = CheckRegistry()
        register_all_checks(registry, skip_flow_analysis=True)
        engine.check_registry = registry
        engine.optimize_for_instance_count(50)
        assert engine.max_workers > 1
        assert engine.batch_size > 1


def test_parallel_engine_outer_executor_exception_backfills_error_expected_result():
    # Arrange
    engine = ParallelAssessmentEngine(_factory(), max_workers=1, batch_size=1)
    engine.enable_checkpoints(False)
    registry = CheckRegistry()
    register_all_checks(
        registry,
        check_ids={"security-iam-001"},
        skip_flow_analysis=True,
    )
    engine.check_registry = registry
    instance = _make_instances(1)[0]

    # Act
    with patch.object(engine, "_execute_check_safe", side_effect=RuntimeError("outer failure")):
        emitted = engine._execute_checks_parallel([instance])
    findings = engine._finalize_findings(emitted, [instance])

    # Assert
    assert len(findings) == 1
    assert findings[0].check_id == "security-iam-001"
    assert findings[0].status == CheckStatus.ERROR
    assert "outer failure" in engine._execution_errors[0]
    assert "synthesized ERROR outcome" in engine._execution_errors[1]
