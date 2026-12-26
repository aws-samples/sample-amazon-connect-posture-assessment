"""
Tests for cost configuration checks and shared Connect user discovery.

Focused on the reviewer-driven changes:
- Both checks now explicitly frame their findings as operational/
  administrative observations, not cost-savings estimates -- Amazon
  Connect does not charge per security profile, routing profile, or
  queue.
- OversizedConfigurationCheck's "high contact flow count relative to
  other components" heuristic was removed entirely: AWS's own best
  practice recommends *more, smaller* modular flows, so a high flow
  count is the expected shape of a well-built instance, not a defect.
  Detection logic for the remaining ratios (security profile / routing
  profile / queue relative to users) is otherwise unchanged.
"""

from unittest.mock import Mock, call, patch

import pytest

from amazon_connect_assessment.checks.cost_optimization_checks import (
    OversizedConfigurationCheck,
    UnusedResourcesCheck,
)
from amazon_connect_assessment.cli import (
    ConfigurationManager,
    create_argument_parser,
    initialize_assessment_components,
    merge_cli_args_with_config,
)
from amazon_connect_assessment.models import (
    CheckStatus,
    ContactFlow,
    Queue,
    RoutingProfile,
    SecurityProfile,
    Severity,
    User,
)
from tests.conftest import build_action, build_contact_flow


def _user(uid, routing_profile_id=None):
    return User(
        id=uid, arn=f"arn:...:agent/{uid}", username=uid, routing_profile_id=routing_profile_id
    )


def _queue(qid):
    return Queue(id=qid, arn=f"arn:...:queue/{qid}", name=qid)


def _routing_profile(rpid):
    return RoutingProfile(id=rpid, arn=f"arn:...:routing-profile/{rpid}", name=rpid)


def _security_profile(spid):
    return SecurityProfile(
        id=spid, arn=f"arn:...:security-profile/{spid}", security_profile_name=spid
    )


def _flow(fid):
    return ContactFlow(
        id=fid,
        arn=f"arn:...:flow/{fid}",
        name=fid,
        type="CONTACT_FLOW",
        state="ACTIVE",
        content=build_contact_flow([build_action("a1", "DisconnectParticipant")]),
    )


@pytest.fixture
def user_inventory_assessment():
    def build(*, skip_flow=False, security_only=False):
        checks = ["security-data-001"]
        if not security_only:
            checks += ["cost-unused-001", "cost-inefficient-001", "cost-oversized-001"]
        args = create_argument_parser().parse_args(
            [
                "--checks",
                *checks,
                "--no-checkpoints",
                "--sequential",
                *(["--skip-flow-analysis"] if skip_flow else []),
            ]
        )
        config = ConfigurationManager().load_config()
        config["checks"] = {}
        config = merge_cli_args_with_config(args, config)
        factory = Mock()
        factory.describe_connect_instance_resilient.return_value = {"Instance": {}}
        factory.is_access_denied.return_value = False
        with patch("amazon_connect_assessment.cli.AWSClientFactory", return_value=factory):
            engine, _, _ = initialize_assessment_components(config)
        return engine, factory

    return build


@pytest.mark.parametrize(
    "user_count, unused_count, skip_flow",
    [(175, 0, False), (177, 1, True)],
)
def test_checks_share_paged_user_inventory(
    user_inventory_assessment, sample_connect_instance, user_count, unused_count, skip_flow
):
    engine, factory = user_inventory_assessment(skip_flow=skip_flow)
    instance = sample_connect_instance
    instance.identity_management_type = "SAML"
    instance.routing_profiles = [_routing_profile(f"rp{i}") for i in range(70)]
    instance.queues = [_queue(f"q{i}") for i in range(20)]
    instance.security_profiles = [_security_profile(f"sp{i}") for i in range(5)]
    instance.contact_flows = [] if skip_flow else [_flow("f1")]
    users = [
        {
            "Id": f"u{i}",
            "RoutingProfileId": f"rp{i % (70 - unused_count)}",
            "SecurityProfileIds": ["sp1"],
            "Username": f"test-user-{i}",
        }
        for i in range(user_count)
    ]
    factory.call_api_with_resilience.side_effect = [
        {"Users": users[:60], "NextToken": "page-2"},
        {"Users": users[60:]},
    ]

    engine.analyzers[0].analyze(instance)
    findings = {finding.check_id: finding for finding in engine.execute_checks(instance)}

    assert factory.call_api_with_resilience.call_args_list == [
        call(
            factory.get_connect_client.return_value,
            "search_users",
            "connect",
            InstanceId=instance.instance_id,
            MaxResults=500,
        ),
        call(
            factory.get_connect_client.return_value,
            "search_users",
            "connect",
            InstanceId=instance.instance_id,
            MaxResults=500,
            NextToken="page-2",
        ),
    ]
    unused = findings["cost-unused-001"]
    inefficient = findings["cost-inefficient-001"]
    expected_status = CheckStatus.FAIL if unused_count else CheckStatus.PASS
    assert unused.status == inefficient.status == expected_status
    assert unused.evidence["total_users"] == user_count
    assert unused.evidence.get("unused_routing_profiles", 0) == unused_count
    assert inefficient.evidence.get("unused_routing_profiles_count", 0) == unused_count
    assert inefficient.evidence["users_with_routing_assignment_ratio"] == 1.0
    assert findings["cost-oversized-001"].evidence["users_count"] == user_count
    assert "no users" not in unused.description
    assert "no contact flows" not in unused.description + inefficient.description
    assert "test-user-" not in repr(instance.user_inventory)
    security = findings["security-data-001"]
    assert security.status == CheckStatus.PASS
    assert security.evidence["users_total"] == user_count
    assert security.evidence["users_without_security_profile"] == 0


@pytest.mark.parametrize("failure", ["unavailable", "access_denied", "repeated_token"])
def test_checks_skip_incomplete_user_inventory(
    user_inventory_assessment, sample_connect_instance, failure
):
    engine, factory = user_inventory_assessment()
    first_page = {"Users": [{"Id": "u1", "RoutingProfileId": "rp1"}], "NextToken": "page-2"}
    factory.is_access_denied.return_value = failure == "access_denied"
    factory.call_api_with_resilience.side_effect = [
        first_page,
        first_page if failure == "repeated_token" else RuntimeError("request failed"),
    ]
    instance = sample_connect_instance
    instance.routing_profiles = [_routing_profile("rp1"), _routing_profile("rp2")]

    engine.analyzers[0].analyze(instance)
    findings = engine.execute_checks(instance)

    assert len(findings) == 4
    assert all(finding.status == CheckStatus.SKIPPED for finding in findings)
    assert all("connect:SearchUsers" in finding.description for finding in findings)
    assert all("unused_routing_profiles" not in finding.evidence for finding in findings)


def test_checks_use_confirmed_empty_user_inventory(
    user_inventory_assessment, sample_connect_instance
):
    engine, factory = user_inventory_assessment()
    factory.call_api_with_resilience.return_value = {"Users": []}
    sample_connect_instance.queues = [_queue("q1")]

    engine.analyzers[0].analyze(sample_connect_instance)
    findings = {
        finding.check_id: finding for finding in engine.execute_checks(sample_connect_instance)
    }

    unused = findings["cost-unused-001"]
    assert unused.status == CheckStatus.FAIL
    assert unused.evidence["total_users"] == 0
    assert "Queues configured but no users" in unused.description

    security = findings["security-data-001"]
    assert security.status == CheckStatus.PASS
    assert security.evidence["users_total"] == 0
    assert "no users configured" in security.description


def test_security_check_alone_reports_unassigned_users_from_later_page(
    user_inventory_assessment, sample_connect_instance
):
    engine, factory = user_inventory_assessment(skip_flow=True, security_only=True)
    unassigned_users = [
        {"Id": f"u{i}", "Username": f"test-user-{i}", "SecurityProfileIds": []} for i in range(12)
    ]
    factory.call_api_with_resilience.side_effect = [
        {"Users": [{"Id": "assigned", "SecurityProfileIds": ["sp1"]}], "NextToken": "page-2"},
        {"Users": unassigned_users},
    ]

    engine.analyzers[0].analyze(sample_connect_instance)
    (finding,) = engine.execute_checks(sample_connect_instance)

    assert factory.call_api_with_resilience.call_count == 2
    assert finding.status == CheckStatus.FAIL
    assert finding.evidence["users_total"] == 13
    assert finding.evidence["users_without_security_profile"] == 12
    target_ids = [user["Id"] for user in unassigned_users[:10]]
    assert finding.evidence["user_ids_without_profile"] == target_ids
    assert finding.structured_remediation.target_resources == target_ids
    assert "(+ 2 more)" in finding.description
    assert "test-user-" not in repr(finding)


def test_security_check_skips_when_security_profile_fields_are_missing(
    user_inventory_assessment, sample_connect_instance
):
    engine, factory = user_inventory_assessment()
    factory.call_api_with_resilience.return_value = {
        "Users": [{"Id": "u1", "RoutingProfileId": "rp1"}]
    }

    engine.analyzers[0].analyze(sample_connect_instance)
    findings = {
        finding.check_id: finding for finding in engine.execute_checks(sample_connect_instance)
    }

    security = findings["security-data-001"]
    assert security.status == CheckStatus.SKIPPED
    assert "security profile assignments for every user" in security.description
    assert findings["cost-unused-001"].evidence["total_users"] == 1


class TestUnusedResourcesCheck:
    def test_severity_is_low_not_medium(self):
        # Reviewer feedback: unused configuration is an operational
        # observation, not a cost driver -- downgraded from MEDIUM.
        assert UnusedResourcesCheck().severity == Severity.LOW

    def test_queues_with_no_users_fails_with_operational_framing(
        self, make_check_context, sample_connect_instance
    ):
        sample_connect_instance.queues = [_queue("q1")]
        sample_connect_instance.users = []
        finding = UnusedResourcesCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )
        assert finding.status == CheckStatus.FAIL
        # Reviewer feedback: must not imply this saves money -- Connect
        # doesn't charge per queue/profile.
        assert "not a cost-savings estimate" in finding.description
        assert "cleanup_recommendations" in finding.evidence
        assert "cost_savings_opportunities" not in finding.evidence

    def test_clean_setup_passes(self, make_check_context, sample_connect_instance):
        sample_connect_instance.users = [_user("u1", routing_profile_id="rp1")]
        sample_connect_instance.queues = [_queue("q1")]
        sample_connect_instance.routing_profiles = [_routing_profile("rp1")]
        sample_connect_instance.security_profiles = [_security_profile("sp1")]
        sample_connect_instance.contact_flows = [_flow("f1")]
        finding = UnusedResourcesCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )
        assert finding.status == CheckStatus.PASS


class TestOversizedConfigurationCheck:
    def test_high_contact_flow_count_no_longer_flagged(
        self, make_check_context, sample_connect_instance
    ):
        # Regression test: this used to fail once contact_flows exceeded
        # users + queues + routing_profiles. AWS explicitly recommends
        # building many small modular flows rather than few large ones,
        # so a high flow count must not be treated as oversizing.
        # 10 users keeps every other ratio (security/routing profile per
        # user, queue per routing profile) well under its own threshold,
        # so only the (now-removed) flow-count heuristic could fail this.
        sample_connect_instance.users = [
            _user(f"u{i}", routing_profile_id="rp1") for i in range(10)
        ]
        sample_connect_instance.queues = [_queue("q1")]
        sample_connect_instance.routing_profiles = [_routing_profile("rp1")]
        sample_connect_instance.security_profiles = [_security_profile("sp1")]
        sample_connect_instance.contact_flows = [_flow(f"f{i}") for i in range(20)]
        finding = OversizedConfigurationCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )
        assert finding.status == CheckStatus.PASS
        assert "contact_flow_to_component_ratio" not in finding.evidence

    def test_high_security_profile_ratio_fails_with_operational_framing(
        self, make_check_context, sample_connect_instance
    ):
        sample_connect_instance.users = [_user("u1")]
        sample_connect_instance.security_profiles = [_security_profile(f"sp{i}") for i in range(3)]
        finding = OversizedConfigurationCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )
        assert finding.status == CheckStatus.FAIL
        assert "not a cost-savings estimate" in finding.description
