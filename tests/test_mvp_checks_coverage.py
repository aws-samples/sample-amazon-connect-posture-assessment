"""
Coverage tests for the original 3 MVP check modules that had ~11% coverage.

Exercises pass/fail paths for each of the 10 original checks using
the make_check_context fixture with varying instance configurations.
"""

import pytest

from amazon_connect_assessment.checks.cost_optimization_checks import (
    InefficientResourceAllocationCheck,
    OversizedConfigurationCheck,
    UnusedResourcesCheck,
)

# MultiAZConfigurationCheck, DisasterRecoveryConfigurationCheck, and
# FailoverMechanismCheck (from resilience_checks) were removed as noise
# generators — see that module's docstring. EncryptionConfigurationCheck and
# NetworkSecurityCheck (from security_checks) went the same way: neither
# actually verified what its name promised. Real security signal now lives in
# security_deep_checks (sec-storage-001, sec-federation-001, sec-origins-001).
from amazon_connect_assessment.checks.security_checks import (
    DataProtectionCheck,
    IAMServiceRoleCheck,
)
from amazon_connect_assessment.models import (
    CheckStatus,
    ContactFlow,
    Integration,
    Queue,
    RoutingProfile,
    SecurityProfile,
    User,
)

# --- Security checks ---


class TestIAMServiceRoleCheckOriginal:
    def test_no_role_fails(self, make_check_context, sample_connect_instance):
        sample_connect_instance.service_role = None
        f = IAMServiceRoleCheck().execute(make_check_context(instance=sample_connect_instance))
        assert f.status == CheckStatus.FAIL

    def test_invalid_arn_fails(self, make_check_context, sample_connect_instance):
        sample_connect_instance.service_role = "not-an-arn"
        f = IAMServiceRoleCheck().execute(make_check_context(instance=sample_connect_instance))
        assert f.status == CheckStatus.FAIL

    @pytest.mark.parametrize("partition", ["aws", "aws-us-gov", "aws-cn"])
    def test_iam_service_role_supported_partition_pass(
        self, partition, make_check_context, sample_connect_instance
    ):
        # Arrange
        sample_connect_instance.service_role = (
            f"arn:{partition}:iam::123456789012:role/path/ConnectServiceRole"
        )

        # Act
        finding = IAMServiceRoleCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )

        # Assert
        assert finding.status == CheckStatus.PASS
        assert finding.evidence["service_role_arn_format_valid"] is True
        assert finding.evidence["validation_scope"] == (
            "service-role presence and IAM role ARN format only"
        )
        assert "least privilege" not in finding.description.lower()

    def test_valid_role_passes(self, make_check_context, sample_connect_instance):
        f = IAMServiceRoleCheck().execute(make_check_context(instance=sample_connect_instance))
        assert f.status == CheckStatus.PASS


# TestEncryptionCheckOriginal and TestNetworkSecurityCheckOriginal were removed
# alongside their subject checks. Both classes exercised finding-generation
# paths that no longer exist. sec-storage-001 and sec-federation-001 (in
# test_security_deep_checks.py) cover the same customer intents with checks
# that actually inspect AWS state.


class TestDataProtectionCheckOriginal:
    # DataProtectionCheck was rewritten to check exactly one thing: every
    # enabled user has a security profile assigned. The old "no security
    # profiles configured" and "contact flows configured — ensure GDPR
    # compliance" branches were removed — the first was a preference
    # dressed as a defect, the second was CISO-boilerplate that fired on
    # every instance. See the check's docstring for the rationale.

    def test_no_users_configured_passes(self, make_check_context, sample_connect_instance):
        # A brand-new instance with no users has nothing to check —
        # there are no users to lack a profile.
        sample_connect_instance.security_profiles = []
        sample_connect_instance.users = []
        sample_connect_instance.contact_flows = []
        f = DataProtectionCheck().execute(make_check_context(instance=sample_connect_instance))
        assert f.status == CheckStatus.PASS
        assert "no users configured" in f.description.lower()

    def test_users_without_profile_fails(self, make_check_context, sample_connect_instance):
        # The real defect: users exist but at least one has no profile.
        sample_connect_instance.security_profiles = [
            SecurityProfile(id="sp1", arn="a", security_profile_name="Agent"),
        ]
        sample_connect_instance.users = [
            User(id="u1", arn="a", username="alice", security_profile_ids=["sp1"]),
            User(id="u2", arn="a", username="bob", security_profile_ids=[]),
        ]
        sample_connect_instance.contact_flows = []
        f = DataProtectionCheck().execute(make_check_context(instance=sample_connect_instance))
        assert f.status == CheckStatus.FAIL
        assert "bob" in f.description

    def test_all_users_have_profile_passes(self, make_check_context, sample_connect_instance):
        sample_connect_instance.security_profiles = [
            SecurityProfile(id="sp1", arn="a", security_profile_name="Admin"),
            SecurityProfile(id="sp2", arn="a", security_profile_name="Agent"),
        ]
        sample_connect_instance.users = [
            User(id="u1", arn="a", username="alice", security_profile_ids=["sp2"]),
        ]
        sample_connect_instance.contact_flows = []
        f = DataProtectionCheck().execute(make_check_context(instance=sample_connect_instance))
        assert f.status == CheckStatus.PASS


# --- Reliability checks ---


# --- Cost optimization checks ---


class TestUnusedResourcesCheckOriginal:
    def test_users_without_routing_fails(self, make_check_context, sample_connect_instance):
        sample_connect_instance.users = [
            User(id="u1", arn="a", username="bob", routing_profile_id=None),
        ]
        sample_connect_instance.routing_profiles = [RoutingProfile(id="rp1", arn="a", name="RP")]
        sample_connect_instance.security_profiles = []
        sample_connect_instance.queues = []
        sample_connect_instance.contact_flows = []
        f = UnusedResourcesCheck().execute(make_check_context(instance=sample_connect_instance))
        assert f.status == CheckStatus.FAIL

    def test_all_assigned_passes(self, make_check_context, sample_connect_instance):
        sample_connect_instance.users = [
            User(id="u1", arn="a", username="bob", routing_profile_id="rp1"),
        ]
        sample_connect_instance.routing_profiles = [RoutingProfile(id="rp1", arn="a", name="RP")]
        sample_connect_instance.security_profiles = [
            SecurityProfile(id="sp1", arn="a", security_profile_name="Agent")
        ]
        sample_connect_instance.queues = [Queue(id="q1", arn="a", name="Q")]
        sample_connect_instance.contact_flows = [
            ContactFlow(id="cf1", arn="a", name="F", type="CONTACT_FLOW", state="ACTIVE")
        ]
        f = UnusedResourcesCheck().execute(make_check_context(instance=sample_connect_instance))
        assert f.status == CheckStatus.PASS


class TestOversizedCheckOriginal:
    def test_high_ratio_fails(self, make_check_context, sample_connect_instance):
        sample_connect_instance.users = [
            User(id=f"u{i}", arn="a", username=f"u{i}", routing_profile_id="rp1") for i in range(2)
        ]
        sample_connect_instance.security_profiles = [
            SecurityProfile(id=f"sp{i}", arn="a", security_profile_name=f"SP{i}") for i in range(3)
        ]
        sample_connect_instance.routing_profiles = [RoutingProfile(id="rp1", arn="a", name="RP")]
        sample_connect_instance.queues = []
        sample_connect_instance.contact_flows = []
        f = OversizedConfigurationCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )
        assert f.status == CheckStatus.FAIL

    def test_normal_ratios_pass(self, make_check_context, sample_connect_instance):
        sample_connect_instance.users = [
            User(id=f"u{i}", arn="a", username=f"u{i}", routing_profile_id="rp1") for i in range(10)
        ]
        sample_connect_instance.security_profiles = [
            SecurityProfile(id="sp1", arn="a", security_profile_name="Agent")
        ]
        sample_connect_instance.routing_profiles = [RoutingProfile(id="rp1", arn="a", name="RP")]
        sample_connect_instance.queues = [Queue(id="q1", arn="a", name="Q")]
        sample_connect_instance.contact_flows = [
            ContactFlow(id="cf1", arn="a", name="F", type="CONTACT_FLOW", state="ACTIVE")
        ]
        f = OversizedConfigurationCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )
        assert f.status == CheckStatus.PASS


class TestInefficientCheckOriginal:
    def test_unassigned_users_fails(self, make_check_context, sample_connect_instance):
        sample_connect_instance.users = [
            User(id="u1", arn="a", username="u1", routing_profile_id=None),
        ]
        sample_connect_instance.routing_profiles = [RoutingProfile(id="rp1", arn="a", name="RP")]
        sample_connect_instance.queues = [Queue(id="q1", arn="a", name="Q")]
        sample_connect_instance.contact_flows = [
            ContactFlow(id="cf1", arn="a", name="F", type="CONTACT_FLOW", state="ACTIVE")
        ]
        sample_connect_instance.integrations = []
        f = InefficientResourceAllocationCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )
        assert f.status == CheckStatus.FAIL

    def test_balanced_passes(self, make_check_context, sample_connect_instance):
        sample_connect_instance.users = [
            User(id="u1", arn="a", username="u1", routing_profile_id="rp1"),
            User(id="u2", arn="a", username="u2", routing_profile_id="rp1"),
        ]
        sample_connect_instance.routing_profiles = [RoutingProfile(id="rp1", arn="a", name="RP")]
        sample_connect_instance.queues = [Queue(id="q1", arn="a", name="Q")]
        sample_connect_instance.contact_flows = [
            ContactFlow(id="cf1", arn="a", name="F", type="CONTACT_FLOW", state="ACTIVE")
        ]
        sample_connect_instance.integrations = []
        f = InefficientResourceAllocationCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )
        assert f.status == CheckStatus.PASS

    @staticmethod
    def _balanced(instance):
        instance.users = [
            User(id="u1", arn="a", username="u1", routing_profile_id="rp1"),
            User(id="u2", arn="a", username="u2", routing_profile_id="rp1"),
        ]
        instance.routing_profiles = [RoutingProfile(id="rp1", arn="a", name="RP")]
        instance.queues = [Queue(id="q1", arn="a", name="Q")]
        instance.contact_flows = [
            ContactFlow(id="cf1", arn="a", name="F", type="CONTACT_FLOW", state="ACTIVE")
        ]

    def test_many_lex_v2_aliases_do_not_fail(self, make_check_context, sample_connect_instance):
        # Regression: Lex V2 discovery adds one "lex" integration per associated
        # alias, which used to trip the removed ">3 per type" heuristic.
        self._balanced(sample_connect_instance)
        sample_connect_instance.integrations = [
            Integration(
                integration_type="lex",
                resource_arn=f"arn:aws:lex:us-east-1:111122223333:bot-alias/BOT{i // 3}/A{i}",
                resource_id=f"A{i}",
                configuration={"lex_version": "V2"},
            )
            for i in range(6)
        ] + [
            Integration(
                integration_type="lambda",
                resource_arn=f"arn:aws:lambda:us-east-1:111122223333:function:fn{i}",
                resource_id=f"fn{i}",
                configuration={},
            )
            for i in range(5)
        ]
        f = InefficientResourceAllocationCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )
        assert f.status == CheckStatus.PASS
        assert "integrations" not in f.description
        assert f.evidence["integrations_count"] == 11
        assert f.evidence["integration_types"] == {"lex": 6, "lambda": 5}
        assert f.evidence["integration_inventory_complete"] is True

    def test_incomplete_integration_inventory_does_not_skip(
        self, make_check_context, sample_connect_instance
    ):
        self._balanced(sample_connect_instance)
        sample_connect_instance.integrations = []
        sample_connect_instance.integration_inventory_incomplete = True
        f = InefficientResourceAllocationCheck().execute(
            make_check_context(instance=sample_connect_instance)
        )
        assert f.status == CheckStatus.PASS
        assert f.evidence["integration_inventory_complete"] is False


def _standard_queue_instance(instance, users, queues, flows):
    instance.users = [
        User(id=f"u{i}", arn="a", username=f"u{i}", routing_profile_id="rp1") for i in range(users)
    ]
    instance.routing_profiles = [RoutingProfile(id="rp1", arn="a", name="RP")]
    instance.queues = [Queue(id=f"q{i}", arn="a", name=f"Q{i}") for i in range(queues)]
    instance.contact_flows = [
        ContactFlow(id=f"f{i}", arn="a", name=f"F{i}", type="CONTACT_FLOW", state="ACTIVE")
        for i in range(flows)
    ]
    instance.integrations = []
    return instance


@pytest.mark.parametrize(
    ("users", "queues", "flows", "check_oversized"),
    # skills-queues skips the oversized assertion: 25 queues on one routing
    # profile still trips its retained queue-to-routing-profile ratio.
    [(25, 2, 10, True), (25, 2, 60, True), (11, 1, 10, True), (10, 25, 10, False)],
    ids=["many-users-few-queues", "many-modular-flows", "one-shared-queue", "skills-queues"],
)
def test_standard_queue_ratios_do_not_fail_cost_checks(
    make_check_context, sample_connect_instance, users, queues, flows, check_oversized
):
    # Regression: STANDARD-only queue discovery exposed headcount-per-queue
    # and flow-count thresholds that failed ordinary, fully assigned instances.
    instance = _standard_queue_instance(sample_connect_instance, users, queues, flows)
    context = make_check_context(instance=instance)

    inefficient = InefficientResourceAllocationCheck().execute(context)
    oversized = OversizedConfigurationCheck().execute(context)

    assert inefficient.status == CheckStatus.PASS, inefficient.description
    if check_oversized:
        assert oversized.status == CheckStatus.PASS, oversized.description
    assert inefficient.evidence["user_to_queue_ratio"] == users / queues
