"""
Regression tests for reviewer feedback on report accuracy.

1. Numbers claimed to a traffic distribution group (TDG) were never listed,
   because ListPhoneNumbersV2 given an instance ARN returns only numbers
   claimed to the instance. The journey map then reported that no number
   targets a flow.
2. res-carrier-diversity-001 read as a resilience penalty: wrong name,
   MEDIUM severity, a description implying single-country deployments are
   flagged, and an API error reported as "no numbers" (a false PASS).
3. sec-prompt-inject-001 did not explain the risk in plain language.
4. sec-sensitive-data-001 stated exposure as fact, although each surface can
   be access-controlled.
5. The sample report showed Informational controls as FAIL, a status they
   never produce in real runs.
"""

import importlib
import inspect
import json
import pathlib
import re
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from amazon_connect_assessment.checks.control_registry import get_atomic_control_registry
from amazon_connect_assessment.models import CheckStatus, FindingDisposition, Severity
from amazon_connect_assessment.phone_numbers import list_instance_phone_numbers

IID = "i-1"
ARN = f"arn:aws:connect:us-east-1:123456789012:instance/{IID}"
TDG_ARN = "arn:aws:connect:us-east-1:123456789012:traffic-distribution-group/tdg-1"


def _number(n: str, target: str = ARN, country: str = "US") -> Dict[str, Any]:
    return {
        "PhoneNumber": n,
        "PhoneNumberArn": f"arn:aws:connect:us-east-1:123456789012:phone-number/{n[1:]}",
        "PhoneNumberType": "DID",
        "PhoneNumberCountryCode": country,
        "TargetArn": target,
    }


def _factory(instance_numbers, tdgs=(), tdg_numbers=None, fail: Optional[Dict] = None):
    tdg_numbers = tdg_numbers or {}
    fail = fail or {}

    def _call(_client, op, _service=None, **kw):
        key = (op, kw.get("TargetArn"))
        for k in (key, op):
            if k in fail:
                raise fail[k]
        if op == "list_phone_numbers_v2":
            if kw["TargetArn"] == ARN:
                return {"ListPhoneNumbersSummaryList": list(instance_numbers)}
            return {"ListPhoneNumbersSummaryList": list(tdg_numbers.get(kw["TargetArn"], []))}
        if op == "list_traffic_distribution_groups":
            return {"TrafficDistributionGroupSummaryList": list(tdgs)}
        raise AssertionError(f"unexpected {op}")

    factory = MagicMock()
    factory.call_api_with_resilience.side_effect = _call
    factory.is_access_denied.side_effect = lambda e: (
        isinstance(e, ClientError) and e.response["Error"]["Code"] == "AccessDeniedException"
    )
    return factory


def _denied() -> ClientError:
    return ClientError({"Error": {"Code": "AccessDeniedException", "Message": ""}}, "Op")


# --- 1. TDG-claimed numbers -----------------------------------------------------


class TestTdgNumbers:
    def test_tdg_numbers_are_listed_and_deduplicated(self):
        shared = _number("+12065550100")
        factory = _factory(
            [shared],
            tdgs=[{"Id": "tdg-1", "Arn": TDG_ARN, "Name": "primary"}],
            tdg_numbers={TDG_ARN: [_number("+18005550199", TDG_ARN), shared]},
        )
        listing = list_instance_phone_numbers(factory, IID, ARN)
        assert sorted(n["PhoneNumber"] for n in listing.numbers) == [
            "+12065550100",
            "+18005550199",
        ]
        assert listing.tdg_count == 1
        assert listing.limitations == []

    def test_tdg_listing_failure_keeps_instance_numbers_and_records_gap(self):
        factory = _factory(
            [_number("+12065550100")], fail={"list_traffic_distribution_groups": _denied()}
        )
        listing = list_instance_phone_numbers(factory, IID, ARN)
        assert [n["PhoneNumber"] for n in listing.numbers] == ["+12065550100"]
        assert "traffic distribution group" in listing.limitations[0]

    def test_page_cap_raises_instead_of_truncating(self, monkeypatch):
        import amazon_connect_assessment.phone_numbers as pn

        monkeypatch.setattr(pn, "_MAX_PAGES", 3)
        factory = MagicMock()
        counter = iter(range(100))
        factory.call_api_with_resilience.side_effect = lambda *a, **k: {
            "ListPhoneNumbersSummaryList": [],
            "NextToken": f"t{next(counter)}",
        }
        with pytest.raises(ValueError, match="still paginating"):
            list_instance_phone_numbers(factory, IID, ARN)

    def test_instance_listing_failure_propagates(self):
        factory = _factory([], fail={("list_phone_numbers_v2", ARN): RuntimeError("boom")})
        with pytest.raises(RuntimeError):
            list_instance_phone_numbers(factory, IID, ARN)

    def test_journey_map_draws_a_tdg_number(self):
        from amazon_connect_assessment.engine import AssessmentEngine

        tdg_number = _number("+18005550199", TDG_ARN)
        engine = AssessmentEngine.__new__(AssessmentEngine)
        engine.logger = MagicMock()
        engine.aws_client_factory = _factory(
            [], tdgs=[{"Id": "tdg-1", "Arn": TDG_ARN}], tdg_numbers={TDG_ARN: [tdg_number]}
        )
        instance = MagicMock(instance_id=IID, instance_arn=ARN, display_name="x")
        numbers = engine._list_phone_numbers_for_instance(instance)
        engine._journey_entry_points = {IID: []}
        targets, non_flow = engine._journey_map_targets(
            instance, numbers, {tdg_number["PhoneNumberArn"]: "flow-ivr"}
        )
        assert [(t["identifier"], t["flow_id"]) for t in targets] == [("+18005550199", "flow-ivr")]

    def test_tdg_gap_marks_phone_channels_incomplete(self):
        from amazon_connect_assessment.journey.topology import discover_entry_points

        factory = _factory([], fail={"list_traffic_distribution_groups": _denied()})
        inner = factory.call_api_with_resilience.side_effect

        def _call(c, op, s=None, **kw):
            if op == "list_flow_associations":
                return {"FlowAssociationSummaryList": []}
            if op == "get_metric_data_v2":
                return {"MetricResults": []}
            return inner(c, op, s, **kw)

        factory.call_api_with_resilience.side_effect = _call
        found = discover_entry_points(IID, ARN, factory, {}, {})
        assert {"VOICE", "CHAT"} <= found.incomplete_channels

    def test_empty_state_message_no_longer_overclaims(self):
        from amazon_connect_assessment.engine import AssessmentEngine

        engine = AssessmentEngine.__new__(AssessmentEngine)
        status = engine._diagnose_empty_journey_map(
            list_denied_permission=None,
            list_error_first=None,
            instances_seen_numbers=1,
            instances_with_flow_bound_numbers=0,
            numbers_bound_to_non_flow=3,
        )
        assert status["reason"] == "numbers_do_not_target_flows"
        assert "somewhere other than a contact flow" not in status["message"]
        assert "list-flow-associations" in status["hint"]
        assert "traffic distribution group" in status["hint"]


# --- 2. Country distribution ------------------------------------------------------


class TestCountryDistribution:
    def _run(self, factory):
        from amazon_connect_assessment.checks.base import CheckContext
        from amazon_connect_assessment.checks.resilience_advanced_checks import (
            CarrierDiversityCheck,
        )
        from amazon_connect_assessment.models import ConnectInstance

        instance = ConnectInstance(
            instance_id=IID,
            instance_arn=ARN,
            identity_management_type="SAML",
            inbound_calls_enabled=True,
            outbound_calls_enabled=False,
        )
        return CarrierDiversityCheck().execute(
            CheckContext(
                instance=instance, aws_client_factory=factory, config={}, logger=MagicMock()
            )
        )

    def test_is_low_informational_and_renamed(self):
        control = get_atomic_control_registry().get("res-carrier-diversity-001")
        assert control.default_severity == Severity.LOW
        assert control.disposition == FindingDisposition.INFORMATIONAL
        assert control.name == "Phone Number Country Distribution"

    def test_api_error_is_not_reported_as_no_numbers(self):
        factory = _factory([], fail={("list_phone_numbers_v2", ARN): RuntimeError("boom")})
        with pytest.raises(RuntimeError):
            self._run(factory)

    def test_tdg_numbers_are_counted(self):
        factory = _factory(
            [_number("+12065550100")],
            tdgs=[{"Id": "tdg-1", "Arn": TDG_ARN}],
            tdg_numbers={TDG_ARN: [_number("+442079460000", TDG_ARN, "GB")]},
        )
        finding = self._run(factory)
        assert finding.status == CheckStatus.PASS
        assert finding.evidence["country_distribution"] == {"GB": 1, "US": 1}

    def test_single_country_does_not_imply_failover_is_needed(self):
        finding = self._run(_factory([_number("+12065550100")]))
        assert finding.status == CheckStatus.NOT_APPLICABLE
        assert "Availability Zones" in finding.description

    def test_no_numbers_is_not_applicable(self):
        assert self._run(_factory([])).status == CheckStatus.NOT_APPLICABLE

    def test_no_numbers_with_tdg_gap_says_the_listing_was_incomplete(self):
        factory = _factory([], fail={"list_traffic_distribution_groups": _denied()})
        finding = self._run(factory)
        assert finding.status == CheckStatus.NOT_APPLICABLE
        assert "incomplete" in finding.description
        assert "No phone numbers are claimed" not in finding.description


# --- 3 and 4. Wording ---------------------------------------------------------------


def test_prompt_injection_explains_itself_in_plain_language():
    from amazon_connect_assessment.checks.contact_flow_security_checks import (
        DynamicPromptInjectionCheck,
    )

    description = DynamicPromptInjectionCheck().description
    assert "If a caller can influence that value" in description
    source = inspect.getsource(DynamicPromptInjectionCheck)
    assert "**What this means:**" in source


def test_sensitive_data_names_the_controls_and_is_medium():
    from amazon_connect_assessment.checks.contact_flow_security_checks import (
        SensitiveDataInAttributesCheck,
    )

    check = SensitiveDataInAttributesCheck()
    assert check.severity == Severity.MEDIUM
    assert get_atomic_control_registry().get("sec-sensitive-data-001").default_severity == (
        Severity.MEDIUM
    )
    assert "which are visible" not in check.description
    source = inspect.getsource(SensitiveDataInAttributesCheck)
    for control in ("Contact attributes", "Set logging behavior", "Restrict contact"):
        assert control in source, control


# --- 5. Sample report -----------------------------------------------------------------


def _informational_controls() -> List[Any]:
    return [
        c
        for c in get_atomic_control_registry()
        if c.disposition == FindingDisposition.INFORMATIONAL and "." in (c.executor_key or "")
    ]


def test_no_informational_executor_can_emit_fail():
    # The sample relies on this invariant; if a check starts failing as
    # informational context, the sample rule must change with it.
    offenders = []
    for control in _informational_controls():
        module, cls = control.executor_key.rsplit(".", 1)
        source = inspect.getsource(getattr(importlib.import_module(module), cls))
        if "CheckStatus.FAIL" in source:
            offenders.append(control.control_id)
    assert offenders == []


def test_sample_report_never_shows_an_informational_control_failing():
    html = pathlib.Path("examples/sample_assessment_report.html").read_text(encoding="utf-8")
    decoder = json.JSONDecoder()
    failing_informational = []
    for match in re.finditer(r'\{"check_id": "', html):
        try:
            record, _ = decoder.raw_decode(html, match.start())
        except ValueError:
            continue
        if (
            isinstance(record, dict)
            and record.get("disposition") == "informational"
            and record.get("status") == "fail"
        ):
            failing_informational.append(record["check_id"])
    assert failing_informational == []
