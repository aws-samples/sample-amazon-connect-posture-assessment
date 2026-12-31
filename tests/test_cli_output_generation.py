import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from amazon_connect_assessment.cli import run_assessment
from amazon_connect_assessment.models import (
    AssessmentMetadata,
    AssessmentResult,
    AssessmentSummary,
    CheckStatus,
    Finding,
    FindingDisposition,
    Pillar,
    Severity,
)
from amazon_connect_assessment.report_generator import ReportGenerator


class _FakeEngine:
    def __init__(self, result):
        self.result = result

    def run_assessment(self):
        return self.result


def _sample_result():
    return SimpleNamespace(
        assessment_id="assessment-123",
        account_id="123456789012",
        region="us-east-1",
        summary=SimpleNamespace(
            total_checks=0,
            passed_checks=0,
            failed_checks=0,
            critical_findings=0,
            high_findings=0,
        ),
    )


def test_run_assessment_passes_filename_template_to_report_generators(tmp_path):
    result = _sample_result()
    filename_template = "assessment_{account_id}_{region}"
    report_generator = Mock()
    report_generator._generate_filename.return_value = "assessment_123456789012_us-east-1.html"
    report_generator.generate_json_report.return_value = str(tmp_path / "reports" / "report.json")
    report_generator.generate_csv_report.return_value = str(tmp_path / "reports" / "report.csv")

    config = {
        "output": {
            "format": ["html", "json", "csv"],
            "directory": str(tmp_path / "custom-reports"),
            "filename_template": filename_template,
        },
        "cli": {},
    }

    with patch("amazon_connect_assessment.cli.ReportGenerator", return_value=report_generator):
        assert run_assessment(_FakeEngine(result), config) is True

    report_generator.generate_html_report.assert_called_once_with(
        result,
        str(tmp_path / "custom-reports" / "assessment_123456789012_us-east-1.html"),
    )
    report_generator.generate_json_report.assert_called_once_with(
        result,
        str(tmp_path / "custom-reports"),
        filename_template=filename_template,
    )
    report_generator.generate_csv_report.assert_called_once_with(
        result,
        str(tmp_path / "custom-reports"),
        filename_template=filename_template,
    )
    assert (tmp_path / "custom-reports").is_dir()


def _cli_finding(status, disposition=FindingDisposition.CONTROL):
    return Finding(
        check_id=f"cli-{disposition.value}-{status.value}",
        check_name="CLI finding",
        pillar=Pillar.SECURITY,
        severity=Severity.HIGH,
        status=status,
        resource_id="resource-1",
        resource_type="ConnectInstance",
        description="Observed result",
        remediation="Action",
        timestamp=datetime(2026, 1, 1, 12, 0, 0),
        disposition=disposition,
        instance_id="instance-1",
    )


def test_cli_mixed_dispositions_prints_distinct_posture_and_record_totals(tmp_path, capsys):
    # Arrange
    result = _sample_result()
    result.findings = [
        _cli_finding(CheckStatus.PASS),
        _cli_finding(CheckStatus.FAIL),
        _cli_finding(CheckStatus.SKIPPED),
        _cli_finding(CheckStatus.ERROR),
        _cli_finding(CheckStatus.NOT_APPLICABLE),
        _cli_finding(CheckStatus.FAIL, FindingDisposition.MANUAL_REVIEW),
        _cli_finding(CheckStatus.PASS, FindingDisposition.INFORMATIONAL),
    ]
    result.summary.total_checks = 7
    config = {"output": {"format": [], "directory": str(tmp_path)}, "cli": {}}

    # Act
    with patch("amazon_connect_assessment.cli.ReportGenerator", return_value=Mock()):
        succeeded = run_assessment(_FakeEngine(result), config)
    output = capsys.readouterr().out

    # Assert
    assert succeeded is True
    assert "Total records: 7" in output
    assert "Control posture: 1/2 (50.0%)" in output
    assert "Failed controls: 1" in output
    assert "Manual reviews: 1" in output
    assert "Manual-review candidates: 1" in output
    assert "Informational records: 1" in output
    assert "Unevaluated controls: 2" in output
    assert "Not applicable records: 1" in output
    assert "Execution errors: 1" in output
    assert "Passed:" not in output


def test_cli_zero_scored_controls_prints_not_scored(tmp_path, capsys):
    # Arrange
    result = _sample_result()
    result.findings = [
        _cli_finding(CheckStatus.SKIPPED),
        _cli_finding(CheckStatus.ERROR),
        _cli_finding(CheckStatus.NOT_APPLICABLE),
    ]
    result.summary.total_checks = 3
    config = {"output": {"format": [], "directory": str(tmp_path)}, "cli": {}}

    # Act
    with patch("amazon_connect_assessment.cli.ReportGenerator", return_value=Mock()):
        succeeded = run_assessment(_FakeEngine(result), config)
    output = capsys.readouterr().out

    # Assert
    assert succeeded is True
    assert "Control posture: 0/0 (Not scored)" in output
    assert "Unevaluated controls: 2" in output
    assert "Not applicable records: 1" in output


def _empty_result():
    return AssessmentResult(
        assessment_id="current-run",
        timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        account_id="123456789012",
        region="us-east-1",
        instances=[],
        findings=[],
        summary=AssessmentSummary(0, 0, 0, 0, 0, 0, 0, 0, 0),
        metadata=AssessmentMetadata("1.0.0", 0, "123456789012", "us-east-1", "local", "3.12"),
    )


@pytest.mark.parametrize(
    ("formats", "report_name"),
    [([], "assessment.json"), (["json"], "assessment.json"), (["asff"], "assessment_asff.json")],
)
def test_diff_refuses_to_overwrite_matching_output_path(tmp_path, capsys, formats, report_name):
    baseline = tmp_path / report_name
    original_baseline = json.dumps({"assessment_id": "baseline-run", "findings": []})
    baseline.write_text(original_baseline)
    config = {
        "output": {
            "directory": str(tmp_path),
            "format": formats,
            "filename_template": "assessment",
        },
        "cli": {"diff_baseline": str(baseline)},
    }

    engine = Mock(spec=_FakeEngine)
    engine.run_assessment.return_value = _empty_result()
    assert run_assessment(engine, config) is False
    engine.run_assessment.assert_not_called()
    assert "Generated report would overwrite the --diff baseline" in capsys.readouterr().out
    assert baseline.read_text() == original_baseline
    assert list(tmp_path.iterdir()) == [baseline]


def test_diff_refuses_to_overwrite_baseline_via_link(tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"findings": []}')
    (tmp_path / "current.json").hardlink_to(baseline)
    config = {
        "output": {"directory": str(tmp_path), "format": [], "filename_template": "current"},
        "cli": {"diff_baseline": str(baseline)},
    }

    engine = Mock(spec=_FakeEngine)
    engine.run_assessment.return_value = _empty_result()
    assert run_assessment(engine, config) is False
    engine.run_assessment.assert_not_called()
    assert "Generated report would overwrite the --diff baseline" in capsys.readouterr().out
    assert baseline.read_text() == '{"findings": []}'


def test_diff_rechecks_filename_that_depends_on_result(tmp_path, capsys):
    baseline = tmp_path / "assessment_20260101_120000.json"
    original_baseline = '{"findings": []}'
    baseline.write_text(original_baseline)
    config = {
        "output": {
            "directory": str(tmp_path),
            "format": ["html"],
            "filename_template": "assessment_{timestamp}",
        },
        "cli": {"diff_baseline": str(baseline)},
    }

    engine = Mock(spec=_FakeEngine)
    engine.run_assessment.return_value = _empty_result()
    assert run_assessment(engine, config) is False
    engine.run_assessment.assert_called_once()
    assert "Generated report would overwrite the --diff baseline" in capsys.readouterr().out
    assert baseline.read_text() == original_baseline
    assert list(tmp_path.iterdir()) == [baseline]


@pytest.mark.parametrize("formats", [[], ["json"]])
def test_diff_generates_one_current_json_and_compares_original_baseline(tmp_path, capsys, formats):
    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        '{"findings": [{"check_id": "test", "resource_id": "resource-1", "status": "fail"}]}'
    )
    config = {
        "output": {"directory": str(tmp_path), "format": formats, "filename_template": "current"},
        "cli": {"diff_baseline": str(baseline)},
    }

    with patch.object(
        ReportGenerator,
        "generate_json_report",
        autospec=True,
        side_effect=ReportGenerator.generate_json_report,
    ) as write_json:
        assert run_assessment(_FakeEngine(_empty_result()), config) is True
    write_json.assert_called_once()
    assert "Unverified: 1" in capsys.readouterr().out
    assert json.loads((tmp_path / "current.json").read_text())["assessment_id"] == "current-run"
