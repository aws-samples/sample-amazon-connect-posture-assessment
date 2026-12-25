"""Deterministic drift checks for checked-in assessment documentation."""

import re
from collections import Counter
from pathlib import Path

from amazon_connect_assessment.checks.control_registry import (
    ExecutionSource,
    get_atomic_control_registry,
)
from amazon_connect_assessment.models import FindingDisposition, Pillar

REPO_ROOT = Path(__file__).resolve().parents[1]
README_PATH = REPO_ROOT / "README.md"
CATALOG_PATH = REPO_ROOT / "docs" / "check-catalog.md"
USER_GUIDE_PATH = REPO_ROOT / "docs" / "user-guide.md"
DEVELOPMENT_GUIDE_PATH = REPO_ROOT / "docs" / "development-guide.md"
MARKDOWN_LINK = re.compile(r"\]\(([^)\s]+)\)")
GENERATIVE_AI_CONTROL_IDS = (
    "ai-ops-guardrail-001",
    "ai-ops-encryption-001",
    "ai-ops-kb-sync-001",
    "ai-ops-bedrock-logging-001",
    "ai-ops-model-cost-001",
    "ai-ops-cross-region-001",
    "ops-acxd-handoff-001",
    "ops-acxd-escalation-001",
    "res-acxd-error-routing-001",
)
CURRENT_DOC_PATHS = (
    README_PATH,
    CATALOG_PATH,
    REPO_ROOT / "docs" / "report-formats.md",
    REPO_ROOT / "docs" / "configuration.md",
    REPO_ROOT / "docs" / "user-guide.md",
    REPO_ROOT / "docs" / "development-guide.md",
    REPO_ROOT / "docs" / "README.md",
)
CATALOG_CONTROL_ROW = re.compile(
    r"^\| `([a-z][a-z0-9-]*-\d{3})` \| .*? \| "
    r"(Control|Manual Review|Informational) \| (BaseCheck|Journey) \|$",
    re.MULTILINE,
)
LEGACY_ALIASES = {"journey-sec-001", "journey-cost-001"}
EXPECTED_IDS_BY_PILLAR = {
    Pillar.SECURITY: {
        "security-iam-001",
        "security-data-001",
        "sec-iam-deep-001",
        "sec-storage-001",
        "sec-origins-001",
        "sec-cloudtrail-001",
        "sec-federation-001",
        "sec-profile-audit-001",
        "sec-ip-access-001",
        "sec-outbound-scope-001",
        "sec-outbound-dest-001",
        "sec-fraud-alerting-001",
        "ai-ops-guardrail-001",
        "ai-ops-encryption-001",
        "sec-lex-convlogs-001",
        "sec-prompt-inject-001",
        "sec-lambda-validation-001",
        "sec-toll-fraud-001",
        "sec-sensitive-data-001",
        "sec-pii-prompts-001",
        "sec-excessive-agency-001",
        "sec-flow-auth-001",
        "cx-personalization-001",
    },
    Pillar.RELIABILITY: {
        "ai-ops-cross-region-001",
        "res-quota-config-001",
        "res-quota-headroom-001",
        "res-quota-growth-001",
        "res-acgr-config-001",
        "res-acgr-identity-001",
        "res-acgr-tdg-status-001",
        "res-acgr-traffic-dist-001",
        "res-acgr-failover-test-001",
        "res-acgr-numbers-001",
        "res-cloudwatch-001",
        "res-carrier-diversity-001",
        "res-hardcoded-routing-001",
        "res-lambda-dependency-001",
        "res-acxd-error-routing-001",
        "res-flow-errors-001",
        "res-flow-loops-001",
        "journey-res-001",
    },
    Pillar.COST_OPTIMIZATION: {
        "cost-unused-001",
        "cost-inefficient-001",
        "cost-oversized-001",
        "cost-usage-metrics-001",
        "cost-unused-numbers-001",
        "cost-premium-features-001",
        "cost-hours-mismatch-001",
        "ai-ops-model-cost-001",
        "cost-containment-001",
        "cost-wait-time-001",
        "cost-occupancy-001",
        "cost-fcr-001",
        "cost-acw-001",
        "cost-data-continuity-001",
        "cost-self-service-tier-001",
        "journey-scope-001",
    },
    Pillar.OPERATIONAL_EXCELLENCE: {
        "ops-logging-001",
        "ops-early-media-001",
        "ops-auto-resolve-001",
        "ai-ops-kb-sync-001",
        "ai-ops-bedrock-logging-001",
        "ops-acxd-handoff-001",
        "ops-acxd-escalation-001",
        "ops-unreachable-blocks-001",
    },
    Pillar.PERFORMANCE_EFFICIENCY: {
        "perf-lambda-count-001",
        "perf-sequential-lambda-001",
        "perf-flow-complexity-001",
    },
}
EXPECTED_DISPOSITIONS = {
    FindingDisposition.CONTROL: 23,
    FindingDisposition.MANUAL_REVIEW: 30,
    FindingDisposition.INFORMATIONAL: 15,
}
EXPECTED_EXECUTORS = {ExecutionSource.BASE_CHECK: 64, ExecutionSource.JOURNEY: 4}
PILLAR_HEADINGS = {
    Pillar.SECURITY: "Security",
    Pillar.RELIABILITY: "Reliability",
    Pillar.COST_OPTIMIZATION: "Cost Optimization",
    Pillar.OPERATIONAL_EXCELLENCE: "Operational Excellence",
    Pillar.PERFORMANCE_EFFICIENCY: "Performance Efficiency",
}


def test_documentation_catalog_lists_exact_canonical_control_inventory():
    # Arrange
    catalog_registry = get_atomic_control_registry()
    expected_ids = set().union(*EXPECTED_IDS_BY_PILLAR.values())

    # Act
    catalog = CATALOG_PATH.read_text(encoding="utf-8")
    documented_rows = CATALOG_CONTROL_ROW.findall(catalog)
    documented_ids = [control_id for control_id, _, _ in documented_rows]
    runtime_ids = [control.control_id for control in catalog_registry]

    # Assert
    assert len(expected_ids) == 68
    assert Counter(runtime_ids) == Counter(expected_ids)
    assert Counter(documented_ids) == Counter(expected_ids)
    assert LEGACY_ALIASES.isdisjoint(documented_ids)


def test_documentation_catalog_matches_pillar_disposition_and_executor_totals():
    # Arrange
    catalog_registry = get_atomic_control_registry()
    expected_pillar_counts = {
        pillar: len(control_ids) for pillar, control_ids in EXPECTED_IDS_BY_PILLAR.items()
    }

    # Act
    runtime_pillar_ids = {
        pillar: {control.control_id for control in catalog_registry if control.pillar == pillar}
        for pillar in Pillar
    }
    runtime_dispositions = Counter(control.disposition for control in catalog_registry)
    runtime_executors = Counter(control.execution_source for control in catalog_registry)
    catalog = CATALOG_PATH.read_text(encoding="utf-8")
    documented_rows = CATALOG_CONTROL_ROW.findall(catalog)
    documented_dispositions = Counter(row[1].lower().replace(" ", "_") for row in documented_rows)
    documented_executors = Counter(row[2] for row in documented_rows)

    # Assert
    assert runtime_pillar_ids == EXPECTED_IDS_BY_PILLAR
    assert runtime_dispositions == EXPECTED_DISPOSITIONS
    assert runtime_executors == EXPECTED_EXECUTORS
    assert documented_dispositions == {
        "control": 23,
        "manual_review": 30,
        "informational": 15,
    }
    assert documented_executors == {"BaseCheck": 64, "Journey": 4}
    for pillar, count in expected_pillar_counts.items():
        assert f"### {PILLAR_HEADINGS[pillar]} — {count} controls" in catalog


def test_current_methodology_docs_describe_unified_scoring_and_output_contracts():
    # Arrange
    required_phrases = {
        "68 canonical controls",
        "64 BaseCheck",
        "4 Journey",
        "scored-control denominator",
        "MANUAL_REVIEW",
        "INFORMATIONAL",
        "failed `CONTROL` records only",
        "journey-sec-001",
        "journey-cost-001",
    }
    obsolete_phrases = {
        "59 registered checks",
        "59 assessment checks",
        "plus 4 separately scored",
        "not returned by `--list-checks`",
        "will not appear in `--list-checks`",
    }

    # Act
    documentation = "\n".join(path.read_text(encoding="utf-8") for path in CURRENT_DOC_PATHS)

    # Assert
    for phrase in required_phrases:
        assert phrase in documentation
    for phrase in obsolete_phrases:
        assert phrase not in documentation
    assert "`journey-res-001` | Dead-End Caller Path | High | Control | Journey" in (
        CATALOG_PATH.read_text(encoding="utf-8")
    )
    assert "`journey-scope-001` | Dormant Flows Detected | Low | Manual Review | Journey" in (
        CATALOG_PATH.read_text(encoding="utf-8")
    )


def test_documentation_iam_guidance_uses_canonical_artifacts():
    # Arrange
    expected_json = "docs/iam-policy-template.json"
    expected_cloudformation = "cloudformation/AmazonConnectSelfAssessmentPolicy.yaml"
    stale_cloudformation = "cloudformation/RescoConnectSelfAssessmentPolicy.yaml"

    # Act
    documentation = "\n".join(
        [
            README_PATH.read_text(encoding="utf-8"),
            CATALOG_PATH.read_text(encoding="utf-8"),
        ]
    )

    # Assert
    assert expected_json in documentation
    assert expected_cloudformation in documentation
    assert stale_cloudformation not in documentation
    assert "qconnect:" not in documentation


def test_readme_offline_report_does_not_claim_cdn_dependencies():
    # Arrange
    readme = README_PATH.read_text(encoding="utf-8")

    # Act
    report_section = readme.split("### 5. Open the report", 1)[1].split("---", 1)[0]

    # Assert
    assert "self-contained" in report_section
    assert "React/Cloudscape" in report_section
    assert "without a CDN" in report_section
    assert "Chart.js" not in report_section
    assert "Font Awesome" not in report_section


def test_public_documentation_describes_bounded_and_safe_runtime_contracts():
    # Arrange
    readme = README_PATH.read_text(encoding="utf-8")
    development_guide = DEVELOPMENT_GUIDE_PATH.read_text(encoding="utf-8")
    current_documentation = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (
            README_PATH,
            CATALOG_PATH,
            REPO_ROOT / "docs" / "configuration.md",
            REPO_ROOT / "docs" / "development-guide.md",
            REPO_ROOT / "docs" / "performance-optimization.md",
            REPO_ROOT / "docs" / "report-formats.md",
            REPO_ROOT / "docs" / "threat-model.md",
            REPO_ROOT / "docs" / "troubleshooting.md",
            REPO_ROOT / "docs" / "user-guide.md",
        )
    )
    required_phrases = {
        "depth 50",
        "200 paths per entry point",
        "5,000 paths per instance",
        "exact token is `Escalation`",
        "res-hardcoded-routing-001",
        "`List`, `Get`, `Describe`, and `Search`",
        "`cloudtrail:LookupEvents`",
        "existing selected bucket",
        "legacy Jinja syntax",
        "UTC",
    }

    # Act
    missing_phrases = required_phrases.difference(
        phrase for phrase in required_phrases if phrase in current_documentation
    )

    # Assert
    assert not missing_phrases
    assert ".gitlab-ci.yml" not in current_documentation
    assert "enumerates every path a caller can take" not in readme
    assert "Every default, conditional, and error transition" not in readme
    assert re.search(r"frontend\s+source is maintained in this repository", development_guide)
    assert "maintained in the main AWS Samples repository" not in current_documentation
    assert "sample report →](https://aws-samples.github.io/" in readme
    assert 'target="_blank"' not in readme


def _github_anchor(heading: str) -> str:
    """Return the anchor GitHub generates for a Markdown heading."""
    slug = re.sub(r"[^\w\- ]", "", heading.strip().lower())
    return slug.replace(" ", "-")


def _anchors(markdown: str) -> set[str]:
    return {
        _github_anchor(match.group(1))
        for match in re.finditer(r"^#{1,6} (.+)$", markdown, re.MULTILINE)
    }


def test_readme_documentation_links_resolve_to_existing_files_and_headings():
    # Arrange
    readme = README_PATH.read_text(encoding="utf-8")
    targets = [
        target
        for target in MARKDOWN_LINK.findall(readme)
        if not target.startswith(("http://", "https://", "mailto:"))
    ]

    # Act
    broken = []
    for target in targets:
        path_part, _, anchor = target.partition("#")
        document = README_PATH if not path_part else REPO_ROOT / path_part
        if not document.exists():
            broken.append(target)
            continue
        if anchor and anchor not in _anchors(document.read_text(encoding="utf-8")):
            broken.append(target)

    # Assert
    assert targets
    assert not broken


def test_readme_reference_sections_live_in_their_owning_guides():
    # Arrange
    readme = README_PATH.read_text(encoding="utf-8")
    catalog = CATALOG_PATH.read_text(encoding="utf-8")
    user_guide = USER_GUIDE_PATH.read_text(encoding="utf-8")

    # Act
    generative_ai_section = catalog.split("## Generative AI coverage", 1)[1].split("\n## ", 1)[0]
    journey_section = user_guide.split("### Customer Journey Map", 1)[1].split("\n### ", 1)[0]

    # Assert
    assert "## Generative AI coverage" not in readme
    assert "## Customer Journey Map" not in readme
    assert "docs/check-catalog.md#generative-ai-coverage" in readme
    assert "docs/user-guide.md#customer-journey-map" in readme
    assert "docs/user-guide.md#installation" in readme
    assert "docs/user-guide.md#aws-access" in readme
    for control_id in GENERATIVE_AI_CONTROL_IDS:
        assert f"`{control_id}`" in generative_ai_section
    assert "connect:ListFlowAssociations" in journey_section
    assert "depth 50" in journey_section
    assert "### pipx (recommended)" in user_guide
    assert "pipx ensurepath" in user_guide
    assert "raw.githubusercontent.com" in user_guide


def test_prose_totals_in_every_doc_match_the_registry():
    # Totals are quoted in the README, user guide, and catalog prose. Deriving
    # them from the registry means a new control cannot leave any of them
    # stale, which hand-pinned literals did (a docs PR added one that no test
    # covered).
    from collections import Counter

    from amazon_connect_assessment.checks.control_registry import get_atomic_control_registry

    registry = list(get_atomic_control_registry())
    total = len(registry)
    by_exec = Counter(c.execution_source for c in registry)
    by_disp = Counter(c.disposition for c in registry)
    base, journey = by_exec[ExecutionSource.BASE_CHECK], by_exec[ExecutionSource.JOURNEY]
    control = by_disp[FindingDisposition.CONTROL]
    manual = by_disp[FindingDisposition.MANUAL_REVIEW]
    info = by_disp[FindingDisposition.INFORMATIONAL]
    security = sum(1 for c in registry if c.pillar == Pillar.SECURITY)

    readme = README_PATH.read_text(encoding="utf-8")
    guide = USER_GUIDE_PATH.read_text(encoding="utf-8")
    catalog = CATALOG_PATH.read_text(encoding="utf-8")

    assert f"{control} `CONTROL`, {manual} `MANUAL_REVIEW`,\nand {info} `INFORMATIONAL`" in readme
    assert f"| Security | {security} |" in readme
    assert f"**{total} canonical controls**" in readme
    assert f"{total} canonical controls: {base} BaseCheck executors" in guide
    assert f"**{total} canonical controls**" in catalog
    assert f"{control} `CONTROL`, {manual} `MANUAL_REVIEW`, and {info} `INFORMATIONAL`" in catalog
    assert f"Security {security}," in catalog
    assert journey == 4
