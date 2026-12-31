"""
Findings diff — compare two assessment runs and show what changed.

Confirmed failed controls and manual-review candidates are compared separately.
Informational records never participate in the actionable diff.
"""

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List

from ..checks.control_registry import get_atomic_control_registry

logger = logging.getLogger(__name__)


@dataclass
class DiffResult:
    resolved: List[Dict[str, Any]]
    new: List[Dict[str, Any]]
    persistent: List[Dict[str, Any]]
    baseline_total: int
    current_total: int
    manual_review_resolved: List[Dict[str, Any]] = field(default_factory=list)
    manual_review_new: List[Dict[str, Any]] = field(default_factory=list)
    manual_review_persistent: List[Dict[str, Any]] = field(default_factory=list)
    baseline_manual_review_total: int = 0
    current_manual_review_total: int = 0
    no_longer_applicable: List[Dict[str, Any]] = field(default_factory=list)
    unverified: List[Dict[str, Any]] = field(default_factory=list)
    manual_review_no_longer_applicable: List[Dict[str, Any]] = field(default_factory=list)
    manual_review_unverified: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def summary(self) -> str:
        lines = [
            (
                f"Baseline: {self.baseline_total} failed controls | "
                f"Current: {self.current_total} failed controls"
            ),
            f"  Resolved: {len(self.resolved)}",
            f"  New:      {len(self.new)}",
            f"  Persistent: {len(self.persistent)}",
            f"  No longer applicable: {len(self.no_longer_applicable)}",
            f"  Unverified: {len(self.unverified)}",
            (
                f"Manual-review candidates: {self.baseline_manual_review_total} baseline | "
                f"{self.current_manual_review_total} current"
            ),
            f"  Review resolved: {len(self.manual_review_resolved)}",
            f"  Review new:      {len(self.manual_review_new)}",
            f"  Review persistent: {len(self.manual_review_persistent)}",
            f"  Review no longer applicable: {len(self.manual_review_no_longer_applicable)}",
            f"  Review unverified: {len(self.manual_review_unverified)}",
        ]
        return "\n".join(lines)

    @property
    def resolved_manual_reviews(self) -> List[Dict[str, Any]]:
        """Backward-compatible readable alias for manual review results."""
        return self.manual_review_resolved

    @property
    def new_manual_reviews(self) -> List[Dict[str, Any]]:
        """Backward-compatible readable alias for manual review results."""
        return self.manual_review_new

    @property
    def persistent_manual_reviews(self) -> List[Dict[str, Any]]:
        """Backward-compatible readable alias for manual review results."""
        return self.manual_review_persistent


def _canonical_check_id(check_id: Any) -> str:
    normalized = str(check_id or "").lower()
    try:
        return get_atomic_control_registry().resolve_id(normalized)
    except KeyError:
        return normalized


def _disposition(finding: Dict[str, Any]) -> str:
    return str(finding.get("disposition") or "control").lower()


def _instances_by_resource(
    *finding_lists: List[Dict[str, Any]],
) -> Dict[tuple[str, str, str], set[str]]:
    instances: Dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for findings in finding_lists:
        for finding in findings:
            if isinstance(finding, dict) and finding.get("instance_id"):
                key = (
                    _disposition(finding),
                    _canonical_check_id(finding.get("check_id")),
                    str(finding.get("resource_id", "")),
                )
                instances[key].add(str(finding["instance_id"]))
    return instances


def load_findings_from_json(filepath: str) -> List[Dict[str, Any]]:
    """Load findings from a previously generated JSON report.

    Non-dict entries are skipped with a logged warning. A report whose findings
    container is not a list raises ``ValueError``.
    """
    with open(filepath) as f:
        data = json.load(f)

    if isinstance(data, dict) and "findings" in data:
        findings = data["findings"]
    elif isinstance(data, list):
        findings = data
    else:
        raise ValueError(f"{filepath}: expected an assessment JSON report with a 'findings' list")
    if not isinstance(findings, list):
        raise ValueError(f"{filepath}: 'findings' must be a list, got {type(findings).__name__}")
    valid = [item for item in findings if isinstance(item, dict)]
    skipped = len(findings) - len(valid)
    if skipped:
        logger.warning("%s: skipped %d non-object finding entries", filepath, skipped)
    return valid


_FindingGroups = Dict[tuple[str, str, str], Dict[str, List[Dict[str, Any]]]]


def _group_by_identity_and_status(
    findings: List[Dict[str, Any]],
    disposition: str,
    resource_instances: Dict[tuple[str, str, str], set[str]],
    report: str,
) -> _FindingGroups:
    groups: _FindingGroups = defaultdict(lambda: defaultdict(list))
    for finding in findings:
        if not isinstance(finding, dict) or _disposition(finding) != disposition:
            continue
        status = str(finding.get("status") or "").lower()
        check_id = _canonical_check_id(finding.get("check_id"))
        instance_id = finding.get("instance_id")
        if instance_id:
            key = (check_id, "instance", str(instance_id))
        else:
            resource_id = str(finding.get("resource_id", ""))
            candidates = resource_instances.get((disposition, check_id, resource_id), set())
            if len(candidates) == 1:
                key = (check_id, "instance", next(iter(candidates)))
            else:
                # An ambiguous record cannot verify an outcome in the other report.
                key = (check_id, report if candidates else "resource", resource_id)
        groups[key][status].append(finding)
    return groups


@dataclass
class _FindingChanges:
    resolved: List[Dict[str, Any]] = field(default_factory=list)
    new: List[Dict[str, Any]] = field(default_factory=list)
    persistent: List[Dict[str, Any]] = field(default_factory=list)
    no_longer_applicable: List[Dict[str, Any]] = field(default_factory=list)
    unverified: List[Dict[str, Any]] = field(default_factory=list)
    baseline_total: int = 0
    current_total: int = 0


def _compare_groups(
    baseline_groups: _FindingGroups,
    current_groups: _FindingGroups,
) -> _FindingChanges:
    changes = _FindingChanges()
    for key in sorted(set(baseline_groups) | set(current_groups)):
        baseline_failures = baseline_groups.get(key, {}).get("fail", [])
        current_outcomes = current_groups.get(key, {})
        current_failures = current_outcomes.get("fail", [])
        changes.baseline_total += len(baseline_failures)
        changes.current_total += len(current_failures)

        shared_count = min(len(baseline_failures), len(current_failures))
        changes.persistent.extend(current_failures[:shared_count])
        changes.new.extend(current_failures[shared_count:])

        remaining = baseline_failures[shared_count:]
        pass_count = min(len(remaining), len(current_outcomes.get("pass", [])))
        changes.resolved.extend(remaining[:pass_count])
        not_applicable = current_outcomes.get("not_applicable", [])
        not_applicable_count = min(len(remaining) - pass_count, len(not_applicable))
        changes.no_longer_applicable.extend(not_applicable[:not_applicable_count])
        changes.unverified.extend(remaining[pass_count + not_applicable_count :])
    return changes


def compute_diff(
    baseline_findings: List[Dict[str, Any]],
    current_findings: List[Dict[str, Any]],
) -> DiffResult:
    """Compare confirmed failed controls and review candidates independently."""
    resource_instances = _instances_by_resource(baseline_findings, current_findings)
    controls = _compare_groups(
        _group_by_identity_and_status(baseline_findings, "control", resource_instances, "baseline"),
        _group_by_identity_and_status(current_findings, "control", resource_instances, "current"),
    )
    reviews = _compare_groups(
        _group_by_identity_and_status(
            baseline_findings, "manual_review", resource_instances, "baseline"
        ),
        _group_by_identity_and_status(
            current_findings, "manual_review", resource_instances, "current"
        ),
    )

    return DiffResult(
        resolved=controls.resolved,
        new=controls.new,
        persistent=controls.persistent,
        baseline_total=controls.baseline_total,
        current_total=controls.current_total,
        manual_review_resolved=reviews.resolved,
        manual_review_new=reviews.new,
        manual_review_persistent=reviews.persistent,
        baseline_manual_review_total=reviews.baseline_total,
        current_manual_review_total=reviews.current_total,
        no_longer_applicable=controls.no_longer_applicable,
        unverified=controls.unverified,
        manual_review_no_longer_applicable=reviews.no_longer_applicable,
        manual_review_unverified=reviews.unverified,
    )


def diff_from_files(baseline_path: str, current_path: str) -> DiffResult:
    """Load two JSON reports and compute their diff."""
    baseline = load_findings_from_json(baseline_path)
    current = load_findings_from_json(current_path)
    return compute_diff(baseline, current)


def _print_item(prefix: str, finding: Dict[str, Any]) -> None:
    severity = str(finding.get("severity", "?")).upper()
    check_id = _canonical_check_id(finding.get("check_id"))
    identity = finding.get("instance_id") or finding.get("resource_id")
    print(f"  [{prefix} {severity}] {check_id}: {identity}")
    action = finding.get("remediation") or finding.get("action")
    methodology = finding.get("methodology") or {}
    verification = finding.get("verification_criteria") or methodology.get("verification_criteria")
    if action:
        print(f"    Action: {action}")
    if verification:
        print(f"    Verification: {verification}")


def _print_section(title: str, prefix: str, findings: List[Dict[str, Any]]) -> None:
    if not findings:
        return
    print(f"\n--- {title} ({len(findings)}) ---")
    for finding in findings[:20]:
        _print_item(prefix, finding)
    if len(findings) > 20:
        print(f"  ... and {len(findings) - 20} more")


def print_diff(diff: DiffResult) -> None:
    """Print a human-readable, disposition-aware diff summary to stdout."""
    print("\n=== Assessment Findings Diff ===")
    print(diff.summary)
    _print_section("Resolved failed controls", "RESOLVED", diff.resolved)
    _print_section("New failed controls", "NEW", diff.new)
    _print_section("Controls no longer applicable", "NOT APPLICABLE", diff.no_longer_applicable)
    _print_section("Unverified baseline failures", "UNVERIFIED", diff.unverified)
    _print_section(
        "Resolved manual-review candidates", "REVIEW RESOLVED", diff.manual_review_resolved
    )
    _print_section("New manual-review candidates", "REVIEW NEW", diff.manual_review_new)
    _print_section(
        "Manual-review candidates no longer applicable",
        "REVIEW NOT APPLICABLE",
        diff.manual_review_no_longer_applicable,
    )
    _print_section(
        "Unverified baseline manual-review candidates",
        "REVIEW UNVERIFIED",
        diff.manual_review_unverified,
    )

    if not any(
        (
            diff.resolved,
            diff.new,
            diff.no_longer_applicable,
            diff.unverified,
            diff.manual_review_resolved,
            diff.manual_review_new,
            diff.manual_review_no_longer_applicable,
            diff.manual_review_unverified,
        )
    ):
        print("\n  No changes between runs.")
